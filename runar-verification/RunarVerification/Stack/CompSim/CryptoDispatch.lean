import RunarVerification.Stack.CompSim.BabyBearProof
import RunarVerification.Stack.CompSim.WotsProof

/-!
# Compositional Simulation — Unified Crypto Builtin Dispatch (`CryptoDispatch`)

Single extensible registry mapping pure/R-checked crypto builtins to their:
* argument & return `ValType` signature (`cryptoBuiltinSig`),
* emitted `StackOp` body (`cryptoBuiltinBody`),
* `noFlatIfTokens` preservation,
* `isStatefulBuiltinOverride = false`,
* `Lower.lowerValueP` lowering equation (`lowerValueP_call_crypto`),
* unified `ANF.Eval.callBuiltin?` ↔ `Stack.Eval.runOps` simulation theorem
  (`runOps_cryptoBuiltinBody_sim`).

Wired once into `MethodExt` (stateless) and `StatefulCrypto` / `StatefulBody`
(stateful), so new crypto tracks only add an arm here without touching the
method or stateful-body proofs.

Currently covers:
* Wave 4b: all 12 BabyBear field & ext4 builtins (`BabyBearProof`),
* Wave 4c: legacy WOTS+ verifier `verifyWOTS` (`WotsProof`).

Zero `sorry`, zero `native_decide`, zero new axioms.
-/

namespace RunarVerification.Stack
namespace CompSim
namespace CryptoDispatch

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError)
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState runOps)
open RunarVerification.Stack.Lower (StackMap)

/-- Argument types and return type for each registered crypto builtin. -/
def cryptoBuiltinSig (func : String) : Option (List ValType × ValType) :=
  if func == "verifyWOTS" then
    some ([.tBytes, .tBytes, .tBytes], .tBool)
  else
    match BabyBearProof.babyBearArity func with
    | some k => some (List.replicate k .tInt, .tInt)
    | none   => none

/-- Stack-IR body emitted after loading arguments via `Lower.lowerArgsLive`. -/
def cryptoBuiltinBody (func : String) : List StackOp :=
  if func == "verifyWOTS" then
    Stack.Wots.wotsBodyOps
  else
    BabyBearProof.babyBearBody func

theorem noFlatIfTokens_cryptoBuiltinBody {func : String} {argTys : List ValType} {retTy : ValType}
    (h : cryptoBuiltinSig func = some (argTys, retTy)) :
    noFlatIfTokens (cryptoBuiltinBody func) = true := by
  unfold cryptoBuiltinSig at h
  unfold cryptoBuiltinBody
  split at h
  · rename_i hc
    rw [if_pos hc]
    exact WotsProof.noFlatIfTokens_wotsBodyOps
  · rename_i hc
    rw [if_neg hc]
    cases hBB : BabyBearProof.babyBearArity func with
    | none => rw [hBB] at h; cases h
    | some k => exact BabyBearProof.noFlatIfTokens_babyBearBody hBB

theorem isStatefulBuiltinOverride_false_crypto {func : String} {argTys : List ValType} {retTy : ValType}
    (h : cryptoBuiltinSig func = some (argTys, retTy)) :
    ANF.Eval.isStatefulBuiltinOverride func = false := by
  unfold cryptoBuiltinSig at h
  split at h
  · rename_i hc
    have hEq : func = "verifyWOTS" := beq_iff_eq.mp hc
    subst hEq
    exact WotsProof.isStatefulBuiltinOverride_false_verifyWOTS
  · cases hBB : BabyBearProof.babyBearArity func with
    | none => rw [hBB] at h; cases h
    | some k => exact BabyBearProof.isStatefulBuiltinOverride_false_of_babyBear hBB

theorem lowerValueP_call_crypto (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lu : List (String × Nat)) (outerProt lb : List String)
    (constInts : List (String × Int)) (sm : StackMap) (bn func : String)
    (args : List String) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    {argTys : List ValType} {retTy : ValType}
    (h : cryptoBuiltinSig func = some (argTys, retTy))
    (hLen : args.length = argTys.length) :
    Lower.lowerValueP progMethods props budget idx lu outerProt lb constInts sm bn
      (.call func args) rawSlots insideBranch arrayElems =
      let (argOps, sm1) := Lower.lowerArgsLive idx lu outerProt args sm args
      (argOps ++ cryptoBuiltinBody func, (sm1.popN args.length).push bn, lb) := by
  unfold cryptoBuiltinSig at h
  unfold cryptoBuiltinBody
  split at h
  · rename_i hc
    rw [if_pos hc]
    simp only [Option.some.injEq, Prod.mk.injEq] at h
    obtain ⟨rfl, rfl⟩ := h
    have hEq : func = "verifyWOTS" := beq_iff_eq.mp hc
    subst hEq
    rcases args with _ | ⟨msg, _ | ⟨sig, _ | ⟨pk, _ | _⟩⟩⟩ <;> try (simp at hLen)
    exact WotsProof.lowerValueP_call_verifyWOTS progMethods props budget idx lu outerProt lb
      constInts sm bn msg sig pk rawSlots insideBranch arrayElems
  · rename_i hc
    rw [if_neg hc]
    cases hBB : BabyBearProof.babyBearArity func with
    | none => rw [hBB] at h; cases h
    | some k =>
        rw [BabyBearProof.lowerValueP_call_babyBear _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ hBB,
            BabyBearProof.lowerBabyBearBuiltinOpsLive_eq]

private theorem allInts_of_replicate {argVals : List Value} {k : Nat}
    (hLen : argVals.length = k)
    (hTy : ∀ i (hi : i < argVals.length), valMatchesType argVals[i] (List.replicate k ValType.tInt)[i]!) :
    ∀ v ∈ argVals, valMatchesType v .tInt := by
  intro v hv
  obtain ⟨i, hi, rfl⟩ := List.getElem_of_mem hv
  have h1 := hTy i hi
  have hi2 : i < (List.replicate k ValType.tInt).length := by simp; omega
  rw [getElem!_pos (List.replicate k ValType.tInt) i hi2, List.getElem_replicate] at h1
  exact h1

theorem runOps_cryptoBuiltinBody_sim {func : String} {argTys : List ValType} {retTy : ValType}
    {argVals rest : List Value} {s0 : StackState}
    (hSig : cryptoBuiltinSig func = some (argTys, retTy))
    (hLen : argVals.length = argTys.length)
    (hTys : ∀ i (hi : i < argVals.length), valMatchesType argVals[i] argTys[i]!)
    (hStk : s0.stack = argVals.reverse ++ rest) :
    (∃ vRes, ANF.Eval.callBuiltin? func argVals = .ok (some vRes) ∧
             runOps (cryptoBuiltinBody func) s0 = .ok { s0 with stack := vRes :: rest } ∧
             valMatchesType vRes retTy) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? func argVals = .error e1 ∧
              runOps (cryptoBuiltinBody func) s0 = .error e2) := by
  unfold cryptoBuiltinSig at hSig
  unfold cryptoBuiltinBody
  split at hSig
  · rename_i hc
    rw [if_pos hc]
    simp only [Option.some.injEq, Prod.mk.injEq] at hSig
    obtain ⟨rfl, rfl⟩ := hSig
    have hEq : func = "verifyWOTS" := beq_iff_eq.mp hc
    subst hEq
    rcases argVals with _ | ⟨msgV, _ | ⟨sigV, _ | ⟨pkV, _ | _⟩⟩⟩ <;> try (simp at hLen)
    have hMsg : valMatchesType msgV .tBytes := hTys 0 (by simp)
    have hSigV : valMatchesType sigV .tBytes := hTys 1 (by simp)
    have hPk : valMatchesType pkV .tBytes := hTys 2 (by simp)
    have hStk' : s0.stack = pkV :: sigV :: msgV :: rest := by simpa using hStk
    exact WotsProof.runOps_wotsBodyOps_sim hMsg hSigV hPk hStk'
  · rename_i hc
    rw [if_neg hc]
    cases hBB : BabyBearProof.babyBearArity func with
    | none => rw [hBB] at hSig; cases hSig
    | some k =>
        rw [hBB] at hSig
        simp only [Option.some.injEq, Prod.mk.injEq] at hSig
        obtain ⟨rfl, rfl⟩ := hSig
        have hLenK : argVals.length = k := by simpa using hLen
        have hAllInts := allInts_of_replicate hLenK hTys
        exact BabyBearProof.runOps_babyBearBody_sim hBB hLenK hAllInts hStk

end CryptoDispatch
end CompSim
end RunarVerification.Stack
