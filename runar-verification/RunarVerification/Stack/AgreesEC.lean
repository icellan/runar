import RunarVerification.Stack.CompSim.EcProof

/-! # `Stack/AgreesEC.lean` — Compatibility Facade for Secp256k1 EC Codegen Proofs

All 10 secp256k1 EC builtin codegen-to-spec theorems (originally discharged
piecemeal here against pre-hardening codegen) are now proved uniformly,
axiom-free, and `native_decide`-free in `RunarVerification.Stack.CompSim.EcProof`
against the full hardened secp256k1 codegen (CL-BUG-095 width gates,
CL-BUG-096 affine infinity selector, GAP-301 / R-117 canonical-coordinate
checks, N-110 vertical-tangent guard, R-156 field-element check, R-157 point
gate, scalar mod-n reduction, and complete `bit = 0` add-or-double).

This module re-exports the 10 `emitEc*_runOps_eq` theorems under the legacy
`RunarVerification.Stack.AgreesEC` namespace so existing documentation and
consumers retain stable names.
-/

namespace RunarVerification.Stack.AgreesEC

open RunarVerification.ANF.Eval (Value)
open RunarVerification.Stack.Eval (StackState runOps)
open RunarVerification.Stack.CompSim.EcProof
open RunarVerification.Crypto

theorem emitEcModReduce_runOps_eq (s : StackState) (a m : Int) (rest : List Value)
    (hStk : s.stack = .vBigint m :: .vBigint a :: rest) (hm : m ≠ 0) :
    runOps Stack.Ec.emitEcModReduce s =
      .ok { s with stack := .vBigint (ANF.Eval.Crypto.ecModReduce a m) :: rest } := by
  have hSim := runOps_emitEcModReduce_sim s a m rest hStk
  rcases hSim with ⟨v, hCall, hRun, _⟩ | ⟨e1, _, hCall, _⟩
  · simp [ANF.Eval.callBuiltin?, Pure.pure, Except.pure, hm] at hCall
    subst hCall
    exact hRun
  · simp [ANF.Eval.callBuiltin?, Pure.pure, Except.pure, hm] at hCall

theorem emitEcPointX_runOps_eq (s : StackState) (pt : ByteArray) (rest : List Value)
    (hStk : s.stack = .vBytes pt :: rest) (hSz : pt.size = 64) :
    runOps Stack.Ec.emitEcPointX s =
      .ok { s with stack := .vBigint (ANF.Eval.Crypto.ecPointX pt) :: rest } := by
  have hSim := runOps_emitEcPointX_sim s pt rest hStk
  rcases hSim with ⟨v, hCall, hRun, _⟩ | ⟨e1, _, hCall, _⟩
  · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, Pure.pure, Except.pure, hSz] at hCall
    subst hCall
    exact hRun
  · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, Pure.pure, Except.pure, hSz] at hCall

theorem emitEcPointY_runOps_eq (s : StackState) (pt : ByteArray) (rest : List Value)
    (hStk : s.stack = .vBytes pt :: rest) (hSz : pt.size = 64) :
    runOps Stack.Ec.emitEcPointY s =
      .ok { s with stack := .vBigint (ANF.Eval.Crypto.ecPointY pt) :: rest } := by
  have hSim := runOps_emitEcPointY_sim s pt rest hStk
  rcases hSim with ⟨v, hCall, hRun, _⟩ | ⟨e1, _, hCall, _⟩
  · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, Pure.pure, Except.pure, hSz] at hCall
    subst hCall
    exact hRun
  · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, Pure.pure, Except.pure, hSz] at hCall

theorem emitEcEncodeCompressed_runOps_eq (s : StackState) (pt : ByteArray) (rest : List Value)
    (hStk : s.stack = .vBytes pt :: rest) (hSz : pt.size = 64) :
    runOps Stack.Ec.emitEcEncodeCompressed s =
      .ok { s with stack := .vBytes (Secp256k1.ecEncodeCompressedRaw pt) :: rest } := by
  have hSim := runOps_emitEcEncodeCompressed_sim s pt rest hStk
  rcases hSim with ⟨v, hCall, hRun, _⟩ | ⟨e1, _, hCall, _⟩
  · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, Pure.pure, Except.pure, hSz] at hCall
    subst hCall
    exact hRun
  · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, Pure.pure, Except.pure, hSz] at hCall

theorem emitEcMakePoint_runOps_eq (s : StackState) (x y : Int) (rest : List Value)
    (hStk : s.stack = .vBigint y :: .vBigint x :: rest)
    (hx : 0 ≤ x ∧ x < Secp256k1.FIELD_P) (hy : 0 ≤ y ∧ y < Secp256k1.FIELD_P) :
    runOps Stack.Ec.emitEcMakePoint s =
      .ok { s with stack := .vBytes (Secp256k1.ecMakePointRaw x y) :: rest } := by
  have hSim := runOps_emitEcMakePoint_sim s x y rest hStk
  rcases hSim with ⟨v, hCall, hRun, _⟩ | ⟨e1, _, hCall, _⟩
  · simp [ANF.Eval.callBuiltin?, Pure.pure, Except.pure, hx.1, hx.2, hy.1, hy.2] at hCall
    subst hCall
    exact hRun
  · simp [ANF.Eval.callBuiltin?, Pure.pure, Except.pure, hx.1, hx.2, hy.1, hy.2] at hCall

theorem emitEcNegate_runOps_eq (s : StackState) (pt : ByteArray) (rest : List Value)
    (hStk : s.stack = .vBytes pt :: rest)
    (hSz : pt.size = 64)
    (hx : Secp256k1.pointX pt < Secp256k1.FIELD_P)
    (hy : Secp256k1.pointY pt < Secp256k1.FIELD_P) :
    runOps Stack.Ec.emitEcNegate s =
      .ok { s with stack := .vBytes (Secp256k1.ecNegateRaw pt) :: rest } := by
  have hSim := runOps_emitEcNegate_sim s pt rest hStk
  rcases hSim with ⟨v, hCall, hRun, _⟩ | ⟨e1, _, hCall, _⟩
  · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, Pure.pure, Except.pure, hSz, hx, hy] at hCall
    subst hCall
    exact hRun
  · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, Pure.pure, Except.pure, hSz, hx, hy] at hCall

theorem emitEcOnCurve_runOps_eq (s : StackState) (pt : ByteArray) (rest : List Value)
    (hStk : s.stack = .vBytes pt :: rest) :
    runOps Stack.Ec.emitEcOnCurve s =
      .ok { s with stack := .vBool (Secp256k1.ecOnCurve pt) :: rest } :=
  runOps_emitEcOnCurve_total s pt rest hStk

theorem emitEcAdd_runOps_eq (s : StackState) (pa pb : ByteArray) (rest : List Value)
    (hStk : s.stack = .vBytes pb :: .vBytes pa :: rest)
    (hVal : Secp256k1.ecAddValid pa pb = true) :
    runOps Stack.Ec.emitEcAdd s =
      .ok { s with stack := .vBytes (Secp256k1.ecAddDirect pa pb) :: rest } := by
  have hSim := runOps_emitEcAdd_sim s pa pb rest hStk
  rcases hSim with ⟨v, hCall, hRun, _⟩ | ⟨e1, _, hCall, _⟩
  · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, Pure.pure, Except.pure, hVal] at hCall
    subst hCall
    exact hRun
  · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, Pure.pure, Except.pure, hVal] at hCall

theorem emitEcMul_runOps_eq (s : StackState) (pt : ByteArray) (k : Int) (rest : List Value)
    (hVal : Secp256k1.ecMulValid pt = true)
    (hStk : s.stack = .vBigint k :: .vBytes pt :: rest) :
    runOps Stack.Ec.emitEcMul s =
      .ok { s with stack := .vBytes (ANF.Eval.Crypto.ecMul pt k) :: rest } :=
  CompSim.EcProof.emitEcMul_runOps_eq s pt k rest hVal hStk

theorem emitEcMulGen_runOps_eq (s : StackState) (k : Int) (rest : List Value)
    (hStk : s.stack = .vBigint k :: rest) :
    runOps Stack.Ec.emitEcMulGen s =
      .ok { s with stack := .vBytes (ANF.Eval.Crypto.ecMulGen k) :: rest } :=
  CompSim.EcProof.emitEcMulGen_runOps_eq s k rest hStk

end RunarVerification.Stack.AgreesEC
