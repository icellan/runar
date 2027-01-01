import RunarVerification.Stack.CompSim.StatefulHelpers

/-!
# Compositional Simulation — Stateful Bounded Math Builtins (`StatefulMath`)

Modular shard imported by `StatefulBody` proving full compositional simulation
for the 4 domain-checked / unrolled math builtins in `Stack.Lower`:
1. `pow(base, exp)` — 32-step conditional multiply with `OP_DUP 0 33 OP_WITHIN OP_VERIFY` (R-169)
2. `sqrt(n)` — 256-step min-clamped Newton-Raphson with `n ≥ 0` and `< 63`-byte guard (R-169)
3. `gcd(a, b)` — 256-step unrolled Euclidean loop on `(|a|, |b|)` (N-029)
4. `log2(n)` — exact `⌊log2(n)⌋` from minimal Script-number byte encoding with `n > 0` guard (N-103)

Zero axioms, zero `sorry`, zero `native_decide`.
-/

namespace RunarVerification.Stack
namespace CompSim

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.Lower (StackMap)

/-! ## 1. `structureFlatIfs` & Per-Opcode `runOps` Step Helpers -/

private theorem structureFlatIfs_flatMap_range {f : Nat → List StackOp}
    (hf : ∀ i, structureFlatIfs (f i) = some (f i)) :
    ∀ (k : Nat), structureFlatIfs ((List.range k).flatMap f) = some ((List.range k).flatMap f)
  | 0 => by simp [structureFlatIfs_of_noFlatIfTokens, noFlatIfTokens]
  | k + 1 => by
      rw [List.range_succ, List.flatMap_append, List.flatMap_cons, List.flatMap_nil, List.append_nil]
      exact structureFlatIfs_append (structureFlatIfs_flatMap_range hf k) (hf k)

private theorem noFlatIfTokens_flatMap_range {f : Nat → List StackOp}
    (hf : ∀ i, noFlatIfTokens (f i) = true) :
    ∀ (k : Nat), noFlatIfTokens ((List.range k).flatMap f) = true
  | 0 => by simp [noFlatIfTokens]
  | k + 1 => by
      rw [List.range_succ, List.flatMap_append, List.flatMap_cons, List.flatMap_nil, List.append_nil,
        noFlatIfTokens_append, noFlatIfTokens_flatMap_range hf k, hf k]
      rfl

private theorem mStep (op : StackOp) (ops : List StackOp) (s s' : StackState)
    (hNotIf : ∀ t e, op ≠ .ifOp t e) (h : stepNonIf op s = .ok s') :
    runOps (op :: ops) s = runOps ops s' := by
  rw [Stack.Sim.runOps_cons_nonIf_eq op ops s hNotIf, h]

private theorem mErr (op : StackOp) (ops : List StackOp) (s : StackState)
    (err : EvalError) (hNotIf : ∀ t e, op ≠ .ifOp t e) (h : stepNonIf op s = .error err) :
    runOps (op :: ops) s = .error err := by
  rw [Stack.Sim.runOps_cons_nonIf_eq op ops s hNotIf, h]

private theorem m_push (s : StackState) (ops : List StackOp) (i : Int) (R : List Value) :
    runOps (.push (.bigint i) :: ops) { s with stack := R } =
      runOps ops { s with stack := .vBigint i :: R } :=
  mStep _ _ _ _ (by intro _ _ h; cases h) rfl

private theorem m_dup (s : StackState) (ops : List StackOp) (v : Value) (R : List Value) :
    runOps (.opcode "OP_DUP" :: ops) { s with stack := v :: R } =
      runOps ops { s with stack := v :: v :: R } :=
  mStep _ _ _ _ (by intro _ _ h; cases h) rfl

private theorem m_swap (s : StackState) (ops : List StackOp) (a b : Value) (R : List Value) :
    runOps (.swap :: ops) { s with stack := a :: b :: R } =
      runOps ops { s with stack := b :: a :: R } :=
  mStep _ _ _ _ (by intro _ _ h; cases h) rfl

private theorem m_opSwap (s : StackState) (ops : List StackOp) (a b : Value) (R : List Value) :
    runOps (.opcode "OP_SWAP" :: ops) { s with stack := a :: b :: R } =
      runOps ops { s with stack := b :: a :: R } :=
  mStep _ _ _ _ (by intro _ _ h; cases h) rfl

private theorem m_drop (s : StackState) (ops : List StackOp) (v : Value) (R : List Value) :
    runOps (.drop :: ops) { s with stack := v :: R } =
      runOps ops { s with stack := R } :=
  mStep _ _ _ _ (by intro _ _ h; cases h) rfl

private theorem m_nip (s : StackState) (ops : List StackOp) (a b : Value) (R : List Value) :
    runOps (.nip :: ops) { s with stack := a :: b :: R } =
      runOps ops { s with stack := a :: R } :=
  mStep _ _ _ _ (by intro _ _ h; cases h) rfl

private theorem m_opNip (s : StackState) (ops : List StackOp) (a b : Value) (R : List Value) :
    runOps (.opcode "OP_NIP" :: ops) { s with stack := a :: b :: R } =
      runOps ops { s with stack := a :: R } :=
  mStep _ _ _ _ (by intro _ _ h; cases h) rfl

private theorem m_over (s : StackState) (ops : List StackOp) (a b : Value) (R : List Value) :
    runOps (.over :: ops) { s with stack := a :: b :: R } =
      runOps ops { s with stack := b :: a :: b :: R } :=
  mStep _ _ _ _ (by intro _ _ h; cases h) rfl

private theorem m_opOver (s : StackState) (ops : List StackOp) (a b : Value) (R : List Value) :
    runOps (.opcode "OP_OVER" :: ops) { s with stack := a :: b :: R } =
      runOps ops { s with stack := b :: a :: b :: R } :=
  mStep _ _ _ _ (by intro _ _ h; cases h) rfl

private theorem m_opTuck (s : StackState) (ops : List StackOp) (a b : Value) (R : List Value) :
    runOps (.opcode "OP_TUCK" :: ops) { s with stack := a :: b :: R } =
      runOps ops { s with stack := a :: b :: a :: R } :=
  mStep _ _ _ _ (by intro _ _ h; cases h) rfl

private theorem m_verify_t (s : StackState) (ops : List StackOp) (R : List Value) :
    runOps (.opcode "OP_VERIFY" :: ops) { s with stack := .vBool true :: R } =
      runOps ops { s with stack := R } :=
  mStep _ _ _ _ (by intro _ _ h; cases h) rfl

private theorem m_verify_f (s : StackState) (ops : List StackOp) (R : List Value) :
    runOps (.opcode "OP_VERIFY" :: ops) { s with stack := .vBool false :: R } =
      .error .assertFailed :=
  mErr _ _ _ _ (by intro _ _ h; cases h) rfl

private theorem m_add (s : StackState) (ops : List StackOp) (a b : Int) (R : List Value) :
    runOps (.opcode "OP_ADD" :: ops) { s with stack := .vBigint b :: .vBigint a :: R } =
      runOps ops { s with stack := .vBigint (a + b) :: R } :=
  mStep _ _ _ _ (by intro _ _ h; cases h) rfl

private theorem m_add_bool (s : StackState) (ops : List StackOp) (p : Bool) (a : Int) (R : List Value) :
    runOps (.opcode "OP_ADD" :: ops) { s with stack := .vBool p :: .vBigint a :: R } =
      runOps ops { s with stack := .vBigint (a + if p then 1 else 0) :: R } :=
  mStep _ _ _ _ (by intro _ _ h; cases h) rfl

private theorem m_mul (s : StackState) (ops : List StackOp) (a b : Int) (R : List Value) :
    runOps (.opcode "OP_MUL" :: ops) { s with stack := .vBigint b :: .vBigint a :: R } =
      runOps ops { s with stack := .vBigint (a * b) :: R } :=
  mStep _ _ _ _ (by intro _ _ h; cases h) rfl

private theorem m_div (s : StackState) (ops : List StackOp) (a b : Int) (R : List Value)
    (ha : 0 ≤ a) (hb : 0 < b) :
    runOps (.opcode "OP_DIV" :: ops) { s with stack := .vBigint b :: .vBigint a :: R } =
      runOps ops { s with stack := .vBigint (a / b) :: R } := by
  have hbNe : b ≠ 0 := by omega
  refine mStep _ _ _ _ (by intro _ _ h; cases h) ?_
  simp [stepNonIf, runOpcode, popN, StackState.pop?, StackState.push, asNum?, asInt?, hbNe,
        Int.tdiv_eq_ediv_of_nonneg ha]

private theorem m_mod (s : StackState) (ops : List StackOp) (a b : Int) (R : List Value)
    (ha : 0 ≤ a) (hb : b ≠ 0) :
    runOps (.opcode "OP_MOD" :: ops) { s with stack := .vBigint b :: .vBigint a :: R } =
      runOps ops { s with stack := .vBigint (a % b) :: R } := by
  refine mStep _ _ _ _ (by intro _ _ h; cases h) ?_
  simp [stepNonIf, runOpcode, popN, StackState.pop?, StackState.push, asNum?, asInt?, hb,
        Int.tmod_eq_emod_of_nonneg ha]

private theorem m_min (s : StackState) (ops : List StackOp) (a b : Int) (R : List Value) :
    runOps (.opcode "OP_MIN" :: ops) { s with stack := .vBigint b :: .vBigint a :: R } =
      runOps ops { s with stack := .vBigint (min a b) :: R } :=
  mStep _ _ _ _ (by intro _ _ h; cases h) rfl

private theorem m_abs (s : StackState) (ops : List StackOp) (a : Int) (R : List Value) :
    runOps (.opcode "OP_ABS" :: ops) { s with stack := .vBigint a :: R } =
      runOps ops { s with stack := .vBigint (Int.ofNat a.natAbs) :: R } :=
  mStep _ _ _ _ (by intro _ _ h; cases h) rfl

private theorem m_1sub (s : StackState) (ops : List StackOp) (a : Int) (R : List Value) :
    runOps (.opcode "OP_1SUB" :: ops) { s with stack := .vBigint a :: R } =
      runOps ops { s with stack := .vBigint (a - 1) :: R } :=
  mStep _ _ _ _ (by intro _ _ h; cases h) rfl

private theorem m_0neq (s : StackState) (ops : List StackOp) (a : Int) (R : List Value) :
    runOps (.opcode "OP_0NOTEQUAL" :: ops) { s with stack := .vBigint a :: R } =
      runOps ops { s with stack := .vBool (decide (a ≠ 0)) :: R } :=
  mStep _ _ _ _ (by intro _ _ h; cases h) rfl

private theorem m_lt (s : StackState) (ops : List StackOp) (a b : Int) (R : List Value) :
    runOps (.opcode "OP_LESSTHAN" :: ops) { s with stack := .vBigint b :: .vBigint a :: R } =
      runOps ops { s with stack := .vBool (decide (a < b)) :: R } :=
  mStep _ _ _ _ (by intro _ _ h; cases h) rfl

private theorem m_gt (s : StackState) (ops : List StackOp) (a b : Int) (R : List Value) :
    runOps (.opcode "OP_GREATERTHAN" :: ops) { s with stack := .vBigint b :: .vBigint a :: R } =
      runOps ops { s with stack := .vBool (decide (a > b)) :: R } :=
  mStep _ _ _ _ (by intro _ _ h; cases h) rfl

private theorem m_gte (s : StackState) (ops : List StackOp) (a b : Int) (R : List Value) :
    runOps (.opcode "OP_GREATERTHANOREQUAL" :: ops) { s with stack := .vBigint b :: .vBigint a :: R } =
      runOps ops { s with stack := .vBool (decide (a ≥ b)) :: R } :=
  mStep _ _ _ _ (by intro _ _ h; cases h) rfl

private theorem m_within (s : StackState) (ops : List StackOp) (x lo hi : Int) (R : List Value) :
    runOps (.opcode "OP_WITHIN" :: ops) { s with stack := .vBigint hi :: .vBigint lo :: .vBigint x :: R } =
      runOps ops { s with stack := .vBool (decide (lo ≤ x ∧ x < hi)) :: R } :=
  mStep _ _ _ _ (by intro _ _ h; cases h) rfl

private theorem m_pick2 (s : StackState) (ops : List StackOp) (v0 v1 v2 : Value) (R : List Value) :
    runOps (.opcode "OP_PICK" :: ops) { s with stack := .vBigint 2 :: v0 :: v1 :: v2 :: R } =
      runOps ops { s with stack := v2 :: v0 :: v1 :: v2 :: R } :=
  mStep _ _ _ _ (by intro _ _ h; cases h) rfl

private theorem m_size_int (s : StackState) (ops : List StackOp) (n : Int) (R : List Value) :
    runOps (.opcode "OP_SIZE" :: ops) { s with stack := .vBigint n :: R } =
      runOps ops { s with stack := .vBigint ((encodeMinimalLE n).size : Int) :: .vBigint n :: R } := by
  refine mStep _ _ _ _ (by intro _ _ h; cases h) ?_
  rw [Stack.Eval.stepNonIf_opcode, Stack.Sim.runOpcode_SIZE_def]
  simp only [Stack.Eval.asBytesNum?_vBigint]; rfl

private theorem m_bin2num_int (s : StackState) (ops : List StackOp) (n : Int) (R : List Value) :
    runOps (.opcode "OP_BIN2NUM" :: ops) { s with stack := .vBigint n :: R } =
      runOps ops { s with stack := .vBigint n :: R } := by
  refine mStep _ _ _ _ (by intro _ _ h; cases h) ?_
  by_cases hn : n = 0
  · subst hn; simp [stepNonIf, runOpcode, StackState.pop?, StackState.push, asBytes?, decodeMinimalLE]
  · simp [stepNonIf, runOpcode, StackState.pop?, StackState.push, asBytes?, hn]

private theorem m_bin2num_bytes (s : StackState) (ops : List StackOp) (b : ByteArray) (R : List Value) :
    runOps (.opcode "OP_BIN2NUM" :: ops) { s with stack := .vBytes b :: R } =
      runOps ops { s with stack := .vBigint (decodeMinimalLE b) :: R } :=
  mStep _ _ _ _ (by intro _ _ h; cases h) rfl

private theorem m_split_int (s : StackState) (ops : List StackOp) (k : Nat) (n : Int) (R : List Value)
    (hk : k ≤ (encodeMinimalLE n).size) :
    let suf := (encodeMinimalLE n).extract k (encodeMinimalLE n).size
    let pre := (encodeMinimalLE n).extract 0 k
    runOps (.opcode "OP_SPLIT" :: ops) { s with stack := .vBigint (k : Int) :: .vBigint n :: R } =
      runOps ops { s with stack := .vBytes suf :: .vBytes pre :: R } := by
  dsimp only
  refine mStep _ _ _ _ (by intro _ _ h; cases h) ?_
  rw [Stack.Eval.stepNonIf_opcode, Stack.Sim.runOpcode_SPLIT_def]
  have hNN : ¬((k : Int) < 0) := by omega
  have hNP : ¬((encodeMinimalLE n).size < k) := by omega
  simp [popN, StackState.pop?, StackState.push, Stack.Eval.asBytesNum?_vBigint, hNN, hNP]

/-! ## 2. `pow(base, exp)` (R-169) -/

private def powHeaderOps : List StackOp :=
  [ .opcode "OP_DUP", .push (.bigint 0), .push (.bigint 33),
    .opcode "OP_WITHIN", .opcode "OP_VERIFY", .swap, .push (.bigint 1) ]

private def powIterOps (i : Nat) : List StackOp :=
  [ .push (.bigint 2), .opcode "OP_PICK", .push (.bigint (Int.ofNat i)),
    .opcode "OP_GREATERTHAN", .ifOp [.over, .opcode "OP_MUL"] none ]

private def powBodyOps : List StackOp :=
  powHeaderOps ++ (List.range 32).flatMap powIterOps ++ [.nip, .nip]

private theorem structureFlatIfs_powIterOps (i : Nat) :
    structureFlatIfs (powIterOps i) = some (powIterOps i) := by
  have h1 : structureFlatIfs [.push (.bigint 2), .opcode "OP_PICK", .push (.bigint (Int.ofNat i)),
      .opcode "OP_GREATERTHAN"] =
      some [.push (.bigint 2), .opcode "OP_PICK", .push (.bigint (Int.ofNat i)),
        .opcode "OP_GREATERTHAN"] :=
    structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])
  have h2 : structureFlatIfs [.ifOp [.over, .opcode "OP_MUL"] none] =
      some [.ifOp [.over, .opcode "OP_MUL"] none] :=
    structureFlatIfs_ifOp_none_of_noFlat (by simp [noFlatIfTokens])
  exact structureFlatIfs_append h1 h2

private theorem structureFlatIfs_powBodyOps :
    structureFlatIfs powBodyOps = some powBodyOps := by
  unfold powBodyOps
  exact structureFlatIfs_append
    (structureFlatIfs_append
      (structureFlatIfs_of_noFlatIfTokens (by simp [powHeaderOps, noFlatIfTokens]))
      (structureFlatIfs_flatMap_range structureFlatIfs_powIterOps 32))
    (structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens]))

private theorem runOps_powIter_step (i : Nat) (acc base exp : Int) (stk : StackState)
    (rest : List Value) (hStk : stk.stack = .vBigint acc :: .vBigint base :: .vBigint exp :: rest) :
    let nextAcc : Int := if exp > (i : Int) then acc * base else acc
    runOps (powIterOps i) stk =
      .ok { stk with stack := .vBigint nextAcc :: .vBigint base :: .vBigint exp :: rest } := by
  dsimp only
  cases stk with | mk st alt o p pre =>
  simp only at hStk; subst hStk
  let s0 : StackState := { stack := [], altstack := alt, outputs := o, props := p, preimage := pre }
  change runOps (powIterOps i) { s0 with stack := .vBigint acc :: .vBigint base :: .vBigint exp :: rest } = _
  unfold powIterOps
  rw [m_push, m_pick2, m_push, m_gt]
  by_cases hGt : exp > (i : Int)
  · have hDec : decide (exp > Int.ofNat i) = true := decide_eq_true hGt
    simp only [hGt, hDec, ↓reduceIte]
    unfold runOps
    simp only [StackState.pop?, asBool?]
    rw [m_over, m_mul, Stack.Eval.runOps_nil]
    dsimp only
    rw [Stack.Eval.runOps_nil]
  · have hDec : decide (exp > Int.ofNat i) = false := decide_eq_false hGt
    simp only [hGt, hDec, ↓reduceIte]
    unfold runOps
    simp only [StackState.pop?, asBool?]
    rw [Stack.Eval.runOps_nil]

private theorem runOps_powLoop (base exp : Int) (hNonNeg : 0 ≤ exp) :
    ∀ (k : Nat) (stk : StackState) (rest : List Value),
      stk.stack = .vBigint 1 :: .vBigint base :: .vBigint exp :: rest →
      runOps ((List.range k).flatMap powIterOps) stk =
        .ok { stk with stack := .vBigint (base ^ (min exp.toNat k)) :: .vBigint base :: .vBigint exp :: rest }
  | 0, stk, rest, hStk => by
      cases stk; simp only at hStk; subst hStk
      simp [runOps]
  | k + 1, stk, rest, hStk => by
      rw [List.range_succ, List.flatMap_append, List.flatMap_cons, List.flatMap_nil, List.append_nil,
        runOps_append, runOps_powLoop base exp hNonNeg k stk rest hStk]
      dsimp only
      rw [runOps_powIter_step k (base ^ min exp.toNat k) base exp _ rest rfl]
      congr 1; congr 1
      by_cases hGt : exp > (k : Int)
      · have hMin1 : min exp.toNat k = k := by omega
        have hMin2 : min exp.toNat (k + 1) = k + 1 := by omega
        simp [hGt, hMin1, hMin2, Int.pow_succ]
      · have hMinEq : min exp.toNat (k + 1) = min exp.toNat k := by omega
        simp [hGt, hMinEq]

private theorem runOps_powBody (base exp : Int) (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint exp :: .vBigint base :: rest) :
    (0 ≤ exp ∧ exp ≤ 32 →
      runOps powBodyOps stk = .ok { stk with stack := .vBigint (base ^ exp.toNat) :: rest }) ∧
    (¬(0 ≤ exp ∧ exp ≤ 32) →
      ∃ e, runOps powBodyOps stk = .error e) := by
  constructor
  · intro ⟨hLo, hHi⟩
    cases stk with | mk st alt o p pre =>
    simp only at hStk; subst hStk
    let s0 : StackState := { stack := [], altstack := alt, outputs := o, props := p, preimage := pre }
    have hIn : (0 : Int) ≤ exp ∧ exp < 33 := ⟨hLo, by omega⟩
    have hDec : decide ((0 : Int) ≤ exp ∧ exp < 33) = true := decide_eq_true hIn
    have hHead : runOps powHeaderOps { s0 with stack := .vBigint exp :: .vBigint base :: rest } =
        .ok { s0 with stack := .vBigint 1 :: .vBigint base :: .vBigint exp :: rest } := by
      unfold powHeaderOps
      rw [m_dup, m_push, m_push, m_within, hDec, m_verify_t, m_swap, m_push, Stack.Eval.runOps_nil]
    unfold powBodyOps
    change runOps (powHeaderOps ++ (List.range 32).flatMap powIterOps ++ [.nip, .nip])
      { s0 with stack := .vBigint exp :: .vBigint base :: rest } = _
    rw [runOps_append, runOps_append, hHead]
    dsimp only
    rw [runOps_powLoop base exp hLo 32 _ rest rfl]
    dsimp only
    have hMin : min exp.toNat 32 = exp.toNat := by omega
    rw [hMin, m_nip, m_nip, Stack.Eval.runOps_nil]
  · intro hOut
    cases stk with | mk st alt o p pre =>
    simp only at hStk; subst hStk
    let s0 : StackState := { stack := [], altstack := alt, outputs := o, props := p, preimage := pre }
    have hNotIn : ¬((0 : Int) ≤ exp ∧ exp < 33) := by omega
    have hDec : decide ((0 : Int) ≤ exp ∧ exp < 33) = false := decide_eq_false hNotIn
    refine ⟨.assertFailed, ?_⟩
    unfold powBodyOps
    change runOps (powHeaderOps ++ (List.range 32).flatMap powIterOps ++ [.nip, .nip])
      { s0 with stack := .vBigint exp :: .vBigint base :: rest } = _
    rw [runOps_append, runOps_append]
    have hErr : runOps powHeaderOps { s0 with stack := .vBigint exp :: .vBigint base :: rest } =
        .error .assertFailed := by
      unfold powHeaderOps
      rw [m_dup, m_push, m_push, m_within, hDec, m_verify_f]
    rw [hErr]

/-! ## 3. `sqrt(n)` (R-169) -/

private def sqrtIterOps : List StackOp :=
  [ .over, .over, .opcode "OP_DIV", .over, .opcode "OP_ADD",
    .push (.bigint 2), .opcode "OP_DIV", .opcode "OP_MIN" ]

private def sqrtNewtonOps : List StackOp :=
  .opcode "OP_DUP" :: ((List.range 256).flatMap (fun _ => sqrtIterOps)) ++ [.nip]

private def sqrtBodyOps : List StackOp :=
  [ .opcode "OP_DUP", .push (.bigint 0), .opcode "OP_GREATERTHANOREQUAL", .opcode "OP_VERIFY",
    .opcode "OP_SIZE", .push (.bigint 63), .opcode "OP_LESSTHAN", .opcode "OP_VERIFY",
    .opcode "OP_DUP", .ifOp sqrtNewtonOps none ]

private theorem structureFlatIfs_sqrtBodyOps :
    structureFlatIfs sqrtBodyOps = some sqrtBodyOps := by
  have hPre : structureFlatIfs
      [ .opcode "OP_DUP", .push (.bigint 0), .opcode "OP_GREATERTHANOREQUAL", .opcode "OP_VERIFY",
        .opcode "OP_SIZE", .push (.bigint 63), .opcode "OP_LESSTHAN", .opcode "OP_VERIFY",
        .opcode "OP_DUP" ] = some _ :=
    structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])
  have hNoNewt : noFlatIfTokens sqrtNewtonOps = true := by
    have hEq : sqrtNewtonOps = [.opcode "OP_DUP"] ++ ((List.range 256).flatMap (fun _ => sqrtIterOps)) ++ [.nip] := rfl
    rw [hEq, noFlatIfTokens_append, noFlatIfTokens_append,
      noFlatIfTokens_flatMap_range (fun _ => by simp [sqrtIterOps, noFlatIfTokens])]
    simp [noFlatIfTokens]
  exact structureFlatIfs_append hPre (structureFlatIfs_ifOp_none_of_noFlat hNoNewt)

private theorem sqrtStep_pos {n g : Int} (hn : 1 ≤ n) (hg : 1 ≤ g) :
    1 ≤ min g ((n / g + g) / 2) := by
  have hDivNonNeg : 0 ≤ n / g := Int.ediv_nonneg (by omega) (by omega)
  by_cases h1 : g = 1
  · subst h1
    have hD1 : n / 1 = n := Int.ediv_one n
    have hGe2 : 2 ≤ n / 1 + 1 := by omega
    have hDiv2 : 1 ≤ (n / 1 + 1) / 2 := by omega
    omega
  · have hGe2 : 2 ≤ n / g + g := by omega
    have hDiv2 : 1 ≤ (n / g + g) / 2 := by omega
    omega

private theorem runOps_sqrtIter_step (n g : Int) (hn : 1 ≤ n) (hg : 1 ≤ g)
    (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint g :: .vBigint n :: rest) :
    runOps sqrtIterOps stk =
      .ok { stk with stack := .vBigint (min g ((n / g + g) / 2)) :: .vBigint n :: rest } := by
  cases stk with | mk st alt o p pre =>
  simp only at hStk; subst hStk
  let s0 : StackState := { stack := [], altstack := alt, outputs := o, props := p, preimage := pre }
  change runOps sqrtIterOps { s0 with stack := .vBigint g :: .vBigint n :: rest } = _
  unfold sqrtIterOps
  have hDivNonNeg : 0 ≤ n / g := Int.ediv_nonneg (by omega) (by omega)
  rw [m_over, m_over, m_div _ _ _ _ _ (by omega) (by omega), m_over, m_add, m_push,
      m_div _ _ _ _ _ (by omega) (by omega), m_min, Stack.Eval.runOps_nil]

private theorem runOps_sqrtLoop (n : Int) (hn : 1 ≤ n) :
    ∀ (k : Nat) (g : Int), 1 ≤ g →
      ∀ (stk : StackState) (rest : List Value),
        stk.stack = .vBigint g :: .vBigint n :: rest →
        runOps ((List.range k).flatMap (fun _ => sqrtIterOps)) stk =
          .ok { stk with stack := .vBigint (ANF.Eval.sqrtNewtonLoop n k g) :: .vBigint n :: rest }
  | 0, g, _, stk, rest, hStk => by
      cases stk; simp only at hStk; subst hStk
      simp [ANF.Eval.sqrtNewtonLoop, runOps]
  | k + 1, g, hg, stk, rest, hStk => by
      have hRange : (List.range (k + 1)).flatMap (fun _ => sqrtIterOps) =
          sqrtIterOps ++ (List.range k).flatMap (fun _ => sqrtIterOps) := by
        rw [List.range_succ_eq_map, List.flatMap_cons, List.flatMap_map]
      rw [hRange, runOps_append, runOps_sqrtIter_step n g hn hg stk rest hStk]
      dsimp only
      exact runOps_sqrtLoop n hn k (min g ((n / g + g) / 2)) (sqrtStep_pos hn hg) _ rest rfl

private theorem runOps_sqrtBody (n : Int) (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint n :: rest) :
    (0 ≤ n ∧ (encodeMinimalLE n).size < 63 →
      runOps sqrtBodyOps stk =
        .ok { stk with stack := .vBigint (if n == 0 then 0 else ANF.Eval.sqrtNewtonLoop n 256 n) :: rest }) ∧
    (¬(0 ≤ n ∧ (encodeMinimalLE n).size < 63) →
      ∃ e, runOps sqrtBodyOps stk = .error e) := by
  constructor
  · intro ⟨hGe0, hSz⟩
    cases stk with | mk st alt o p pre =>
    simp only at hStk; subst hStk
    let s0 : StackState := { stack := [], altstack := alt, outputs := o, props := p, preimage := pre }
    have hDec1 : decide (n ≥ 0) = true := decide_eq_true hGe0
    have hDec2 : decide (((encodeMinimalLE n).size : Int) < 63) = true :=
      decide_eq_true (by omega)
    have hPre : runOps
        [ .opcode "OP_DUP", .push (.bigint 0), .opcode "OP_GREATERTHANOREQUAL", .opcode "OP_VERIFY",
          .opcode "OP_SIZE", .push (.bigint 63), .opcode "OP_LESSTHAN", .opcode "OP_VERIFY",
          .opcode "OP_DUP" ]
        { s0 with stack := .vBigint n :: rest } =
        .ok { s0 with stack := .vBigint n :: .vBigint n :: rest } := by
      rw [m_dup, m_push, m_gte, hDec1, m_verify_t, m_size_int, m_push, m_lt, hDec2, m_verify_t,
          m_dup, Stack.Eval.runOps_nil]
    change runOps
        ([ .opcode "OP_DUP", .push (.bigint 0), .opcode "OP_GREATERTHANOREQUAL", .opcode "OP_VERIFY",
           .opcode "OP_SIZE", .push (.bigint 63), .opcode "OP_LESSTHAN", .opcode "OP_VERIFY",
           .opcode "OP_DUP" ] ++ [.ifOp sqrtNewtonOps none])
        { s0 with stack := .vBigint n :: rest } = _
    rw [runOps_append, hPre]
    dsimp only
    by_cases hZero : n = 0
    · subst hZero
      have hBoolF : asBool? (.vBigint 0) = some false := by simp [asBool?]
      unfold runOps
      simp only [StackState.pop?, hBoolF, beq_self_eq_true, ↓reduceIte]
      rw [Stack.Eval.runOps_nil]
    · have hGe1 : 1 ≤ n := by omega
      have hBeq0 : (n == 0) = false := beq_false_of_ne hZero
      have hBoolT : asBool? (.vBigint n) = some true := by simp [asBool?, hZero]
      have hNewt : runOps sqrtNewtonOps { s0 with stack := .vBigint n :: rest } =
          .ok { s0 with stack := .vBigint (ANF.Eval.sqrtNewtonLoop n 256 n) :: rest } := by
        have hEq : sqrtNewtonOps = [.opcode "OP_DUP"] ++ ((List.range 256).flatMap (fun _ => sqrtIterOps)) ++ [.nip] := rfl
        rw [hEq, runOps_append, runOps_append]
        have hDup : runOps [.opcode "OP_DUP"] { s0 with stack := .vBigint n :: rest } =
            .ok { s0 with stack := .vBigint n :: .vBigint n :: rest } := by
          rw [m_dup, Stack.Eval.runOps_nil]
        rw [hDup]; dsimp only
        rw [runOps_sqrtLoop n hGe1 256 n hGe1 _ rest rfl]; dsimp only
        rw [m_nip, Stack.Eval.runOps_nil]
      simp only [hBeq0, Bool.false_eq_true, ↓reduceIte]
      unfold runOps
      simp only [StackState.pop?, hBoolT, hNewt]
      rw [Stack.Eval.runOps_nil]
  · intro hOut
    cases stk with | mk st alt o p pre =>
    simp only at hStk; subst hStk
    let s0 : StackState := { stack := [], altstack := alt, outputs := o, props := p, preimage := pre }
    refine ⟨.assertFailed, ?_⟩
    change runOps sqrtBodyOps { s0 with stack := .vBigint n :: rest } = _
    unfold sqrtBodyOps
    rw [m_dup, m_push, m_gte]
    by_cases hGe0 : 0 ≤ n
    · have hDec1 : decide (n ≥ 0) = true := decide_eq_true hGe0
      have hDec2 : decide (((encodeMinimalLE n).size : Int) < 63) = false :=
        decide_eq_false (by omega)
      rw [hDec1, m_verify_t, m_size_int, m_push, m_lt, hDec2, m_verify_f]
    · have hDec1 : decide (n ≥ 0) = false := decide_eq_false (by omega)
      rw [hDec1, m_verify_f]

/-! ## 4. `gcd(a, b)` (N-029) -/

private def gcdHeaderOps : List StackOp :=
  [ .opcode "OP_ABS", .swap, .opcode "OP_ABS", .swap ]

private def gcdIterOps : List StackOp :=
  [ .opcode "OP_DUP", .opcode "OP_0NOTEQUAL",
    .ifOp [.opcode "OP_TUCK", .opcode "OP_MOD"] none ]

private def gcdBodyOps : List StackOp :=
  gcdHeaderOps ++ (List.range 256).flatMap (fun _ => gcdIterOps) ++
    [.opcode "OP_NOT", .opcode "OP_VERIFY"]

private theorem structureFlatIfs_gcdIterOps :
    structureFlatIfs gcdIterOps = some gcdIterOps := by
  have h1 : structureFlatIfs [.opcode "OP_DUP", .opcode "OP_0NOTEQUAL"] =
      some [.opcode "OP_DUP", .opcode "OP_0NOTEQUAL"] :=
    structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])
  have h2 : structureFlatIfs [.ifOp [.opcode "OP_TUCK", .opcode "OP_MOD"] none] =
      some [.ifOp [.opcode "OP_TUCK", .opcode "OP_MOD"] none] :=
    structureFlatIfs_ifOp_none_of_noFlat (by simp [noFlatIfTokens])
  exact structureFlatIfs_append h1 h2

private theorem structureFlatIfs_gcdBodyOps :
    structureFlatIfs gcdBodyOps = some gcdBodyOps :=
  structureFlatIfs_append
    (structureFlatIfs_append
      (structureFlatIfs_of_noFlatIfTokens (by simp [gcdHeaderOps, noFlatIfTokens]))
      (structureFlatIfs_flatMap_range (fun _ => structureFlatIfs_gcdIterOps) 256))
    (structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens]))

private theorem runOps_gcdIter_step (x y : Int) (hx : 0 ≤ x) (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint y :: .vBigint x :: rest) :
    let stNext : List Value :=
      if y ≠ 0 then .vBigint (x % y) :: .vBigint y :: rest
      else .vBigint y :: .vBigint x :: rest
    runOps gcdIterOps stk = .ok { stk with stack := stNext } := by
  dsimp only
  cases stk with | mk st alt o p pre =>
  simp only at hStk; subst hStk
  let s0 : StackState := { stack := [], altstack := alt, outputs := o, props := p, preimage := pre }
  change runOps gcdIterOps { s0 with stack := .vBigint y :: .vBigint x :: rest } = _
  unfold gcdIterOps
  rw [m_dup, m_0neq]
  by_cases hy : y ≠ 0
  · have hDec : decide (y ≠ 0) = true := decide_eq_true hy
    rw [if_pos hy, hDec]
    have hIfBody : runOps [.opcode "OP_TUCK", .opcode "OP_MOD"]
        { s0 with stack := .vBigint y :: .vBigint x :: rest } =
        .ok { s0 with stack := .vBigint (x % y) :: .vBigint y :: rest } := by
      rw [m_opTuck, m_mod _ _ _ _ _ hx hy, Stack.Eval.runOps_nil]
    unfold runOps
    simp only [StackState.pop?, asBool?, hIfBody]
    rw [Stack.Eval.runOps_nil]
  · have hDec : decide (y ≠ 0) = false := decide_eq_false hy
    rw [if_neg hy, hDec]
    unfold runOps
    simp only [StackState.pop?, asBool?]
    rw [Stack.Eval.runOps_nil]

private theorem runOps_gcdLoop :
    ∀ (k : Nat) (x y : Int), 0 ≤ x → 0 ≤ y →
      ∀ (stk : StackState) (rest : List Value),
        stk.stack = .vBigint y :: .vBigint x :: rest →
        let res := ANF.Eval.gcdEuclidLoop k x y
        runOps ((List.range k).flatMap (fun _ => gcdIterOps)) stk =
          .ok { stk with stack := .vBigint res.2 :: .vBigint res.1 :: rest }
  | 0, x, y, _, _, stk, rest, hStk => by
      cases stk; simp only at hStk; subst hStk
      simp [ANF.Eval.gcdEuclidLoop, runOps]
  | k + 1, x, y, hx, hy0, stk, rest, hStk => by
      dsimp only
      have hRange : (List.range (k + 1)).flatMap (fun _ => gcdIterOps) =
          gcdIterOps ++ (List.range k).flatMap (fun _ => gcdIterOps) := by
        rw [List.range_succ_eq_map, List.flatMap_cons, List.flatMap_map]
      rw [hRange, runOps_append, runOps_gcdIter_step x y hx stk rest hStk]
      dsimp only
      by_cases hy : y ≠ 0
      · rw [if_pos hy]; unfold ANF.Eval.gcdEuclidLoop; rw [if_pos hy]
        have hModNonNeg : 0 ≤ x % y := Int.emod_nonneg x hy
        exact runOps_gcdLoop k y (x % y) hy0 hModNonNeg { stk with stack := .vBigint (x % y) :: .vBigint y :: rest } rest rfl
      · rw [if_neg hy]; unfold ANF.Eval.gcdEuclidLoop; rw [if_neg hy]
        exact runOps_gcdLoop k x y hx hy0 { stk with stack := .vBigint y :: .vBigint x :: rest } rest rfl

private theorem runOps_gcdBody (a b : Int) (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint b :: .vBigint a :: rest) :
    let res := ANF.Eval.gcdEuclidLoop 256 (Int.ofNat a.natAbs) (Int.ofNat b.natAbs)
    (res.2 = 0 → runOps gcdBodyOps stk = .ok { stk with stack := .vBigint res.1 :: rest }) ∧
    (res.2 ≠ 0 → ∃ e, runOps gcdBodyOps stk = .error e) := by
  dsimp only
  cases stk with | mk st alt o p pre =>
  simp only at hStk; subst hStk
  let s0 : StackState := { stack := [], altstack := alt, outputs := o, props := p, preimage := pre }
  let res := ANF.Eval.gcdEuclidLoop 256 (Int.ofNat a.natAbs) (Int.ofNat b.natAbs)
  have hHead : runOps gcdHeaderOps { s0 with stack := .vBigint b :: .vBigint a :: rest } =
      .ok { s0 with stack := .vBigint (Int.ofNat b.natAbs) :: .vBigint (Int.ofNat a.natAbs) :: rest } := by
    unfold gcdHeaderOps
    rw [m_abs, m_swap, m_abs, m_swap, Stack.Eval.runOps_nil]
  have hPre :
      runOps gcdBodyOps { s0 with stack := .vBigint b :: .vBigint a :: rest } =
      runOps [.opcode "OP_NOT", .opcode "OP_VERIFY"]
        { s0 with stack := .vBigint res.2 :: .vBigint res.1 :: rest } := by
    unfold gcdBodyOps
    rw [runOps_append, runOps_append, hHead]
    dsimp only
    rw [runOps_gcdLoop 256 (Int.ofNat a.natAbs) (Int.ofNat b.natAbs)
      (Int.natCast_nonneg _) (Int.natCast_nonneg _)
      { s0 with stack := .vBigint (Int.ofNat b.natAbs) :: .vBigint (Int.ofNat a.natAbs) :: rest } rest rfl]
  constructor
  · intro hZero
    rw [hPre, hZero]
    simp [runOps, stepNonIf, runOpcode, StackState.pop?, StackState.push, asBool?, res, s0]
  · intro hNe
    rw [hPre]
    refine ⟨.assertFailed, ?_⟩
    have hDecF : decide (res.2 = 0) = false := decide_eq_false hNe
    simp [runOps, stepNonIf, runOpcode, StackState.pop?, StackState.push, asBool?, hDecF]

/-! ## 5. `log2(n)` (N-103) — Exact `⌊log2(n)⌋` Bridge Proof -/

private def log2HeadOpsS : List StackOp :=
  [ .opcode "OP_BIN2NUM", .opcode "OP_DUP", .push (.bigint 0),
    .opcode "OP_GREATERTHAN", .opcode "OP_VERIFY", .opcode "OP_SIZE",
    .opcode "OP_1SUB", .opcode "OP_TUCK", .opcode "OP_SPLIT",
    .opcode "OP_NIP", .opcode "OP_BIN2NUM", .opcode "OP_SWAP",
    .push (.bigint 8), .opcode "OP_MUL", .opcode "OP_1SUB" ]

private def log2ScanOpsS (c : Int) : List StackOp :=
  [ .opcode "OP_OVER", .push (.bigint c), .opcode "OP_GREATERTHANOREQUAL", .opcode "OP_ADD" ]

private def log2BodyOpsS : List StackOp :=
  log2HeadOpsS ++ ([1, 2, 4, 8, 16, 32, 64].flatMap log2ScanOpsS) ++ [.opcode "OP_NIP"]

private def log2ScanCount (t : Int) : Int :=
  (if decide (t ≥ 1) then 1 else 0) +
  (if decide (t ≥ 2) then 1 else 0) +
  (if decide (t ≥ 4) then 1 else 0) +
  (if decide (t ≥ 8) then 1 else 0) +
  (if decide (t ≥ 16) then 1 else 0) +
  (if decide (t ≥ 32) then 1 else 0) +
  (if decide (t ≥ 64) then 1 else 0)

private theorem natLog2_step (k : Nat) (hk : 2 ≤ k) :
    Nat.log2 k = Nat.log2 (k / 2) + 1 := by
  rw [Nat.log2_def]; simp [hk]

private theorem natLog2_div256 (m : Nat) (h : 256 ≤ m) :
    Nat.log2 m = 8 + Nat.log2 (m / 256) := by
  have h1 : 2 ≤ m := by omega
  have h2 : 2 ≤ m / 2 := by omega
  have h3 : 2 ≤ m / 2 / 2 := by omega
  have h4 : 2 ≤ m / 2 / 2 / 2 := by omega
  have h5 : 2 ≤ m / 2 / 2 / 2 / 2 := by omega
  have h6 : 2 ≤ m / 2 / 2 / 2 / 2 / 2 := by omega
  have h7 : 2 ≤ m / 2 / 2 / 2 / 2 / 2 / 2 := by omega
  have h8 : 2 ≤ m / 2 / 2 / 2 / 2 / 2 / 2 / 2 := by omega
  rw [natLog2_step m h1, natLog2_step (m / 2) h2, natLog2_step _ h3, natLog2_step _ h4,
      natLog2_step _ h5, natLog2_step _ h6, natLog2_step _ h7, natLog2_step _ h8]
  have hDiv : m / 2 / 2 / 2 / 2 / 2 / 2 / 2 / 2 = m / 256 := by omega
  rw [hDiv]; omega

private theorem absToBytesLE_zero : absToBytesLE 0 = [] := by
  unfold absToBytesLE; simp

private theorem absToBytesLE_pos_eq (m : Nat) (hm : m ≠ 0) :
    absToBytesLE m = UInt8.ofNat (m &&& 0xff) :: absToBytesLE (m / 256) := by
  have hShr : m >>> 8 = m / 256 := by simp [Nat.shiftRight_eq_div_pow]
  rw [← hShr]
  conv => lhs; rw [absToBytesLE, dif_neg hm]

private theorem absToBytesLE_pos_shape :
    ∀ (m : Nat), 0 < m →
      ∃ (body : List UInt8) (last : UInt8),
        absToBytesLE m = body ++ [last] ∧
        0 < last.toNat ∧
        Nat.log2 m = 8 * body.length + Nat.log2 last.toNat := by
  intro m
  induction m using Nat.strongRecOn with
  | ind m ih =>
      intro hm
      have hNe0 : m ≠ 0 := by omega
      by_cases hSmall : m < 256
      · have hDiv0 : m / 256 = 0 := Nat.div_eq_of_lt hSmall
        have hEq : absToBytesLE m = [UInt8.ofNat (m &&& 0xff)] := by
          rw [absToBytesLE_pos_eq m hNe0, hDiv0, absToBytesLE_zero]
        have hAnd : m &&& 0xff = m := by
          have : m &&& (2 ^ 8 - 1) = m % 2 ^ 8 := Nat.and_two_pow_sub_one_eq_mod m 8
          simpa [Nat.mod_eq_of_lt hSmall] using this
        have hToNat : (UInt8.ofNat (m &&& 0xff)).toNat = m := by
          rw [hAnd]; simp [Nat.mod_eq_of_lt hSmall]
        refine ⟨[], UInt8.ofNat (m &&& 0xff), hEq, by omega, ?_⟩
        rw [hToNat]; simp
      · have hGe256 : 256 ≤ m := by omega
        have hPos' : 0 < m / 256 := by omega
        have hLt' : m / 256 < m := by omega
        obtain ⟨body', last, hRec, hLastPos, hLog'⟩ := ih (m / 256) hLt' hPos'
        have hEq : absToBytesLE m = (UInt8.ofNat (m &&& 0xff) :: body') ++ [last] := by
          rw [absToBytesLE_pos_eq m hNe0, hRec]; rfl
        refine ⟨UInt8.ofNat (m &&& 0xff) :: body', last, hEq, hLastPos, ?_⟩
        rw [natLog2_div256 m hGe256, hLog']
        simp only [List.length_cons]; omega

private theorem byteArray_extract_last (xs : List UInt8) (b : UInt8) :
    (ByteArray.mk (xs ++ [b]).toArray).extract xs.length (xs.length + 1) = ByteArray.mk #[b] := by
  apply ByteArray.ext
  have hSub : xs.length + 1 - xs.length = 1 := by omega
  have hdata : ((ByteArray.mk (xs ++ [b]).toArray).extract xs.length (xs.length + 1)).data =
      (xs ++ [b]).toArray.extract xs.length (xs.length + 1) := by
    unfold ByteArray.extract ByteArray.copySlice
    simp only [hSub]
    change #[].extract 0 0 ++ (xs ++ [b]).toArray.extract xs.length (xs.length + 1) ++ #[].extract _ = _
    simp
  rw [hdata]
  apply Array.toList_inj.mp
  rw [Array.toList_extract]
  simp [List.extract]

private theorem uint8_lt128_of_sign0 (b : UInt8) (h : (b &&& 0x80) = 0) : b.toNat < 128 := by
  have hBit : (b.toNat &&& 128) = 0 := by
    have := congrArg UInt8.toNat h
    simpa [UInt8.toNat_and] using this
  have hT7 : (b.toNat &&& 128).testBit 7 = false := by rw [hBit]; rfl
  rw [Nat.testBit_and] at hT7
  have h128 : (128 : Nat).testBit 7 = true := by decide
  rw [h128, Bool.and_true] at hT7
  rw [Nat.testBit_eq_decide_div_mod_eq] at hT7
  simp only [decide_eq_false_iff_not] at hT7
  have hLt := b.toNat_lt
  change ¬(b.toNat / 128 % 2 = 1) at hT7
  omega

private theorem uint8_ge128_of_sign1 (b : UInt8) (h : (b &&& 0x80) ≠ 0) : 128 ≤ b.toNat := by
  exact Nat.le_of_not_lt fun hLt128 => h <| by
    have hZeroNat : (b.toNat &&& 128) = 0 := by
      apply Nat.eq_of_testBit_eq
      intro i
      rw [Nat.testBit_and, Nat.zero_testBit]
      by_cases hi : i = 7
      · subst hi
        rw [Nat.testBit_eq_decide_div_mod_eq]
        have : b.toNat / 2 ^ 7 = 0 := Nat.div_eq_of_lt (by simpa using hLt128)
        simp [this]
      · have h128i : (128 : Nat).testBit i = false := by
          have hPow : (128 : Nat) = 2 ^ 7 := rfl
          rw [hPow, Nat.testBit_two_pow]
          simp [Ne.symm hi]
        rw [h128i, Bool.and_false]
    have hToNat : (b &&& 0x80).toNat = (0 : UInt8).toNat := by
      rw [UInt8.toNat_and]; exact hZeroNat
    exact UInt8.toNat_inj.mp hToNat

private theorem decodeMinimalLE_single_byte (b : UInt8) (hSign : (b &&& 0x80) = 0) :
    decodeMinimalLE (ByteArray.mk #[b]) = (b.toNat : Int) := by
  unfold decodeMinimalLE
  rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
  have hA : (ByteArray.mk #[b]).data.toList = [b] := rfl
  rw [hA]
  simp only [List.reverse_cons, List.reverse_nil, List.nil_append, hSign, ne_eq, not_true_eq_false,
    decide_false, Bool.false_eq_true, ↓reduceIte, decodeMagnitudeLE]
  have hLt128 := uint8_lt128_of_sign0 b hSign
  have hMask : (b &&& 0x7f).toNat = b.toNat := by
    rw [UInt8.toNat_and]
    have : b.toNat &&& (2 ^ 7 - 1) = b.toNat % 2 ^ 7 := Nat.and_two_pow_sub_one_eq_mod b.toNat 7
    simpa [Nat.mod_eq_of_lt hLt128] using this
  simp [hMask]

private theorem natLog2_bounds_eq {k r : Nat} (hLo : 2 ^ r ≤ k) (hHi : k < 2 ^ (r + 1)) :
    Nat.log2 k = r := by
  induction r generalizing k with
  | zero =>
      have hk : k = 1 := by simp at hLo hHi; omega
      subst hk; decide
  | succ r ih =>
      have h2 : 2 ≤ k := by
        have : 2 ≤ 2 ^ (r + 1) := by
          have := Nat.pow_le_pow_right (by omega : 1 ≤ 2) (by omega : 1 ≤ r + 1)
          simpa using this
        omega
      rw [natLog2_step k h2]
      have hLo' : 2 ^ r ≤ k / 2 := by
        have : 2 ^ (r + 1) = 2 ^ r * 2 := Nat.pow_succ 2 r
        omega
      have hHi' : k / 2 < 2 ^ (r + 1) := by
        have : 2 ^ (r + 2) = 2 ^ (r + 1) * 2 := Nat.pow_succ 2 (r + 1)
        omega
      rw [ih hLo' hHi']

private theorem log2ScanCount_eq_natLog2 (k : Nat) (hLo : 1 ≤ k) (hHi : k < 128) :
    log2ScanCount (k : Int) - 1 = (Nat.log2 k : Int) := by
  unfold log2ScanCount
  by_cases h1 : k < 2
  · rw [natLog2_bounds_eq (r := 0) (by omega) (by omega)]
    simp [show (k : Int) ≥ 1 by omega, show ¬((k : Int) ≥ 2) by omega,
      show ¬((k : Int) ≥ 4) by omega, show ¬((k : Int) ≥ 8) by omega,
      show ¬((k : Int) ≥ 16) by omega, show ¬((k : Int) ≥ 32) by omega,
      show ¬((k : Int) ≥ 64) by omega]
  · by_cases h2 : k < 4
    · rw [natLog2_bounds_eq (r := 1) (by omega) (by omega)]
      simp [show (k : Int) ≥ 1 by omega, show (k : Int) ≥ 2 by omega,
        show ¬((k : Int) ≥ 4) by omega, show ¬((k : Int) ≥ 8) by omega,
        show ¬((k : Int) ≥ 16) by omega, show ¬((k : Int) ≥ 32) by omega,
        show ¬((k : Int) ≥ 64) by omega]
    · by_cases h3 : k < 8
      · rw [natLog2_bounds_eq (r := 2) (by omega) (by omega)]
        simp [show (k : Int) ≥ 1 by omega, show (k : Int) ≥ 2 by omega,
          show (k : Int) ≥ 4 by omega, show ¬((k : Int) ≥ 8) by omega,
          show ¬((k : Int) ≥ 16) by omega, show ¬((k : Int) ≥ 32) by omega,
          show ¬((k : Int) ≥ 64) by omega]
      · by_cases h4 : k < 16
        · rw [natLog2_bounds_eq (r := 3) (by omega) (by omega)]
          simp [show (k : Int) ≥ 1 by omega, show (k : Int) ≥ 2 by omega,
            show (k : Int) ≥ 4 by omega, show (k : Int) ≥ 8 by omega,
            show ¬((k : Int) ≥ 16) by omega, show ¬((k : Int) ≥ 32) by omega,
            show ¬((k : Int) ≥ 64) by omega]
        · by_cases h5 : k < 32
          · rw [natLog2_bounds_eq (r := 4) (by omega) (by omega)]
            simp [show (k : Int) ≥ 1 by omega, show (k : Int) ≥ 2 by omega,
              show (k : Int) ≥ 4 by omega, show (k : Int) ≥ 8 by omega,
              show (k : Int) ≥ 16 by omega, show ¬((k : Int) ≥ 32) by omega,
              show ¬((k : Int) ≥ 64) by omega]
          · by_cases h6 : k < 64
            · rw [natLog2_bounds_eq (r := 5) (by omega) (by omega)]
              simp [show (k : Int) ≥ 1 by omega, show (k : Int) ≥ 2 by omega,
                show (k : Int) ≥ 4 by omega, show (k : Int) ≥ 8 by omega,
                show (k : Int) ≥ 16 by omega, show (k : Int) ≥ 32 by omega,
                show ¬((k : Int) ≥ 64) by omega]
            · rw [natLog2_bounds_eq (r := 6) (by omega) (by omega)]
              simp [show (k : Int) ≥ 1 by omega, show (k : Int) ≥ 2 by omega,
                show (k : Int) ≥ 4 by omega, show (k : Int) ≥ 8 by omega,
                show (k : Int) ≥ 16 by omega, show (k : Int) ≥ 32 by omega,
                show (k : Int) ≥ 64 by omega]

private theorem log2Script_eq_natLog2 (n : Int) (hPos : 0 < n) :
    let bs := encodeMinimalLE n
    let t := decodeMinimalLE (bs.extract (bs.size - 1) bs.size)
    (((bs.size - 1 : Nat) : Int) * 8 - 1) + log2ScanCount t = (Nat.log2 n.toNat : Int) := by
  have hNe0 : n ≠ 0 := by omega
  have hNotNeg : ¬(n < 0) := by omega
  have hAbsPos : 0 < n.natAbs := Int.natAbs_pos.mpr hNe0
  have hToNat : n.toNat = n.natAbs := by omega
  obtain ⟨body, last, hAbs, hLastPos, hLogAbs⟩ := absToBytesLE_pos_shape n.natAbs hAbsPos
  have hRev : (absToBytesLE n.natAbs).reverse = last :: body.reverse := by
    rw [hAbs, List.reverse_append]; rfl
  have hRevRev : body.reverse.reverse = body := List.reverse_reverse body
  dsimp only
  rw [hToNat, hLogAbs]
  unfold encodeMinimalLE
  rw [if_neg hNe0]
  dsimp only
  rw [hRev]
  dsimp only
  rw [hRevRev]
  by_cases hHigh : last &&& 0x80 ≠ 0
  · rw [if_pos hHigh, if_neg hNotNeg]
    have hApp : body ++ [last, 0x00] = (body ++ [last]) ++ [0x00] := by simp [List.append_assoc]
    rw [hApp]
    have hSz' : (ByteArray.mk ((body ++ [last]) ++ [0x00]).toArray).size = (body ++ [last]).length + 1 := by
      change ((body ++ [last]) ++ [0x00]).toArray.size = _
      simp
    rw [hSz', Nat.add_sub_cancel, byteArray_extract_last (body ++ [last]) 0x00]
    have hDec0 : decodeMinimalLE (ByteArray.mk #[0x00]) = 0 := by
      simpa using decodeMinimalLE_single_byte 0x00 (by decide)
    have hScan0 : log2ScanCount 0 = 0 := by decide
    rw [hDec0, hScan0]
    have hLastGe128 := uint8_ge128_of_sign1 last hHigh
    rw [natLog2_bounds_eq (r := 7) (by omega) (by have := last.toNat_lt; omega)]
    simp only [List.length_append, List.length_singleton]; omega
  · have hSign0 : last &&& 0x80 = 0 := Classical.not_not.mp hHigh
    rw [if_neg hHigh, if_neg hNotNeg, hAbs]
    have hSz : (ByteArray.mk (body ++ [last]).toArray).size = body.length + 1 := by
      change (body ++ [last]).toArray.size = _
      simp
    rw [hSz, Nat.add_sub_cancel, byteArray_extract_last body last,
      decodeMinimalLE_single_byte last hSign0]
    have hLastLt128 := uint8_lt128_of_sign0 last hSign0
    have hSc := log2ScanCount_eq_natLog2 last.toNat hLastPos hLastLt128
    omega

private theorem runOps_log2Body (n : Int) (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint n :: rest) :
    (0 < n →
      runOps log2BodyOpsS stk =
        .ok { stk with stack := .vBigint (Int.ofNat (Nat.log2 n.toNat)) :: rest }) ∧
    (¬(0 < n) →
      ∃ e, runOps log2BodyOpsS stk = .error e) := by
  constructor
  · intro hPos
    cases stk with | mk st alt o p pre =>
    simp only at hStk; subst hStk
    let s0 : StackState := { stack := [], altstack := alt, outputs := o, props := p, preimage := pre }
    have hNe0 : n ≠ 0 := by omega
    have hNotNeg : ¬(n < 0) := by omega
    have hDecGt : decide (n > 0) = true := decide_eq_true hPos
    obtain ⟨body, last, hAbs, _, _⟩ := absToBytesLE_pos_shape n.natAbs (Int.natAbs_pos.mpr hNe0)
    have hRev : (absToBytesLE n.natAbs).reverse = last :: body.reverse := by
      rw [hAbs, List.reverse_append]; rfl
    have hSzPos : 0 < (encodeMinimalLE n).size := by
      unfold encodeMinimalLE
      rw [if_neg hNe0]; dsimp only
      rw [hRev]; dsimp only
      by_cases hH : last &&& 0x80 ≠ 0
      · rw [if_pos hH, if_neg hNotNeg]
        change 0 < (body.reverse.reverse ++ [last, 0x00]).toArray.size; simp
      · rw [if_neg hH, if_neg hNotNeg, hAbs]
        change 0 < (body ++ [last]).toArray.size; simp
    let s1 : Nat := (encodeMinimalLE n).size - 1
    have hIdxEq : ((encodeMinimalLE n).size : Int) - 1 = (s1 : Int) := by dsimp [s1]; omega
    have hLe : s1 ≤ (encodeMinimalLE n).size := Nat.sub_le _ _
    let topByte : Int := decodeMinimalLE ((encodeMinimalLE n).extract s1 (encodeMinimalLE n).size)
    let baseBits : Int := (s1 : Int) * 8 - 1
    have hHead : runOps log2HeadOpsS { s0 with stack := .vBigint n :: rest } =
        .ok { s0 with stack := .vBigint baseBits :: .vBigint topByte :: rest } := by
      unfold log2HeadOpsS
      rw [m_bin2num_int, m_dup, m_push, m_gt, hDecGt, m_verify_t, m_size_int, m_1sub, hIdxEq,
          m_opTuck, m_split_int _ _ _ _ _ hLe, m_opNip, m_bin2num_bytes, m_opSwap, m_push,
          m_mul, m_1sub, Stack.Eval.runOps_nil]
    have hScanStep : ∀ (c b : Int),
        let nextB : Int := b + if decide (topByte ≥ c) then 1 else 0
        runOps (log2ScanOpsS c) { s0 with stack := .vBigint b :: .vBigint topByte :: rest } =
          .ok { s0 with stack := .vBigint nextB :: .vBigint topByte :: rest } := by
      intro c b; dsimp only
      unfold log2ScanOpsS
      rw [m_opOver, m_push, m_gte, m_add_bool, Stack.Eval.runOps_nil]
    unfold log2BodyOpsS
    change runOps (log2HeadOpsS ++ ([1, 2, 4, 8, 16, 32, 64].flatMap log2ScanOpsS) ++ [.opcode "OP_NIP"])
      { s0 with stack := .vBigint n :: rest } = _
    rw [runOps_append, runOps_append, hHead]
    dsimp only
    simp only [List.flatMap_cons, List.flatMap_nil, List.append_nil]
    rw [runOps_append, hScanStep 1]; dsimp only
    rw [runOps_append, hScanStep 2]; dsimp only
    rw [runOps_append, hScanStep 4]; dsimp only
    rw [runOps_append, hScanStep 8]; dsimp only
    rw [runOps_append, hScanStep 16]; dsimp only
    rw [runOps_append, hScanStep 32]; dsimp only
    rw [hScanStep 64]; dsimp only
    rw [m_opNip, Stack.Eval.runOps_nil]
    have hFinal := log2Script_eq_natLog2 n hPos
    dsimp only at hFinal
    have hEqSum :
        baseBits + (if decide (topByte ≥ 1) then 1 else 0) +
        (if decide (topByte ≥ 2) then 1 else 0) +
        (if decide (topByte ≥ 4) then 1 else 0) +
        (if decide (topByte ≥ 8) then 1 else 0) +
        (if decide (topByte ≥ 16) then 1 else 0) +
        (if decide (topByte ≥ 32) then 1 else 0) +
        (if decide (topByte ≥ 64) then 1 else 0) =
        Int.ofNat (Nat.log2 n.toNat) := by
      unfold log2ScanCount at hFinal
      dsimp only [baseBits, topByte, s1]
      change _ = (Nat.log2 n.toNat : Int)
      omega
    rw [hEqSum]
  · intro hLe0
    cases stk with | mk st alt o p pre =>
    simp only at hStk; subst hStk
    let s0 : StackState := { stack := [], altstack := alt, outputs := o, props := p, preimage := pre }
    have hDecGt : decide (n > 0) = false := decide_eq_false (by omega)
    refine ⟨.assertFailed, ?_⟩
    unfold log2BodyOpsS
    change runOps (log2HeadOpsS ++ ([1, 2, 4, 8, 16, 32, 64].flatMap log2ScanOpsS) ++ [.opcode "OP_NIP"])
      { s0 with stack := .vBigint n :: rest } = _
    rw [runOps_append, runOps_append]
    have hErr : runOps log2HeadOpsS { s0 with stack := .vBigint n :: rest } =
        .error .assertFailed := by
      unfold log2HeadOpsS
      rw [m_bin2num_int, m_dup, m_push, m_gt, hDecGt, m_verify_f]
    rw [hErr]

/-! ## 6. `Lower.lowerValueP` Unfolding Lemmas -/

theorem lowerValueP_call_pow (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn base exp : String) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.call "pow" [base, exp]) rawSlots insideBranch arrayElems =
    (let (loadB, sm1) := Lower.loadRefOperand sm base [base, exp] idx lastUses outerProtected
     let (loadE, sm2) := Lower.loadRefOperand sm1 exp [base, exp] idx lastUses outerProtected
     (loadB ++ loadE ++ powBodyOps, (sm2.popN 2).push bn, localBindings)) := by
  unfold Lower.lowerValueP Lower.isExtractor
  simp only [show "pow".startsWith "extract" = false by decide +kernel,
    String.reduceEq, decide_false, Bool.false_or, Bool.false_eq_true, ↓reduceIte,
    powBodyOps, powHeaderOps, List.append_assoc]
  rfl

theorem lowerValueP_call_sqrt (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn n : String) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.call "sqrt" [n]) rawSlots insideBranch arrayElems =
    (let (loadN, sm1) := Lower.loadRefLive sm n idx lastUses outerProtected
     (loadN ++ sqrtBodyOps, (sm1.popN 1).push bn, localBindings)) := by
  unfold Lower.lowerValueP Lower.isExtractor
  simp only [show "sqrt".startsWith "extract" = false by decide +kernel,
    String.reduceEq, decide_false, Bool.false_or, Bool.false_eq_true, ↓reduceIte,
    sqrtBodyOps, sqrtNewtonOps, sqrtIterOps]

theorem lowerValueP_call_gcd (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn a b : String) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.call "gcd" [a, b]) rawSlots insideBranch arrayElems =
    (let (loadA, sm1) := Lower.loadRefOperand sm a [a, b] idx lastUses outerProtected
     let (loadB, sm2) := Lower.loadRefOperand sm1 b [a, b] idx lastUses outerProtected
     (loadA ++ loadB ++ gcdBodyOps, (sm2.popN 2).push bn, localBindings)) := by
  unfold Lower.lowerValueP Lower.isExtractor
  simp only [show "gcd".startsWith "extract" = false by decide +kernel,
    String.reduceEq, decide_false, Bool.false_or, Bool.false_eq_true, ↓reduceIte,
    gcdBodyOps, gcdHeaderOps, gcdIterOps, List.append_assoc]

theorem lowerValueP_call_log2 (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn n : String) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.call "log2" [n]) rawSlots insideBranch arrayElems =
    (let (loadN, sm1) := Lower.loadRefLive sm n idx lastUses outerProtected
     (loadN ++ log2BodyOpsS, (sm1.popN 1).push bn, localBindings)) := by
  unfold Lower.lowerValueP Lower.isExtractor
  simp only [show "log2".startsWith "extract" = false by decide +kernel,
    String.reduceEq, decide_false, Bool.false_or, Bool.false_eq_true, ↓reduceIte,
    log2BodyOpsS, log2HeadOpsS, List.append_assoc]
  rfl

/-! ## 7. Decidable Checker, Shape Theorem, and Full `SimResultS` Simulation -/

private def checkMath2 (idx : Nat) (lu : List (String × Nat))
    (outerProt : List String) (st : SCheckState) (bn a b : String) : Option SCheckState :=
  match st.sm.depth? a, lookupType st.γB a, lookupType st.γB b with
  | some da, some .tInt, some .tInt =>
      if st.tags[da]? == some .bind then
        let c1 := Lower.operandConsume lu outerProt a [a, b] idx
        let (_, sm1) := Lower.loadRefOperand st.sm a [a, b] idx lu outerProt
        let t1 := bringToTopSTags st.tags da c1
        match sm1.depth? b with
        | some db =>
            if t1[db]? == some .bind then
              let c2 := Lower.operandConsume lu outerProt b [a, b] idx
              let (_, sm2) := Lower.loadRefOperand sm1 b [a, b] idx lu outerProt
              let t2 := bringToTopSTags t1 db c2
              some { st with
                sm := (sm2.popN 2).push bn
                tags := .bind :: maskBindTags (sm2.popN 2) (t2.drop 2) bn
                γB := (bn, .tInt) :: st.γB }
            else none
        | none => none
      else none
  | _, _, _ => none

private def checkMath1 (idx : Nat) (lu : List (String × Nat))
    (outerProt : List String) (st : SCheckState) (bn x : String) : Option SCheckState :=
  match st.sm.depth? x, lookupType st.γB x with
  | some dx, some .tInt =>
      if st.tags[dx]? == some .bind then
        let c := !Lower.listContains outerProt x && Lower.isLastUse lu x idx
        let (_, sm1) := Lower.loadRefLive st.sm x idx lu outerProt
        let t1 := bringToTopSTags st.tags dx c
        some { st with
          sm := (sm1.popN 1).push bn
          tags := .bind :: maskBindTags (sm1.popN 1) (t1.drop 1) bn
          γB := (bn, .tInt) :: st.γB }
      else none
  | _, _ => none

/-- Decidable checker for stateful `pow`, `sqrt`, `gcd`, and `log2` calls. -/
def checkStatefulMath (idx : Nat) (lu : List (String × Nat))
    (outerProt : List String) (st : SCheckState) (bn func : String) (args : List String) :
    Option SCheckState :=
  if func == "pow" || func == "gcd" then
    match args with
    | [a, b] => checkMath2 idx lu outerProt st bn a b
    | _ => none
  else if func == "sqrt" || func == "log2" then
    match args with
    | [x] => checkMath1 idx lu outerProt st bn x
    | _ => none
  else none

private theorem checkMath2_sm_eq {idx : Nat} {lu : List (String × Nat)}
    {outerProt : List String} {st st' : SCheckState} {bn a b : String}
    (h : checkMath2 idx lu outerProt st bn a b = some st') :
    let sm1 := (Lower.loadRefOperand st.sm a [a, b] idx lu outerProt).2
    let sm2 := (Lower.loadRefOperand sm1 b [a, b] idx lu outerProt).2
    (sm2.popN 2).push bn = st'.sm ∧ st.localBindings = st'.localBindings := by
  unfold checkMath2 at h
  cases hDa : st.sm.depth? a with | none => simp [hDa] at h | some da =>
  cases hTa : lookupType st.γB a with | none => simp [hDa, hTa] at h | some ta =>
  cases ta with | tBytes | tBool => simp [hDa, hTa] at h | tInt =>
  cases hTb : lookupType st.γB b with | none => simp [hDa, hTa, hTb] at h | some tb =>
  cases tb with | tBytes | tBool => simp [hDa, hTa, hTb] at h | tInt =>
  simp only [hDa, hTa, hTb] at h
  split at h
  · cases hDb : (Lower.loadRefOperand st.sm a [a, b] idx lu outerProt).2.depth? b with
    | none => simp [hDb] at h
    | some db =>
        simp only [hDb] at h
        split at h
        · simp only [Option.some.injEq] at h; subst h; exact ⟨rfl, rfl⟩
        · simp at h
  · simp at h

private theorem checkMath1_sm_eq {idx : Nat} {lu : List (String × Nat)}
    {outerProt : List String} {st st' : SCheckState} {bn x : String}
    (h : checkMath1 idx lu outerProt st bn x = some st') :
    let sm1 := (Lower.loadRefLive st.sm x idx lu outerProt).2
    (sm1.popN 1).push bn = st'.sm ∧ st.localBindings = st'.localBindings := by
  unfold checkMath1 at h
  cases hDx : st.sm.depth? x with | none => simp [hDx] at h | some dx =>
  cases hTx : lookupType st.γB x with | none => simp [hDx, hTx] at h | some tx =>
  cases tx with | tBytes | tBool => simp [hDx, hTx] at h | tInt =>
  simp only [hDx, hTx] at h
  split at h
  · simp only [Option.some.injEq] at h; subst h; exact ⟨rfl, rfl⟩
  · simp at h

theorem lowerStateful_sm_struct_math
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lu : List (String × Nat))
    (outerProt : List String) (constInts : List (String × Int))
    (insideBranch : Bool) (arrayElems : List (String × List String))
    {st st' : SCheckState} {bn func : String} {args : List String}
    (hChk : checkStatefulMath idx lu outerProt st bn func args = some st') :
    let res := Lower.lowerValueP progMethods props budget idx lu outerProt
      st.localBindings constInts st.sm bn (.call func args) [] insideBranch arrayElems
    res.2.1 = st'.sm ∧ res.2.2 = st'.localBindings ∧
    ∃ opsS, structureFlatIfs res.1 = some opsS := by
  unfold checkStatefulMath at hChk
  by_cases h2 : (func == "pow" || func == "gcd") = true
  · simp only [h2, ↓reduceIte] at hChk
    cases args with
    | nil => cases hChk
    | cons a r1 =>
      cases r1 with
      | nil => cases hChk
      | cons b r2 =>
        cases r2 with
        | cons _ _ => cases hChk
        | nil =>
            obtain ⟨hSm, hLoc⟩ := checkMath2_sm_eq hChk
            have hLoadS : structureFlatIfs
                ((Lower.loadRefOperand st.sm a [a, b] idx lu outerProt).1 ++
                 (Lower.loadRefOperand (Lower.loadRefOperand st.sm a [a, b] idx lu outerProt).2 b [a, b] idx lu outerProt).1) = some _ :=
              structureFlatIfs_of_noFlatIfTokens (by
                rw [noFlatIfTokens_append, noFlatIfTokens_loadRefOperand, noFlatIfTokens_loadRefOperand]; rfl)
            simp only [Bool.or_eq_true, beq_iff_eq] at h2
            rcases h2 with rfl | rfl
            · rw [lowerValueP_call_pow]
              exact ⟨hSm, hLoc, _, structureFlatIfs_append hLoadS structureFlatIfs_powBodyOps⟩
            · rw [lowerValueP_call_gcd]
              exact ⟨hSm, hLoc, _, structureFlatIfs_append hLoadS structureFlatIfs_gcdBodyOps⟩
  · simp only [h2, Bool.false_eq_true, ↓reduceIte] at hChk
    by_cases h1 : (func == "sqrt" || func == "log2") = true
    · simp only [h1, ↓reduceIte] at hChk
      cases args with
      | nil => cases hChk
      | cons x r1 =>
        cases r1 with
        | cons _ _ => cases hChk
        | nil =>
            obtain ⟨hSm, hLoc⟩ := checkMath1_sm_eq hChk
            have hLoadS : structureFlatIfs (Lower.loadRefLive st.sm x idx lu outerProt).1 = some _ :=
              structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_loadRefLive ..)
            simp only [Bool.or_eq_true, beq_iff_eq] at h1
            rcases h1 with rfl | rfl
            · rw [lowerValueP_call_sqrt]
              exact ⟨hSm, hLoc, _, structureFlatIfs_append hLoadS structureFlatIfs_sqrtBodyOps⟩
            · rw [lowerValueP_call_log2]
              exact ⟨hSm, hLoc, _, structureFlatIfs_of_noFlatIfTokens (by
                rw [noFlatIfTokens_append, noFlatIfTokens_loadRefLive]
                simp [log2BodyOpsS, log2HeadOpsS, log2ScanOpsS, noFlatIfTokens])⟩
    · simp only [h1, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk

theorem sim_statefulBinding_math
    (progMethods : List ANFMethod) (props : List ANFProperty) (usesCode : Bool)
    (cp : ByteArray) (γP : List (String × ValType))
    (budget idx : Nat) (lu : List (String × Nat))
    (outerProt : List String) (constInts : List (String × Int))
    (insideBranch : Bool) (arrayElems : List (String × List String))
    {st st' : SCheckState} {bn func : String} {args : List String}
    {anf : ANF.Eval.State} {stk : StackState}
    (hChk : checkStatefulMath idx lu outerProt st bn func args = some st')
    (hInv : SStateInv props cp γP st.γProp st.sm st.tags st.untouched st.γB anf stk) :
    let res := Lower.lowerValueP progMethods props budget idx lu outerProt
      st.localBindings constInts st.sm bn (.call func args) [] insideBranch arrayElems
    res.2.1 = st'.sm ∧ res.2.2 = st'.localBindings ∧
    ∃ opsS, structureFlatIfs res.1 = some opsS ∧
    SimResultS props cp γP st'
      (do let (val, s1) ← ANF.Eval.evalValuePS props usesCode cp progMethods anf (.call func args)
          .ok (s1.addBinding bn val))
      (runOps opsS stk) := by
  unfold checkStatefulMath at hChk
  by_cases h2 : (func == "pow" || func == "gcd") = true
  · simp only [h2, ↓reduceIte] at hChk
    cases args with
    | nil => cases hChk
    | cons a r1 =>
      cases r1 with
      | nil => cases hChk
      | cons b r2 =>
        cases r2 with
        | cons _ _ => cases hChk
        | nil =>
            unfold checkMath2 at hChk
            cases hDa : st.sm.depth? a with | none => simp [hDa] at hChk | some da =>
            cases hTa : lookupType st.γB a with | none => simp [hDa, hTa] at hChk | some ta =>
            cases ta with | tBytes | tBool => simp [hDa, hTa] at hChk | tInt =>
            cases hTb : lookupType st.γB b with | none => simp [hDa, hTa, hTb] at hChk | some tb =>
            cases tb with | tBytes | tBool => simp [hDa, hTa, hTb] at hChk | tInt =>
            simp only [hDa, hTa, hTb] at hChk
            by_cases hTga : (st.tags[da]? == some .bind) = true
            · simp only [hTga, ↓reduceIte] at hChk
              let c1 := Lower.operandConsume lu outerProt a [a, b] idx
              let sm1 := (Lower.loadRefOperand st.sm a [a, b] idx lu outerProt).2
              let t1 := bringToTopSTags st.tags da c1
              cases hDb : sm1.depth? b with
              | none => simp [sm1, hDb] at hChk
              | some db =>
                  simp only [sm1, hDb] at hChk
                  by_cases hTgb : (t1[db]? == some .bind) = true
                  · simp only [t1, c1, hTgb, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                    obtain ⟨va, hLa, hSha, hMa⟩ := hInv.tBind a .tInt hTa
                    obtain ⟨vb, hLb, hShb, hMb⟩ := hInv.tBind b .tInt hTb
                    cases va with | vBool _ | vBytes _ | vOpaque _ | vThis => simp [valMatchesType] at hMa | vBigint ia =>
                    cases vb with | vBool _ | vBytes _ | vOpaque _ | vThis => simp [valMatchesType] at hMb | vBigint ib =>
                    have hCntEq : a = b → 2 ≤ (([a, b] : List String).filter (· == a)).length := by
                      intro hEq; subst hEq; simp
                    obtain ⟨stk2, tail, hRunLoad, hStk2, hAlt2, hPop2⟩ :=
                      runOps_loadTwoOperandsS hInv.stkInv hDa (beq_iff_eq.mp hTga) hLa hLb hCntEq hDb (beq_iff_eq.mp hTgb)
                    have hLoadS : structureFlatIfs
                        ((Lower.loadRefOperand st.sm a [a, b] idx lu outerProt).1 ++
                         (Lower.loadRefOperand sm1 b [a, b] idx lu outerProt).1) = some _ :=
                      structureFlatIfs_of_noFlatIfTokens (by
                        rw [noFlatIfTokens_append, noFlatIfTokens_loadRefOperand, noFlatIfTokens_loadRefOperand]; rfl)
                    have hInvPop : SStateInv props cp γP st.γProp
                        ((Lower.loadRefOperand sm1 b [a, b] idx lu outerProt).2.popN 2)
                        ((bringToTopSTags t1 db (Lower.operandConsume lu outerProt b [a, b] idx)).drop 2)
                        st.untouched st.γB anf { stk2 with stack := tail } :=
                      ⟨hPop2, hAlt2.trans hInv.altEmpty, hInv.propsInv, hInv.tBind, hInv.tParam, hInv.tProp⟩
                    simp only [Bool.or_eq_true, beq_iff_eq] at h2
                    rcases h2 with rfl | rfl
                    · -- pow
                      rw [lowerValueP_call_pow]
                      refine ⟨rfl, rfl, _, structureFlatIfs_append hLoadS structureFlatIfs_powBodyOps, ?_⟩
                      have hNotExt : String.startsWith "pow" "extract" = false := by decide +kernel
                      have hPowRun := runOps_powBody ia ib stk2 tail hStk2
                      by_cases hDom : 0 ≤ ib ∧ ib ≤ 32
                      · have hOutB : (ib < 0 || ib > 32) = false := by
                          simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not]; omega
                        left
                        refine ⟨anf.addBinding bn (.vBigint (ia ^ ib.toNat)),
                          { stk2 with stack := .vBigint (ia ^ ib.toNat) :: tail },
                          by rw [evalValuePS_call_helper]; simp [List.mapM_cons, List.mapM_nil, lookupRef_of_lookupBinding_h hLa hSha, lookupRef_of_lookupBinding_h hLb hShb, ANF.Eval.callBuiltinStateful?, ANF.Eval.powStateful, hNotExt, hOutB, Bind.bind, Except.bind, Pure.pure, Except.pure],
                          by rw [runOps_append, hRunLoad]; dsimp only; exact hPowRun.1 hDom,
                          ?_⟩
                        simpa [StackState.push, sm1, t1, c1] using
                          sStateInv_push_bind_helper hInvPop bn (.vBigint (ia ^ ib.toNat)) .tInt trivial
                      · have hOutB : (ib < 0 || ib > 32) = true := by
                          simp only [Bool.or_eq_true, decide_eq_true_eq]; omega
                        obtain ⟨eStk, hErrStk⟩ := hPowRun.2 hDom
                        right
                        refine ⟨.typeError "pow: exponent out of domain [0, 32]", eStk, ?_, ?_⟩
                        · rw [evalValuePS_call_helper]
                          simp [List.mapM_cons, List.mapM_nil, lookupRef_of_lookupBinding_h hLa hSha,
                            lookupRef_of_lookupBinding_h hLb hShb, ANF.Eval.callBuiltinStateful?,
                            ANF.Eval.powStateful, hNotExt, hOutB, Bind.bind, Except.bind, Pure.pure, Except.pure]
                        · rw [runOps_append, hRunLoad]; dsimp only; exact hErrStk
                    · -- gcd
                      rw [lowerValueP_call_gcd]
                      refine ⟨rfl, rfl, _, structureFlatIfs_append hLoadS structureFlatIfs_gcdBodyOps, ?_⟩
                      have hNotExt : String.startsWith "gcd" "extract" = false := by decide +kernel
                      let res := ANF.Eval.gcdEuclidLoop 256 (Int.ofNat ia.natAbs) (Int.ofNat ib.natAbs)
                      have hGcdRun := runOps_gcdBody ia ib stk2 tail hStk2
                      by_cases hConv : res.2 = 0
                      · left
                        have hConv' : (ANF.Eval.gcdEuclidLoop 256 (ia.natAbs : Int) (ib.natAbs : Int)).2 = 0 := hConv
                        refine ⟨anf.addBinding bn (.vBigint res.1),
                          { stk2 with stack := .vBigint res.1 :: tail },
                          by rw [evalValuePS_call_helper]; simp [res, List.mapM_cons, List.mapM_nil, lookupRef_of_lookupBinding_h hLa hSha, lookupRef_of_lookupBinding_h hLb hShb, ANF.Eval.callBuiltinStateful?, ANF.Eval.gcdStateful, hNotExt, hConv', Bind.bind, Except.bind, Pure.pure, Except.pure],
                          by rw [runOps_append, hRunLoad]; dsimp only; exact hGcdRun.1 hConv,
                          ?_⟩
                        simpa [StackState.push, sm1, t1, c1] using
                          sStateInv_push_bind_helper hInvPop bn (.vBigint res.1) .tInt trivial
                      · obtain ⟨eStk, hErrStk⟩ := hGcdRun.2 hConv
                        have hConv' : (ANF.Eval.gcdEuclidLoop 256 (ia.natAbs : Int) (ib.natAbs : Int)).2 ≠ 0 := hConv
                        right
                        refine ⟨.assertFailed, eStk, ?_, ?_⟩
                        · rw [evalValuePS_call_helper]
                          simp [List.mapM_cons, List.mapM_nil, lookupRef_of_lookupBinding_h hLa hSha,
                            lookupRef_of_lookupBinding_h hLb hShb, ANF.Eval.callBuiltinStateful?,
                            ANF.Eval.gcdStateful, hNotExt, hConv', Bind.bind, Except.bind, Pure.pure, Except.pure]
                        · rw [runOps_append, hRunLoad]; dsimp only; exact hErrStk
                  · simp only [t1, c1, hTgb, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk
            · simp only [hTga, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk
  · simp only [h2, Bool.false_eq_true, ↓reduceIte] at hChk
    by_cases h1 : (func == "sqrt" || func == "log2") = true
    · simp only [h1, ↓reduceIte] at hChk
      cases args with
      | nil => cases hChk
      | cons x r1 =>
        cases r1 with
        | cons _ _ => cases hChk
        | nil =>
            unfold checkMath1 at hChk
            cases hDx : st.sm.depth? x with | none => simp [hDx] at hChk | some dx =>
            cases hTx : lookupType st.γB x with | none => simp [hDx, hTx] at hChk | some tx =>
            cases tx with | tBytes | tBool => simp [hDx, hTx] at hChk | tInt =>
            simp only [hDx, hTx] at hChk
            by_cases hTgx : (st.tags[dx]? == some .bind) = true
            · simp only [hTgx, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
              obtain ⟨vx, hLx, hShx, hMx⟩ := hInv.tBind x .tInt hTx
              cases vx with | vBool _ | vBytes _ | vOpaque _ | vThis => simp [valMatchesType] at hMx | vBigint ix =>
              let c := !Lower.listContains outerProt x && Lower.isLastUse lu x idx
              have hL1 := runOps_loadBind c hInv.stkInv hDx (beq_iff_eq.mp hTgx) hLx
              let rest1 := if c then stk.stack.eraseIdx dx else stk.stack
              let stk1 : StackState := { stk with stack := .vBigint ix :: rest1 }
              have hInv1 : StatefulInv cp (Lower.loadRefLive st.sm x idx lu outerProt).2
                  (bringToTopSTags st.tags dx c) anf stk1 := by
                simpa [Lower.loadRefLive, c, stk1, rest1] using hL1.2.2
              have hPop1 : StatefulInv cp ((Lower.loadRefLive st.sm x idx lu outerProt).2.popN 1)
                  ((bringToTopSTags st.tags dx c).drop 1) anf { stk1 with stack := rest1 } := by
                simpa [stk1] using statefulInv_popN hInv1 1
              have hInvPop : SStateInv props cp γP st.γProp
                  ((Lower.loadRefLive st.sm x idx lu outerProt).2.popN 1)
                  ((bringToTopSTags st.tags dx c).drop 1) st.untouched st.γB anf { stk1 with stack := rest1 } :=
                ⟨hPop1, hInv.altEmpty, hInv.propsInv, hInv.tBind, hInv.tParam, hInv.tProp⟩
              have hRunL1 : runOps (Lower.loadRefLive st.sm x idx lu outerProt).1 stk = .ok stk1 := by
                simpa [Lower.loadRefLive, c, stk1, rest1] using hL1.1
              have hLoadS : structureFlatIfs (Lower.loadRefLive st.sm x idx lu outerProt).1 = some _ :=
                structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_loadRefLive ..)
              simp only [Bool.or_eq_true, beq_iff_eq] at h1
              rcases h1 with rfl | rfl
              · -- sqrt
                rw [lowerValueP_call_sqrt]
                refine ⟨rfl, rfl, _, structureFlatIfs_append hLoadS structureFlatIfs_sqrtBodyOps, ?_⟩
                have hNotExt : String.startsWith "sqrt" "extract" = false := by decide +kernel
                have hSqrtRun := runOps_sqrtBody ix stk1 rest1 rfl
                by_cases hDom : 0 ≤ ix ∧ (encodeMinimalLE ix).size < 63
                · have hOutB : (ix < 0 || (encodeMinimalLE ix).size ≥ 63) = false := by
                    simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not]; omega
                  let resS : Int := if ix == 0 then 0 else ANF.Eval.sqrtNewtonLoop ix 256 ix
                  left
                  refine ⟨anf.addBinding bn (.vBigint resS),
                    { stk1 with stack := .vBigint resS :: rest1 },
                    ?_,
                    by rw [runOps_append, hRunL1]; dsimp only; exact hSqrtRun.1 hDom,
                    ?_⟩
                  · rw [evalValuePS_call_helper]
                    cases hZ : (ix == 0) <;>
                      simp [resS, List.mapM_cons, List.mapM_nil, lookupRef_of_lookupBinding_h hLx hShx,
                        ANF.Eval.callBuiltinStateful?, ANF.Eval.sqrtStateful, hNotExt, hOutB, hZ,
                        Bind.bind, Except.bind, Pure.pure, Except.pure]
                  · simpa [StackState.push, c] using
                      sStateInv_push_bind_helper hInvPop bn (.vBigint resS) .tInt trivial
                · have hOutB : (ix < 0 || (encodeMinimalLE ix).size ≥ 63) = true := by
                    simp only [Bool.or_eq_true, decide_eq_true_eq]; omega
                  obtain ⟨eStk, hErrStk⟩ := hSqrtRun.2 hDom
                  right
                  refine ⟨.typeError "sqrt: input out of domain", eStk, ?_, ?_⟩
                  · rw [evalValuePS_call_helper]
                    simp [List.mapM_cons, List.mapM_nil, lookupRef_of_lookupBinding_h hLx hShx,
                      ANF.Eval.callBuiltinStateful?, ANF.Eval.sqrtStateful, hNotExt, hOutB,
                      Bind.bind, Except.bind, Pure.pure, Except.pure]
                  · rw [runOps_append, hRunL1]; dsimp only; exact hErrStk
              · -- log2
                rw [lowerValueP_call_log2]
                refine ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens (by
                  rw [noFlatIfTokens_append, noFlatIfTokens_loadRefLive]
                  simp [log2BodyOpsS, log2HeadOpsS, log2ScanOpsS, noFlatIfTokens]), ?_⟩
                have hNotExt : String.startsWith "log2" "extract" = false := by decide +kernel
                have hLog2Run := runOps_log2Body ix stk1 rest1 rfl
                by_cases hPos : 0 < ix
                · have hLeB : ¬(ix ≤ 0) := by omega
                  left
                  refine ⟨anf.addBinding bn (.vBigint (Int.ofNat (Nat.log2 ix.toNat))),
                    { stk1 with stack := .vBigint (Int.ofNat (Nat.log2 ix.toNat)) :: rest1 },
                    by rw [evalValuePS_call_helper]; simp [List.mapM_cons, List.mapM_nil, lookupRef_of_lookupBinding_h hLx hShx, ANF.Eval.callBuiltinStateful?, ANF.Eval.log2Stateful, hNotExt, hLeB, Bind.bind, Except.bind, Pure.pure, Except.pure],
                    by rw [runOps_append, hRunL1]; dsimp only; exact hLog2Run.1 hPos,
                    ?_⟩
                  simpa [StackState.push, c] using
                    sStateInv_push_bind_helper hInvPop bn (.vBigint (Int.ofNat (Nat.log2 ix.toNat))) .tInt trivial
                · have hLeB : ix ≤ 0 := by omega
                  obtain ⟨eStk, hErrStk⟩ := hLog2Run.2 hPos
                  right
                  refine ⟨.typeError "log2: non-positive input", eStk, ?_, ?_⟩
                  · rw [evalValuePS_call_helper]
                    simp [List.mapM_cons, List.mapM_nil, lookupRef_of_lookupBinding_h hLx hShx,
                      ANF.Eval.callBuiltinStateful?, ANF.Eval.log2Stateful, hNotExt, hLeB,
                      Bind.bind, Except.bind, Pure.pure, Except.pure]
                  · rw [runOps_append, hRunL1]; dsimp only; exact hErrStk
            · simp only [hTgx, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk
    · simp only [h1, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk

end CompSim
end RunarVerification.Stack
