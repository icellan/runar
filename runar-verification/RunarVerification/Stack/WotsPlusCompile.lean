import RunarVerification.Stack.WotsPlusEndToEnd
import RunarVerification.Stack.Peephole
import RunarVerification.AxiomAuditCmd

/-!
# End-to-End Compiler Correctness for RFC 8391 WOTS+ (`Pipeline.compile` & `ANF.Eval`)

This module closes the final gap from the full production Rúnar compiler
(`Pipeline.compile := Emit.emitFast ∘ peepholeProgram ∘ Lower.lower`) down to
the deployed wire bytecode proved in `WotsPlusEndToEnd.lean` and the ANF
big-step evaluator in `ANF/Eval.lean`.

## Key Theorems (zero `sorry`, zero `native_decide`, zero new axioms)

1. **Structural Peephole Identity (`peepholeMethodOps_wotsPlusBodyOps_eq`):**
   All four production peephole passes (`peepholePassAll`, `peepholePostFold`,
   `peepholeChainFold`, `peepholeRollPickFold`) are the literal identity on
   `WotsPlus.wotsPlusBodyOps` (30,258 ops) and `wotsPlusBodyOpsTail`, proved
   compositionally in O(1) via `WotsPeepholeSafe` (no unfolding of 30K ops, no
   `native_decide`).

2. **Full `Pipeline.compile` Theorem for `PostQuantumWOTSPlusWallet`:**
   * `compile_postQuantumWOTSPlusWallet_eq`:
     `Pipeline.compile (postQuantumWOTSPlusWalletProg ecdsaPKH wotsPKH) = walletDeployedBytes ecdsaPKH wotsPKH`
     (including lowering, the 3 `VERIFY` fusions, and the `ROT⁶ → []` cancellation
     at the `verifyWOTSPlus` boundary).
   * `postQuantumWOTSPlusWallet_compile_iff`:
     `scriptAccepts (runParsedBytes (Pipeline.compile (postQuantumWOTSPlusWalletProg ecdsaPKH wotsPKH)) s) = true ↔ ...`
   * `postQuantumWOTSPlusWallet_compile_underflow_rejects`:
     Any unlocking script with `< 4` stack items is unconditionally rejected by
     `Pipeline.compile (postQuantumWOTSPlusWalletProg ecdsaPKH wotsPKH)`.

3. **Standalone `VerifyWOTSPlusContract` — Axiom-Free `ANF.Eval` ↔ `Pipeline.compile` Agreement:**
   * `compile_verifyWOTSPlusContract_eq`:
     `Pipeline.compile verifyWOTSPlusContract = Emit.emitOpsFast WotsPlus.wotsPlusBodyOps`
   * `verifyWOTSPlusContract_acceptAgrees`:
     For all `msg`, `sig`, `pubkey : ByteArray`, `ANF.Eval.evalBindings` accepts
     iff `runParsedBytes (Pipeline.compile verifyWOTSPlusContract)` accepts.
   * `verifyWOTSPlusContract_compile_underflow_rejects`:
     Any stack with `< 3` items is unconditionally rejected by
     `Pipeline.compile verifyWOTSPlusContract`.

4. **Build-Enforced `#audit_axioms` Gates:**
   Every headline theorem is audited at compile time confirming zero `sorryAx`,
   zero new axioms, and `native_decide in TCB: false`.
-/

namespace RunarVerification.Stack
namespace WotsPlusCompile

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.ANF.Eval.Crypto
open RunarVerification.Crypto
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.Peephole
open RunarVerification.Stack.WotsPlus
open RunarVerification.Stack.WotsPlusProof
open RunarVerification.Stack.WotsPlusEndToEnd
open RunarVerification.Script
open RunarVerification.Pipeline
open RunarVerification.Pipeline.Soundness

/-! ## Section 1: Compositional `WotsPeepholeSafe` invariant -/

/-- Single-op allowlist ruling out every opcode that appears in a 1-op rule or
in a multi-op peephole rule that never occurs in `WotsPlus.wotsPlusBodyOps`. -/
def isWotsSafeOp : StackOp → Bool
  | .dup => false
  | .over => false
  | .roll 0 => false
  | .roll 1 => false
  | .roll 2 => false
  | .pick 0 => false
  | .pick 1 => false
  | .opcode "OP_MUL" => false
  | .opcode "OP_NEGATE" => false
  | .opcode "OP_VERIFY" => false
  | .opcode "OP_1ADD" => false
  | .opcode "OP_1SUB" => false
  | .opcode "OP_NUMEQUAL" => false
  | .opcode "OP_CHECKSIG" => false
  | .opcode "OP_CHECKMULTISIG" => false
  | _ => true

/-- Adjacent-pair check ruling out every 2-op, 3-op, and 4-op peephole redex
whose opcodes are allowed by `isWotsSafeOp`. -/
def isWotsSafePair : StackOp → StackOp → Bool
  | .push _, .drop => false
  | .swap, .swap => false
  | .push _, .opcode "OP_ADD" => false
  | .push _, .opcode "OP_SUB" => false
  | .opcode "OP_NOT", .opcode "OP_NOT" => false
  | .drop, .drop => false
  | .opcode "OP_SHA256", .opcode "OP_SHA256" => false
  | .rot, .rot => false
  | _, _ => true

/-- Every adjacent pair in `ops` satisfies `isWotsSafePair`. -/
def AdjacentSafe : List StackOp → Prop
  | [] => True
  | [_] => True
  | a :: b :: rest => isWotsSafePair a b = true ∧ AdjacentSafe (b :: rest)

/-- Compositional safety invariant guaranteeing that all 4 production peephole
passes are the literal identity on `ops` (including inside `.ifOp` branches). -/
structure WotsPeepholeSafe (ops : List StackOp) : Prop where
  allOpsSafe : ∀ x, x ∈ ops → isWotsSafeOp x = true
  adjSafe : AdjacentSafe ops
  ifBranchesSafe : ∀ thn els, .ifOp thn els ∈ ops →
    els = none ∧
    (∀ x, x ∈ thn → isWotsSafeOp x = true) ∧
    AdjacentSafe thn ∧
    (∀ t e, .ifOp t e ∈ thn → False)

private theorem adjacentSafe_append {xs ys : List StackOp}
    (hx : AdjacentSafe xs) (hy : AdjacentSafe ys)
    (hb : ∀ a b, xs.getLast? = some a → ys.head? = some b → isWotsSafePair a b = true) :
    AdjacentSafe (xs ++ ys) := by
  induction xs with
  | nil => simpa using hy
  | cons a rest ih =>
      cases rest with
      | nil =>
          cases ys with
          | nil => exact trivial
          | cons b ys' =>
              exact ⟨hb a b rfl rfl, hy⟩
      | cons a2 rest2 =>
          rcases hx with ⟨h12, hrest⟩
          refine ⟨h12, ih hrest ?_⟩
          intro x y hl hh
          exact hb x y (by simpa using hl) hh

private theorem wotsPeepholeSafe_nil : WotsPeepholeSafe [] where
  allOpsSafe := by intro x h; cases h
  adjSafe := trivial
  ifBranchesSafe := by intro _ _ h; cases h

private theorem wotsPeepholeSafe_append {xs ys : List StackOp}
    (hx : WotsPeepholeSafe xs) (hy : WotsPeepholeSafe ys)
    (hb : ∀ a b, xs.getLast? = some a → ys.head? = some b → isWotsSafePair a b = true) :
    WotsPeepholeSafe (xs ++ ys) where
  allOpsSafe := by
    intro x hmem
    rcases List.mem_append.mp hmem with h1 | h2
    · exact hx.allOpsSafe x h1
    · exact hy.allOpsSafe x h2
  adjSafe := adjacentSafe_append hx.adjSafe hy.adjSafe hb
  ifBranchesSafe := by
    intro thn els hmem
    rcases List.mem_append.mp hmem with h1 | h2
    · exact hx.ifBranchesSafe thn els h1
    · exact hy.ifBranchesSafe thn els h2

private theorem wotsPeepholeSafe_cons {a : StackOp} {xs : List StackOp}
    (ha : isWotsSafeOp a = true)
    (haIf : ∀ thn els, a = .ifOp thn els →
      els = none ∧ (∀ x, x ∈ thn → isWotsSafeOp x = true) ∧
      AdjacentSafe thn ∧ (∀ t e, .ifOp t e ∈ thn → False))
    (hx : WotsPeepholeSafe xs)
    (hb : ∀ b, xs.head? = some b → isWotsSafePair a b = true) :
    WotsPeepholeSafe (a :: xs) := by
  have h1 : WotsPeepholeSafe [a] := {
    allOpsSafe := by intro x h; simp at h; subst h; exact ha
    adjSafe := trivial
    ifBranchesSafe := by intro thn els h; simp at h; exact haIf thn els h.symm
  }
  exact wotsPeepholeSafe_append h1 hx (fun x y hl hh => by
    simp at hl; subst hl; exact hb y hh)

private theorem getLast?_append_of_ne_nil {α : Type} {xs ys : List α} (hne : ys ≠ []) :
    (xs ++ ys).getLast? = ys.getLast? := by
  induction xs with
  | nil => rfl
  | cons a rest ih =>
      have hne' : rest ++ ys ≠ [] := by intro h; simp [hne] at h
      cases hr : rest ++ ys with
      | nil => exact absurd hr hne'
      | cons b bs =>
          change (a :: (rest ++ ys)).getLast? = ys.getLast?
          rw [← ih, hr]; rfl

private theorem dropLast_append_singleton {α : Type} (xs : List α) (x : α) :
    (xs ++ [x]).dropLast = xs := by
  induction xs with
  | nil => rfl
  | cons a rest ih =>
      cases rest with
      | nil => rfl
      | cons b rest' =>
          change a :: (b :: rest' ++ [x]).dropLast = a :: b :: rest'
          rw [ih]

private theorem isWotsSafePair_right_opcode (s : String)
    (h1 : s ≠ "OP_ADD") (h2 : s ≠ "OP_SUB") (h3 : s ≠ "OP_NOT") (h4 : s ≠ "OP_SHA256")
    (a : StackOp) : isWotsSafePair a (op s) = true := by
  cases a with
  | push _ => simp [op, isWotsSafePair, h1, h2]
  | opcode t =>
      by_cases ht1 : t = "OP_NOT"
      · subst ht1; simp [op, isWotsSafePair, h3]
      · by_cases ht2 : t = "OP_SHA256"
        · subst ht2; simp [op, isWotsSafePair, h4]
        · simp [op, isWotsSafePair, ht1, ht2]
  | _ => rfl

private theorem isWotsSafePair_right_push (v : PushVal) (a : StackOp) :
    isWotsSafePair a (.push v) = true := by
  cases a <;> simp [isWotsSafePair]

private theorem isWotsSafePair_left_opcode (s : String)
    (h1 : s ≠ "OP_NOT") (h2 : s ≠ "OP_SHA256") (b : StackOp) :
    isWotsSafePair (op s) b = true := by
  cases b <;> simp [op, isWotsSafePair, h1, h2]

private theorem head?_append_of_ne_nil {α : Type} {xs ys : List α} (hne : xs ≠ []) :
    (xs ++ ys).head? = xs.head? := by
  cases xs with
  | nil => exact absurd rfl hne
  | cons x xs' => rfl

private theorem wotsPeepholeSafe_flatMap_uniform {α : Type} (l : List α)
    (f : α → List StackOp) (hdOp tlOp : StackOp)
    (hSafe : ∀ a ∈ l, WotsPeepholeSafe (f a))
    (hHd : ∀ a ∈ l, (f a).head? = some hdOp)
    (hTl : ∀ a ∈ l, (f a).getLast? = some tlOp)
    (hPair : isWotsSafePair tlOp hdOp = true) :
    WotsPeepholeSafe (l.flatMap f) := by
  induction l with
  | nil => exact wotsPeepholeSafe_nil
  | cons a rest ih =>
      simp only [List.flatMap_cons]
      have hRest : WotsPeepholeSafe (rest.flatMap f) :=
        ih (fun x hx => hSafe x (List.Mem.tail _ hx))
           (fun x hx => hHd x (List.Mem.tail _ hx))
           (fun x hx => hTl x (List.Mem.tail _ hx))
      refine wotsPeepholeSafe_append (hSafe a (List.Mem.head _)) hRest ?_
      intro x y hxl hyh
      have hxEq : x = tlOp := by
        have := hTl a (List.Mem.head _); rw [hxl] at this; exact Option.some.inj this
      cases rest with
      | nil => simp at hyh
      | cons b rest' =>
          simp only [List.flatMap_cons] at hyh
          have hfbNe : f b ≠ [] := by
            intro hnil; have := hHd b (List.Mem.tail _ (List.Mem.head _)); simp [hnil] at this
          rw [head?_append_of_ne_nil hfbNe] at hyh
          have hyEq : y = hdOp := by
            have := hHd b (List.Mem.tail _ (List.Mem.head _))
            rw [hyh] at this; exact Option.some.inj this
          rw [hxEq, hyEq]; exact hPair

/-! ## Section 2: Every peephole rule is the identity on `WotsPeepholeSafe` lists -/

private theorem adjacentSafe_tail {a : StackOp} {rest : List StackOp}
    (h : AdjacentSafe (a :: rest)) : AdjacentSafe rest := by
  cases rest with
  | nil => exact trivial
  | cons b rest' => exact h.2

private theorem applyDropAfterPush_id {ops : List StackOp} (hadj : AdjacentSafe ops) :
    applyDropAfterPush ops = ops := by
  induction ops using applyDropAfterPush.induct with
  | case1 => rfl
  | case2 v rest _ =>
      have hbad : isWotsSafePair (.push v) .drop = true := hadj.1
      simp [isWotsSafePair] at hbad
  | case3 op rest hnm ih =>
      rw [applyDropAfterPush.eq_3 op rest hnm, ih (adjacentSafe_tail hadj)]

private theorem applyDupDrop_id {ops : List StackOp}
    (hall : ∀ x, x ∈ ops → isWotsSafeOp x = true) :
    applyDupDrop ops = ops := by
  induction ops using applyDupDrop.induct with
  | case1 => rfl
  | case2 rest _ =>
      have hbad := hall .dup (List.Mem.head _)
      simp [isWotsSafeOp] at hbad
  | case3 op rest hnm ih =>
      rw [applyDupDrop.eq_3 op rest hnm, ih (fun x hx => hall x (List.Mem.tail _ hx))]

private theorem applyDoubleSwap_id {ops : List StackOp} (hadj : AdjacentSafe ops) :
    applyDoubleSwap ops = ops := by
  induction ops using applyDoubleSwap.induct with
  | case1 => rfl
  | case2 rest _ =>
      have hbad : isWotsSafePair .swap .swap = true := hadj.1
      simp [isWotsSafePair] at hbad
  | case3 op rest hnm ih =>
      rw [applyDoubleSwap.eq_3 op rest hnm, ih (adjacentSafe_tail hadj)]

private theorem applyPushPushAdd_id {ops : List StackOp} (hadj : AdjacentSafe ops) :
    applyPushPushAdd ops = ops := by
  induction ops using applyPushPushAdd.induct with
  | case1 => rfl
  | case2 a b rest _ =>
      have hbad : isWotsSafePair (.push (.bigint b)) (.opcode "OP_ADD") = true := hadj.2.1
      simp [isWotsSafePair] at hbad
  | case3 op rest hnm ih =>
      rw [applyPushPushAdd.eq_3 op rest hnm, ih (adjacentSafe_tail hadj)]

private theorem applyPushPushSub_id {ops : List StackOp} (hadj : AdjacentSafe ops) :
    applyPushPushSub ops = ops := by
  induction ops using applyPushPushSub.induct with
  | case1 => rfl
  | case2 a b rest _ =>
      have hbad : isWotsSafePair (.push (.bigint b)) (.opcode "OP_SUB") = true := hadj.2.1
      simp [isWotsSafePair] at hbad
  | case3 op rest hnm ih =>
      rw [applyPushPushSub.eq_3 op rest hnm, ih (adjacentSafe_tail hadj)]

private theorem applyPushPushMul_id {ops : List StackOp}
    (hall : ∀ x, x ∈ ops → isWotsSafeOp x = true) :
    applyPushPushMul ops = ops := by
  induction ops using applyPushPushMul.induct with
  | case1 => rfl
  | case2 a b rest _ =>
      have hbad := hall (.opcode "OP_MUL") (List.Mem.tail _ (List.Mem.tail _ (List.Mem.head _)))
      simp [isWotsSafeOp] at hbad
  | case3 op rest hnm ih =>
      rw [applyPushPushMul.eq_3 op rest hnm, ih (fun x hx => hall x (List.Mem.tail _ hx))]

private theorem applyAddZero_id {ops : List StackOp} (hadj : AdjacentSafe ops) :
    applyAddZero ops = ops := by
  induction ops using applyAddZero.induct with
  | case1 => rfl
  | case2 rest _ =>
      have hbad : isWotsSafePair (.push (.bigint 0)) (.opcode "OP_ADD") = true := hadj.1
      simp [isWotsSafePair] at hbad
  | case3 op rest hnm ih =>
      rw [applyAddZero.eq_3 op rest hnm, ih (adjacentSafe_tail hadj)]

private theorem applySubZero_id {ops : List StackOp} (hadj : AdjacentSafe ops) :
    applySubZero ops = ops := by
  induction ops using applySubZero.induct with
  | case1 => rfl
  | case2 rest _ =>
      have hbad : isWotsSafePair (.push (.bigint 0)) (.opcode "OP_SUB") = true := hadj.1
      simp [isWotsSafePair] at hbad
  | case3 op rest hnm ih =>
      rw [applySubZero.eq_3 op rest hnm, ih (adjacentSafe_tail hadj)]

private theorem applyOneAdd_id {ops : List StackOp} (hadj : AdjacentSafe ops) :
    applyOneAdd ops = ops := by
  induction ops using applyOneAdd.induct with
  | case1 => rfl
  | case2 rest _ =>
      have hbad : isWotsSafePair (.push (.bigint 1)) (.opcode "OP_ADD") = true := hadj.1
      simp [isWotsSafePair] at hbad
  | case3 op rest hnm ih =>
      rw [applyOneAdd.eq_3 op rest hnm, ih (adjacentSafe_tail hadj)]

private theorem applyOneSub_id {ops : List StackOp} (hadj : AdjacentSafe ops) :
    applyOneSub ops = ops := by
  induction ops using applyOneSub.induct with
  | case1 => rfl
  | case2 rest _ =>
      have hbad : isWotsSafePair (.push (.bigint 1)) (.opcode "OP_SUB") = true := hadj.1
      simp [isWotsSafePair] at hbad
  | case3 op rest hnm ih =>
      rw [applyOneSub.eq_3 op rest hnm, ih (adjacentSafe_tail hadj)]

private theorem applyDoubleNegate_id {ops : List StackOp}
    (hall : ∀ x, x ∈ ops → isWotsSafeOp x = true) :
    applyDoubleNegate ops = ops := by
  induction ops using applyDoubleNegate.induct with
  | case1 => rfl
  | case2 rest _ =>
      have hbad := hall (.opcode "OP_NEGATE") (List.Mem.head _)
      simp [isWotsSafeOp] at hbad
  | case3 op rest hnm ih =>
      rw [applyDoubleNegate.eq_3 op rest hnm, ih (fun x hx => hall x (List.Mem.tail _ hx))]

private theorem applyDoubleNot_id {ops : List StackOp} (hadj : AdjacentSafe ops) :
    applyDoubleNot ops = ops := by
  induction ops using applyDoubleNot.induct with
  | case1 => rfl
  | case2 rest _ =>
      have hbad : isWotsSafePair (.opcode "OP_NOT") (.opcode "OP_NOT") = true := hadj.1
      simp [isWotsSafePair] at hbad
  | case3 op rest hnm ih =>
      rw [applyDoubleNot.eq_3 op rest hnm, ih (adjacentSafe_tail hadj)]

private theorem applyDoubleOver_id {ops : List StackOp}
    (hall : ∀ x, x ∈ ops → isWotsSafeOp x = true) :
    applyDoubleOver ops = ops := by
  induction ops using applyDoubleOver.induct with
  | case1 => rfl
  | case2 rest _ =>
      have hbad := hall .over (List.Mem.head _)
      simp [isWotsSafeOp] at hbad
  | case3 op rest hnm ih =>
      rw [applyDoubleOver.eq_3 op rest hnm, ih (fun x hx => hall x (List.Mem.tail _ hx))]

private theorem applyDoubleDrop_id {ops : List StackOp} (hadj : AdjacentSafe ops) :
    applyDoubleDrop ops = ops := by
  induction ops using applyDoubleDrop.induct with
  | case1 => rfl
  | case2 rest _ =>
      have hbad : isWotsSafePair .drop .drop = true := hadj.1
      simp [isWotsSafePair] at hbad
  | case3 op rest hnm ih =>
      rw [applyDoubleDrop.eq_3 op rest hnm, ih (adjacentSafe_tail hadj)]

private theorem applyDoubleSha256_id {ops : List StackOp} (hadj : AdjacentSafe ops) :
    applyDoubleSha256 ops = ops := by
  induction ops using applyDoubleSha256.induct with
  | case1 => rfl
  | case2 rest _ =>
      have hbad : isWotsSafePair (.opcode "OP_SHA256") (.opcode "OP_SHA256") = true := hadj.1
      simp [isWotsSafePair] at hbad
  | case3 op rest hnm ih =>
      rw [applyDoubleSha256.eq_3 op rest hnm, ih (adjacentSafe_tail hadj)]

private theorem applyCheckMultiSigVerifyFuse_id {ops : List StackOp}
    (hall : ∀ x, x ∈ ops → isWotsSafeOp x = true) :
    applyCheckMultiSigVerifyFuse ops = ops := by
  induction ops using applyCheckMultiSigVerifyFuse.induct with
  | case1 => rfl
  | case2 rest _ =>
      have hbad := hall (.opcode "OP_CHECKMULTISIG") (List.Mem.head _)
      simp [isWotsSafeOp] at hbad
  | case3 op rest hnm ih =>
      rw [applyCheckMultiSigVerifyFuse.eq_3 op rest hnm, ih (fun x hx => hall x (List.Mem.tail _ hx))]

private theorem applyZeroNumEqual_id {ops : List StackOp}
    (hall : ∀ x, x ∈ ops → isWotsSafeOp x = true) :
    applyZeroNumEqual ops = ops := by
  induction ops using applyZeroNumEqual.induct with
  | case1 => rfl
  | case2 rest _ =>
      have hbad := hall (.opcode "OP_NUMEQUAL") (List.Mem.tail _ (List.Mem.head _))
      simp [isWotsSafeOp] at hbad
  | case3 rest _ =>
      have hbad := hall (.opcode "OP_NUMEQUAL") (List.Mem.tail _ (List.Mem.head _))
      simp [isWotsSafeOp] at hbad
  | case4 op rest hnm1 hnm2 ih =>
      rw [applyZeroNumEqual.eq_4 op rest hnm1 hnm2, ih (fun x hx => hall x (List.Mem.tail _ hx))]

private theorem applyNumEqualVerifyFuse_id {ops : List StackOp}
    (hall : ∀ x, x ∈ ops → isWotsSafeOp x = true) :
    applyNumEqualVerifyFuse ops = ops := by
  induction ops using applyNumEqualVerifyFuse.induct with
  | case1 => rfl
  | case2 rest _ =>
      have hbad := hall (.opcode "OP_NUMEQUAL") (List.Mem.head _)
      simp [isWotsSafeOp] at hbad
  | case3 op rest hnm ih =>
      rw [applyNumEqualVerifyFuse.eq_3 op rest hnm, ih (fun x hx => hall x (List.Mem.tail _ hx))]

private theorem applyCheckSigVerifyFuse_id {ops : List StackOp}
    (hall : ∀ x, x ∈ ops → isWotsSafeOp x = true) :
    applyCheckSigVerifyFuse ops = ops := by
  induction ops using applyCheckSigVerifyFuse.induct with
  | case1 => rfl
  | case2 rest _ =>
      have hbad := hall (.opcode "OP_CHECKSIG") (List.Mem.head _)
      simp [isWotsSafeOp] at hbad
  | case3 op rest hnm ih =>
      rw [applyCheckSigVerifyFuse.eq_3 op rest hnm, ih (fun x hx => hall x (List.Mem.tail _ hx))]

private theorem applyEqualVerifyFuse_id {ops : List StackOp}
    (hall : ∀ x, x ∈ ops → isWotsSafeOp x = true) :
    applyEqualVerifyFuse ops = ops := by
  induction ops using applyEqualVerifyFuse.induct with
  | case1 => rfl
  | case2 rest _ =>
      have hbad := hall (.opcode "OP_VERIFY") (List.Mem.tail _ (List.Mem.head _))
      simp [isWotsSafeOp] at hbad
  | case3 op rest hnm ih =>
      rw [applyEqualVerifyFuse.eq_3 op rest hnm, ih (fun x hx => hall x (List.Mem.tail _ hx))]

private theorem applyPushOneAdd_id {ops : List StackOp}
    (hall : ∀ x, x ∈ ops → isWotsSafeOp x = true) :
    applyPushOneAdd ops = ops := by
  induction ops using applyPushOneAdd.induct with
  | case1 => rfl
  | case2 a rest _ =>
      have hbad := hall (.opcode "OP_1ADD") (List.Mem.tail _ (List.Mem.head _))
      simp [isWotsSafeOp] at hbad
  | case3 op rest hnm ih =>
      rw [applyPushOneAdd.eq_3 op rest hnm, ih (fun x hx => hall x (List.Mem.tail _ hx))]

private theorem applyPushOneSub_id {ops : List StackOp}
    (hall : ∀ x, x ∈ ops → isWotsSafeOp x = true) :
    applyPushOneSub ops = ops := by
  induction ops using applyPushOneSub.induct with
  | case1 => rfl
  | case2 a rest _ =>
      have hbad := hall (.opcode "OP_1SUB") (List.Mem.tail _ (List.Mem.head _))
      simp [isWotsSafeOp] at hbad
  | case3 op rest hnm ih =>
      rw [applyPushOneSub.eq_3 op rest hnm, ih (fun x hx => hall x (List.Mem.tail _ hx))]

private theorem applyPushAddPushAdd_id {ops : List StackOp} (hadj : AdjacentSafe ops) :
    applyPushAddPushAdd ops = ops := by
  induction ops using applyPushAddPushAdd.induct with
  | case1 => rfl
  | case2 a b rest _ =>
      have hbad : isWotsSafePair (.push (.bigint a)) (.opcode "OP_ADD") = true := hadj.1
      simp [isWotsSafePair] at hbad
  | case3 op rest hnm ih =>
      rw [applyPushAddPushAdd.eq_3 op rest hnm, ih (adjacentSafe_tail hadj)]

private theorem applyPushAddPushSub_id {ops : List StackOp} (hadj : AdjacentSafe ops) :
    applyPushAddPushSub ops = ops := by
  induction ops using applyPushAddPushSub.induct with
  | case1 => rfl
  | case2 a b rest _ =>
      have hbad : isWotsSafePair (.push (.bigint a)) (.opcode "OP_SUB") = true := hadj.1
      simp [isWotsSafePair] at hbad
  | case3 op rest hnm ih =>
      rw [applyPushAddPushSub.eq_3 op rest hnm, ih (adjacentSafe_tail hadj)]

private theorem applyRot3Elim_id {ops : List StackOp} (hadj : AdjacentSafe ops) :
    applyRot3Elim ops = ops := by
  induction ops using applyRot3Elim.induct with
  | case1 => rfl
  | case2 rest _ =>
      have hbad : isWotsSafePair .rot .rot = true := hadj.1
      simp [isWotsSafePair] at hbad
  | case3 op rest hnm ih =>
      rw [applyRot3Elim.eq_3 op rest hnm, ih (adjacentSafe_tail hadj)]

private theorem peepholePassAllFlat_id {ops : List StackOp}
    (hall : ∀ x, x ∈ ops → isWotsSafeOp x = true) (hadj : AdjacentSafe ops) :
    peepholePassAllFlat ops = ops := by
  unfold peepholePassAllFlat passAllInner15 passStage4 passStage3 passStage2 passStage1
  rw [applyDropAfterPush_id hadj,
      applyDupDrop_id hall,
      applyDoubleSwap_id hadj,
      applyPushPushAdd_id hadj,
      applyPushPushSub_id hadj,
      applyPushPushMul_id hall,
      applyAddZero_id hadj,
      applySubZero_id hadj,
      applyOneAdd_id hadj,
      applyOneSub_id hadj,
      applyDoubleNegate_id hall,
      applyDoubleNot_id hadj,
      applyDoubleOver_id hall,
      applyDoubleDrop_id hadj,
      applyDoubleSha256_id hadj,
      applyCheckMultiSigVerifyFuse_id hall,
      applyZeroNumEqual_id hall,
      applyNumEqualVerifyFuse_id hall,
      applyCheckSigVerifyFuse_id hall,
      applyEqualVerifyFuse_id hall]

private theorem noSmallRollPick_of_allOpsSafe {ops : List StackOp}
    (hall : ∀ x, x ∈ ops → isWotsSafeOp x = true) :
    ∀ op, op ∈ ops →
      op ≠ .roll 0 ∧ op ≠ .roll 1 ∧ op ≠ .roll 2 ∧ op ≠ .pick 0 ∧ op ≠ .pick 1 := by
  intro op hmem
  have h := hall op hmem
  refine ⟨?_, ?_, ?_, ?_, ?_⟩ <;> (intro he; subst he; simp [isWotsSafeOp] at h)

private theorem peepholePassAll_id_of_wotsSafe {ops : List StackOp}
    (h : WotsPeepholeSafe ops) : peepholePassAll ops = ops := by
  rw [peepholePassAll_eq_flat_of_ifFixed ops]
  · exact peepholePassAllFlat_id h.allOpsSafe h.adjSafe
  · intro thn els hmem
    rcases h.ifBranchesSafe thn els hmem with ⟨rfl, hAllT, hAdjT, hNoIfT⟩
    refine ⟨?_, fun _ hc => nomatch hc⟩
    rw [peepholePassAll_eq_flat_of_ifFixed thn (fun t e hm => absurd hm (hNoIfT t e))]
    exact peepholePassAllFlat_id hAllT hAdjT

private theorem peepholePostFold_id_of_wotsSafe {ops : List StackOp}
    (h : WotsPeepholeSafe ops) : peepholePostFold ops = ops := by
  rw [peepholePostFold_eq_flat_of_ifFixed ops]
  · rw [applyPushOneAdd_id h.allOpsSafe, applyPushOneSub_id h.allOpsSafe]
  · intro thn els hmem
    rcases h.ifBranchesSafe thn els hmem with ⟨rfl, hAllT, _, hNoIfT⟩
    refine ⟨?_, fun _ hc => nomatch hc⟩
    rw [peepholePostFold_eq_flat_of_ifFixed thn (fun t e hm => absurd hm (hNoIfT t e)),
        applyPushOneAdd_id hAllT, applyPushOneSub_id hAllT]

private theorem peepholeChainFold_id_of_wotsSafe {ops : List StackOp}
    (h : WotsPeepholeSafe ops) : peepholeChainFold ops = ops := by
  refine peepholeChainFold_eq_self_of_ifFixed_stepId ops ?_ ?_
  · intro thn els hmem
    rcases h.ifBranchesSafe thn els hmem with ⟨rfl, _, hAdjT, hNoIfT⟩
    refine ⟨?_, fun _ hc => nomatch hc⟩
    refine peepholeChainFold_eq_self_of_ifFixed_stepId thn (fun t e hm => absurd hm (hNoIfT t e)) ?_
    rw [applyPushAddPushAdd_id hAdjT, applyPushAddPushSub_id hAdjT]
  · rw [applyPushAddPushAdd_id h.adjSafe, applyPushAddPushSub_id h.adjSafe]

private theorem peepholeRollPickFold_id_of_wotsSafe {ops : List StackOp}
    (h : WotsPeepholeSafe ops) : peepholeRollPickFold ops = ops := by
  rw [peepholeRollPickFold_eq_rot3_of_ifFixed_noSmallRollPick ops _ (noSmallRollPick_of_allOpsSafe h.allOpsSafe)]
  · exact applyRot3Elim_id h.adjSafe
  · intro thn els hmem
    rcases h.ifBranchesSafe thn els hmem with ⟨rfl, hAllT, hAdjT, hNoIfT⟩
    refine ⟨?_, fun _ hc => nomatch hc⟩
    rw [peepholeRollPickFold_eq_rot3_of_ifFixed_noSmallRollPick thn
          (fun t e hm => absurd hm (hNoIfT t e))
          (noSmallRollPick_of_allOpsSafe hAllT)]
    exact applyRot3Elim_id hAdjT

/-- All four production peephole passes composed are the identity on any
`WotsPeepholeSafe` list. -/
theorem peepholeMethodOps_id_of_wotsSafe {ops : List StackOp}
    (h : WotsPeepholeSafe ops) :
    peepholeRollPickFold (peepholeChainFold (peepholePostFold (peepholePassAll ops))) = ops := by
  rw [peepholePassAll_id_of_wotsSafe h,
      peepholePostFold_id_of_wotsSafe h,
      peepholeChainFold_id_of_wotsSafe h,
      peepholeRollPickFold_id_of_wotsSafe h]

/-! ## Section 3: Compositional proof of `WotsPeepholeSafe` on `wotsPlusBodyOps` & `wotsPlusBodyOpsTail` -/

private theorem wotsSafe_chainStep (step : Nat) : WotsPeepholeSafe (chainStep step) := by
  unfold chainStep
  have hThnAll : ∀ x, x ∈
      [ op "OP_OVER", bytes (be4 step ++ [0, 0, 0]), op "OP_CAT"
      , op "OP_DUP", bytes [0], op "OP_CAT", op "OP_SHA256"
      , .swap, bytes [1], op "OP_CAT", op "OP_SHA256"
      , op "OP_ROT", op "OP_XOR", op "OP_CAT"
      , int 4, op "OP_PICK", .swap, op "OP_CAT", op "OP_SHA256" ] →
      isWotsSafeOp x = true := by
    intro x hx; simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
    rcases hx with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> rfl
  have hThnAdj : AdjacentSafe
      [ op "OP_OVER", bytes (be4 step ++ [0, 0, 0]), op "OP_CAT"
      , op "OP_DUP", bytes [0], op "OP_CAT", op "OP_SHA256"
      , .swap, bytes [1], op "OP_CAT", op "OP_SHA256"
      , op "OP_ROT", op "OP_XOR", op "OP_CAT"
      , int 4, op "OP_PICK", .swap, op "OP_CAT", op "OP_SHA256" ] := by
    repeat (constructor; rfl)
    trivial
  have hThnNoIf : ∀ t e, .ifOp t e ∈
      [ op "OP_OVER", bytes (be4 step ++ [0, 0, 0]), op "OP_CAT"
      , op "OP_DUP", bytes [0], op "OP_CAT", op "OP_SHA256"
      , .swap, bytes [1], op "OP_CAT", op "OP_SHA256"
      , op "OP_ROT", op "OP_XOR", op "OP_CAT"
      , int 4, op "OP_PICK", .swap, op "OP_CAT", op "OP_SHA256" ] → False := by
    intro t e hm; simp only [List.mem_cons, List.not_mem_nil, or_false] at hm
    rcases hm with h | h | h | h | h | h | h | h | h | h |
      h | h | h | h | h | h | h | h | h <;> cases h
  by_cases h0 : step = 0
  · subst h0
    simp only [↓reduceIte, List.cons_append, List.nil_append]
    exact {
      allOpsSafe := by
        intro x hx; simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
        rcases hx with rfl | rfl | rfl | rfl <;> rfl
      adjSafe := ⟨rfl, rfl, rfl, trivial⟩
      ifBranchesSafe := by
        intro thn els hm; simp only [List.mem_cons, List.not_mem_nil, or_false] at hm
        rcases hm with h | h | h | h
        · cases h
        · cases h
        · cases h
        · cases h; exact ⟨rfl, hThnAll, hThnAdj, hThnNoIf⟩
    }
  · simp only [h0, ↓reduceIte, List.cons_append, List.nil_append]
    exact {
      allOpsSafe := by
        intro x hx; simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
        rcases hx with rfl | rfl | rfl | rfl | rfl <;> rfl
      adjSafe := ⟨rfl, rfl, rfl, rfl, trivial⟩
      ifBranchesSafe := by
        intro thn els hm; simp only [List.mem_cons, List.not_mem_nil, or_false] at hm
        rcases hm with h | h | h | h | h
        · cases h
        · cases h
        · cases h
        · cases h
        · cases h; exact ⟨rfl, hThnAll, hThnAdj, hThnNoIf⟩
    }

private theorem chainStep_head? (step : Nat) : (chainStep step).head? = some (int 2) := rfl

private theorem chainStep_getLast? (step : Nat) :
    ∃ thn, (chainStep step).getLast? = some (.ifOp thn none) := by
  unfold chainStep
  by_cases h0 : step = 0
  · simp only [h0, ↓reduceIte, List.cons_append, List.nil_append]
    exact ⟨_, rfl⟩
  · simp only [h0, ↓reduceIte, List.cons_append, List.nil_append]
    exact ⟨_, rfl⟩

private theorem wotsSafe_chainSteps : WotsPeepholeSafe ((List.range 15).flatMap chainStep) := by
  have hGen : ∀ l : List Nat, WotsPeepholeSafe (l.flatMap chainStep) := by
    intro l
    induction l with
    | nil => exact wotsPeepholeSafe_nil
    | cons a rest ih =>
        simp only [List.flatMap_cons]
        refine wotsPeepholeSafe_append (wotsSafe_chainStep a) ih ?_
        intro x y hxl hyh
        rcases chainStep_getLast? a with ⟨thn, htl⟩
        rw [htl] at hxl; cases hxl
        rfl
  exact hGen (List.range 15)

private theorem wotsSafe_chain (idx : Nat) : WotsPeepholeSafe (chain idx) := by
  unfold chain
  have hPre : WotsPeepholeSafe
      [ op "OP_DUP", int 15, .swap, op "OP_SUB", op "OP_TOALTSTACK"
      , .swap, op "OP_TOALTSTACK"
      , .swap, op "OP_TOALTSTACK"
      , .swap, int N, op "OP_SPLIT", op "OP_TOALTSTACK"
      , int 2, op "OP_PICK", bytes (be4 idx), op "OP_CAT", .swap ] := {
    allOpsSafe := by
      intro x hx; simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
      rcases hx with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
        rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> rfl
    adjSafe := by repeat (constructor; rfl); trivial
    ifBranchesSafe := by
      intro t e hm; simp only [List.mem_cons, List.not_mem_nil, or_false] at hm
      rcases hm with h | h | h | h | h | h | h | h | h |
        h | h | h | h | h | h | h | h | h <;> cases h
  }
  have hPost : WotsPeepholeSafe
      [ op "OP_NIP", op "OP_NIP"
      , op "OP_FROMALTSTACK", op "OP_FROMALTSTACK", op "OP_FROMALTSTACK", op "OP_FROMALTSTACK"
      , op "OP_ROT", op "OP_ADD"
      , .swap, int 3, op "OP_ROLL", op "OP_CAT" ] := {
    allOpsSafe := by
      intro x hx; simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
      rcases hx with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> rfl
    adjSafe := by repeat (constructor; rfl); trivial
    ifBranchesSafe := by
      intro t e hm; simp only [List.mem_cons, List.not_mem_nil, or_false] at hm
      rcases hm with h | h | h | h | h | h | h | h | h | h | h | h <;> cases h
  }
  have hMid : WotsPeepholeSafe
      ([ op "OP_DUP", int 15, .swap, op "OP_SUB", op "OP_TOALTSTACK"
       , .swap, op "OP_TOALTSTACK"
       , .swap, op "OP_TOALTSTACK"
       , .swap, int N, op "OP_SPLIT", op "OP_TOALTSTACK"
       , int 2, op "OP_PICK", bytes (be4 idx), op "OP_CAT", .swap ] ++
       (List.range 15).flatMap chainStep) := by
    refine wotsPeepholeSafe_append hPre wotsSafe_chainSteps ?_
    intro a b hal hbh
    have ha : a = .swap := by
      change some StackOp.swap = some a at hal; exact (Option.some.inj hal).symm
    have hcs0 : ((List.range 15).flatMap chainStep).head? = some (int 2) := by
      have hr : List.range 15 = 0 :: (List.range 15).tail := by decide
      rw [hr, List.flatMap_cons, head?_append_of_ne_nil (by intro hc; simp [chainStep] at hc)]
      rfl
    rw [hcs0] at hbh; cases hbh; rw [ha]; rfl
  refine wotsPeepholeSafe_append hMid hPost ?_
  intro a b hal hbh
  have hb : b = op "OP_NIP" := by cases hbh; rfl
  rw [hb]
  exact isWotsSafePair_right_opcode "OP_NIP" (by decide) (by decide) (by decide) (by decide) a

private theorem chain_head? (idx : Nat) : (chain idx).head? = some (op "OP_DUP") := rfl

private theorem chain_getLast? (idx : Nat) : (chain idx).getLast? = some (op "OP_CAT") := by
  unfold chain
  rw [getLast?_append_of_ne_nil (by intro h; cases h)]
  rfl

private theorem wotsSafe_ltreeNode (height index : Nat) :
    WotsPeepholeSafe (ltreeNode height index) := by
  unfold ltreeNode
  exact {
    allOpsSafe := by
      intro x hx; simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
      rcases hx with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
        rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
        rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
        rfl | rfl | rfl | rfl | rfl | rfl <;> rfl
    adjSafe := by repeat (constructor; rfl); trivial
    ifBranchesSafe := by
      intro t e hm; simp only [List.mem_cons, List.not_mem_nil, or_false] at hm
      rcases hm with h | h | h | h | h | h | h | h | h | h |
        h | h | h | h | h | h | h | h | h | h |
        h | h | h | h | h | h | h | h | h | h |
        h | h | h | h | h | h <;> cases h
  }

private theorem ltreeNode_head? (h i : Nat) : (ltreeNode h i).head? = some (int 64) := rfl

private theorem ltreeNode_getLast? (h i : Nat) :
    (ltreeNode h i).getLast? = some (op "OP_FROMALTSTACK") := rfl

private theorem wotsSafe_ltreeLevel (height len : Nat) :
    WotsPeepholeSafe (ltreeLevel height len) := by
  unfold ltreeLevel
  have hNodes : WotsPeepholeSafe ((List.range (len / 2)).flatMap (ltreeNode height)) :=
    wotsPeepholeSafe_flatMap_uniform (List.range (len / 2)) (ltreeNode height)
      (int 64) (op "OP_FROMALTSTACK")
      (fun i _ => wotsSafe_ltreeNode height i)
      (fun i _ => ltreeNode_head? height i)
      (fun i _ => ltreeNode_getLast? height i)
      rfl
  have hNodesLast : ∀ a, ((List.range (len / 2)).flatMap (ltreeNode height)).getLast? = some a →
      a = op "OP_FROMALTSTACK" := by
    have hGen : ∀ l : List Nat, ∀ a, (l.flatMap (ltreeNode height)).getLast? = some a →
        a = op "OP_FROMALTSTACK" := by
      intro l
      induction l with
      | nil => intro a h; simp at h
      | cons i rest ih =>
          intro a h
          simp only [List.flatMap_cons] at h
          cases rest with
          | nil =>
              simp only [List.flatMap_nil, List.append_nil] at h
              rw [ltreeNode_getLast?] at h; exact (Option.some.inj h).symm
          | cons j rest' =>
              have hne : ((j :: rest').flatMap (ltreeNode height)) ≠ [] := by
                simp only [List.flatMap_cons]
                intro hc; simp [ltreeNode] at hc
              rw [getLast?_append_of_ne_nil hne] at h
              exact ih a h
    exact hGen (List.range (len / 2))
  have hMid : WotsPeepholeSafe (if len % 2 = 1 then [op "OP_CAT"] else [.drop]) := by
    by_cases hodd : len % 2 = 1
    · simp only [hodd, ↓reduceIte]
      exact { allOpsSafe := by intro x hx; simp at hx; subst hx; rfl
              adjSafe := trivial
              ifBranchesSafe := by intro t e h; simp [op] at h }
    · simp only [hodd, ↓reduceIte]
      exact { allOpsSafe := by intro x hx; simp at hx; subst hx; rfl
              adjSafe := trivial
              ifBranchesSafe := by intro t e h; simp at h }
  have hTail : WotsPeepholeSafe [op "OP_0", .swap] := {
    allOpsSafe := by intro x hx; simp at hx; rcases hx with rfl | rfl <;> rfl
    adjSafe := ⟨rfl, trivial⟩
    ifBranchesSafe := by intro t e h; simp [op] at h
  }
  have h1 := wotsPeepholeSafe_append hNodes hMid (fun a b hal hbh => by
    have ha := hNodesLast a hal; subst ha
    by_cases hodd : len % 2 = 1 <;> simp only [hodd, ↓reduceIte] at hbh <;> cases hbh <;> rfl)
  refine wotsPeepholeSafe_append h1 hTail ?_
  intro a b hal hbh
  cases hbh
  exact isWotsSafePair_right_opcode "OP_0" (by decide) (by decide) (by decide) (by decide) a

private theorem ltreeLevel_getLast? (height len : Nat) :
    (ltreeLevel height len).getLast? = some .swap := by
  unfold ltreeLevel
  rw [getLast?_append_of_ne_nil (by intro h; cases h)]
  rfl

private theorem wotsSafe_ltree_go (height len fuel : Nat) :
    WotsPeepholeSafe (ltree.go height len fuel) := by
  induction fuel generalizing height len with
  | zero => exact wotsPeepholeSafe_nil
  | succ f ih =>
      unfold ltree.go
      by_cases hle : len ≤ 1
      · simp only [hle, ↓reduceIte]; exact wotsPeepholeSafe_nil
      · simp only [hle, ↓reduceIte]
        refine wotsPeepholeSafe_append (wotsSafe_ltreeLevel height len)
          (ih (height + 1) ((len + 1) / 2)) ?_
        intro a b hal hbh
        rw [ltreeLevel_getLast?] at hal; cases hal
        -- Head of next ltree.go is either `int 64` (if non-empty ltreeNode), `op "OP_CAT"`, or `.drop` — never `.swap`!
        have hbNeSwap : b ≠ .swap := by
          have hGen : ∀ h' l' f' x, (ltree.go h' l' f').head? = some x → x ≠ .swap := by
            intro h' l' f'
            cases f' with
            | zero => intro x hx; simp [ltree.go] at hx
            | succ f'' =>
                intro x hx
                unfold ltree.go at hx
                by_cases hle' : l' ≤ 1
                · simp [hle'] at hx
                · simp only [hle', ↓reduceIte] at hx
                  have hneL : ltreeLevel h' l' ≠ [] := by
                    unfold ltreeLevel; intro hc
                    have hlen := congrArg List.length hc; simp at hlen
                  rw [head?_append_of_ne_nil hneL] at hx
                  unfold ltreeLevel at hx
                  cases hrg : (List.range (l' / 2)).flatMap (ltreeNode h') with
                  | nil =>
                      rw [hrg, List.nil_append] at hx
                      by_cases hodd : l' % 2 = 1 <;> simp [hodd] at hx <;> (subst hx; intro hc; cases hc)
                  | cons u us =>
                      rw [hrg] at hx
                      have hneN : u :: us ≠ [] := by intro hc; cases hc
                      have hhd : ((List.range (l' / 2)).flatMap (ltreeNode h')).head? = some (int 64) := by
                        cases hrg' : List.range (l' / 2) with
                        | nil => rw [hrg'] at hrg; simp at hrg
                        | cons z zs =>
                            rw [List.flatMap_cons,
                                head?_append_of_ne_nil (by intro hc; simp [ltreeNode] at hc)]
                            rfl
                      rw [hrg] at hhd
                      simp only [List.cons_append, List.head?_cons] at hx hhd
                      rw [hx] at hhd; cases hhd; intro hc; cases hc
          exact hGen (height + 1) ((len + 1) / 2) f b hbh
        cases b with
        | swap => exact absurd rfl hbNeSwap
        | _ => rfl

private theorem wotsSafe_ltree : WotsPeepholeSafe ltree := wotsSafe_ltree_go 0 LEN 8

private theorem ltree_getLast? : ltree.getLast? = some .swap := by
  have hStep : ∀ h l f, l > 1 → (ltree.go h l (f + 1)).getLast? = some .swap := by
    intro h l f
    induction f generalizing h l with
    | zero =>
        intro hl
        unfold ltree.go
        have hnot : ¬ l ≤ 1 := by omega
        simp only [hnot, ↓reduceIte]
        change (ltreeLevel h l ++ []).getLast? = some .swap
        rw [List.append_nil]; exact ltreeLevel_getLast? h l
    | succ f' ih =>
        intro hl
        unfold ltree.go
        have hnot : ¬ l ≤ 1 := by omega
        simp only [hnot, ↓reduceIte]
        by_cases hle2 : (l + 1) / 2 ≤ 1
        · have hnil : ltree.go (h + 1) ((l + 1) / 2) (f' + 1) = [] := by
            unfold ltree.go; simp [hle2]
          rw [hnil, List.append_nil]; exact ltreeLevel_getLast? h l
        · have hne : ltree.go (h + 1) ((l + 1) / 2) (f' + 1) ≠ [] := by
            unfold ltree.go; simp only [hle2, ↓reduceIte]
            intro hc
            have hlen := congrArg List.length hc
            simp [ltreeLevel] at hlen
          rw [getLast?_append_of_ne_nil hne]
          exact ih (h + 1) ((l + 1) / 2) (by omega)
  exact hStep 0 LEN 7 (by decide)

private theorem wotsSafe_msgByte (b : Nat) : WotsPeepholeSafe (msgByte b) := by
  unfold msgByte
  have hNib : WotsPeepholeSafe
      [ int 0, int 1, op "OP_NUM2BIN", op "OP_CAT", op "OP_BIN2NUM"
      , op "OP_DUP", int 16, op "OP_DIV", .swap, int 16, op "OP_MOD" ] := {
    allOpsSafe := by
      intro x hx; simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
      rcases hx with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> rfl
    adjSafe := by repeat (constructor; rfl); trivial
    ifBranchesSafe := by
      intro t e hm; simp only [List.mem_cons, List.not_mem_nil, or_false] at hm
      rcases hm with h | h | h | h | h | h | h | h | h | h | h <;> cases h
  }
  by_cases hlast : b = N - 1
  · simp only [hlast, ↓reduceIte, List.nil_append, List.append_nil]
    have hToAlt : WotsPeepholeSafe [op "OP_TOALTSTACK"] := {
      allOpsSafe := by intro x hx; simp at hx; subst hx; rfl
      adjSafe := trivial
      ifBranchesSafe := by intro t e h; simp [op] at h
    }
    have hFromAlt : WotsPeepholeSafe [op "OP_FROMALTSTACK"] := {
      allOpsSafe := by intro x hx; simp at hx; subst hx; rfl
      adjSafe := trivial
      ifBranchesSafe := by intro t e h; simp [op] at h
    }
    have h1 := wotsPeepholeSafe_append hNib hToAlt (fun a b hal hbh => by
      cases hbh; exact isWotsSafePair_right_opcode "OP_TOALTSTACK" (by decide) (by decide) (by decide) (by decide) a)
    have h2 := wotsPeepholeSafe_append h1 (wotsSafe_chain (2 * (N - 1))) (fun a b hal hbh => by
      rw [chain_head?] at hbh; cases hbh
      exact isWotsSafePair_right_opcode "OP_DUP" (by decide) (by decide) (by decide) (by decide) a)
    have h3 := wotsPeepholeSafe_append h2 hFromAlt (fun a b hal hbh => by
      cases hbh; exact isWotsSafePair_right_opcode "OP_FROMALTSTACK" (by decide) (by decide) (by decide) (by decide) a)
    exact wotsPeepholeSafe_append h3 (wotsSafe_chain (2 * (N - 1) + 1)) (fun a b hal hbh => by
      rw [chain_head?] at hbh; cases hbh
      exact isWotsSafePair_right_opcode "OP_DUP" (by decide) (by decide) (by decide) (by decide) a)
  · simp only [hlast, ↓reduceIte]
    have hPre : WotsPeepholeSafe [int 1, op "OP_SPLIT", .swap] := {
      allOpsSafe := by intro x hx; simp at hx; rcases hx with rfl | rfl | rfl <;> rfl
      adjSafe := ⟨rfl, rfl, trivial⟩
      ifBranchesSafe := by intro t e h; simp [op, int] at h
    }
    have hSave : WotsPeepholeSafe [op "OP_TOALTSTACK", .swap, op "OP_TOALTSTACK"] := {
      allOpsSafe := by intro x hx; simp at hx; rcases hx with rfl | rfl | rfl <;> rfl
      adjSafe := ⟨rfl, rfl, trivial⟩
      ifBranchesSafe := by intro t e h; simp [op] at h
    }
    have hMid : WotsPeepholeSafe [op "OP_FROMALTSTACK", op "OP_FROMALTSTACK", .swap, op "OP_TOALTSTACK"] := {
      allOpsSafe := by intro x hx; simp at hx; rcases hx with rfl | rfl | rfl | rfl <;> rfl
      adjSafe := ⟨rfl, rfl, rfl, trivial⟩
      ifBranchesSafe := by intro t e h; simp [op] at h
    }
    have hEnd : WotsPeepholeSafe [op "OP_FROMALTSTACK"] := {
      allOpsSafe := by intro x hx; simp at hx; subst hx; rfl
      adjSafe := trivial
      ifBranchesSafe := by intro t e h; simp [op] at h
    }
    have h1 := wotsPeepholeSafe_append hPre hNib (fun a b hal hbh => by
      cases hbh; exact isWotsSafePair_right_push (.bigint 0) a)
    have h2 := wotsPeepholeSafe_append h1 hSave (fun a b hal hbh => by
      cases hbh; exact isWotsSafePair_right_opcode "OP_TOALTSTACK" (by decide) (by decide) (by decide) (by decide) a)
    have h3 := wotsPeepholeSafe_append h2 (wotsSafe_chain (2 * b)) (fun a b hal hbh => by
      rw [chain_head?] at hbh; cases hbh
      exact isWotsSafePair_right_opcode "OP_DUP" (by decide) (by decide) (by decide) (by decide) a)
    have h4 := wotsPeepholeSafe_append h3 hMid (fun a b hal hbh => by
      cases hbh; exact isWotsSafePair_right_opcode "OP_FROMALTSTACK" (by decide) (by decide) (by decide) (by decide) a)
    have h5 := wotsPeepholeSafe_append h4 (wotsSafe_chain (2 * b + 1)) (fun a b hal hbh => by
      rw [chain_head?] at hbh; cases hbh
      exact isWotsSafePair_right_opcode "OP_DUP" (by decide) (by decide) (by decide) (by decide) a)
    exact wotsPeepholeSafe_append h5 hEnd (fun a b hal hbh => by
      cases hbh; exact isWotsSafePair_right_opcode "OP_FROMALTSTACK" (by decide) (by decide) (by decide) (by decide) a)

private theorem msgByte_head_isInt (b : Nat) :
    (msgByte b).head? = some (int (if b = N - 1 then 0 else 1)) := by
  unfold msgByte
  by_cases hlast : b = N - 1 <;> simp [hlast]

private theorem wotsSafe_msgBytes_all : WotsPeepholeSafe ((List.range N).flatMap msgByte) := by
  have hGen : ∀ l : List Nat, WotsPeepholeSafe (l.flatMap msgByte) := by
    intro l
    induction l with
    | nil => exact wotsPeepholeSafe_nil
    | cons a rest ih =>
        simp only [List.flatMap_cons]
        refine wotsPeepholeSafe_append (wotsSafe_msgByte a) ih ?_
        intro x y hxl hyh
        cases rest with
        | nil => simp at hyh
        | cons c rest' =>
            simp only [List.flatMap_cons] at hyh
            have hne : msgByte c ≠ [] := by
              intro hc; have := msgByte_head_isInt c; simp [hc] at this
            rw [head?_append_of_ne_nil hne, msgByte_head_isInt] at hyh
            cases hyh
            exact isWotsSafePair_right_push _ x
  exact hGen (List.range N)

private theorem wotsSafe_checksumChain (c : Nat) : WotsPeepholeSafe (checksumChain c) := by
  unfold checksumChain
  have hPre : WotsPeepholeSafe [op "OP_TOALTSTACK", int 0, op "OP_FROMALTSTACK", op "OP_FROMALTSTACK"] := {
    allOpsSafe := by intro x hx; simp at hx; rcases hx with rfl | rfl | rfl | rfl <;> rfl
    adjSafe := ⟨rfl, rfl, rfl, trivial⟩
    ifBranchesSafe := by intro t e h; simp [op, int] at h
  }
  have hPost : WotsPeepholeSafe [.swap, .drop] := {
    allOpsSafe := by intro x hx; simp at hx; rcases hx with rfl | rfl <;> rfl
    adjSafe := ⟨rfl, trivial⟩
    ifBranchesSafe := by intro t e h; simp at h
  }
  have h1 := wotsPeepholeSafe_append hPre (wotsSafe_chain (LEN1 + c)) (fun a b hal hbh => by
    rw [chain_head?] at hbh; cases hbh
    exact isWotsSafePair_right_opcode "OP_DUP" (by decide) (by decide) (by decide) (by decide) a)
  refine wotsPeepholeSafe_append h1 hPost ?_
  intro a b hal hbh
  rw [getLast?_append_of_ne_nil (by intro hc; have := chain_head? (LEN1 + c); simp [hc] at this),
      chain_getLast?] at hal
  cases hal; cases hbh; rfl

private theorem wotsSafe_checksumChains :
    WotsPeepholeSafe ((List.range 3).flatMap checksumChain) :=
  wotsPeepholeSafe_flatMap_uniform (List.range 3) checksumChain
    (op "OP_TOALTSTACK") .drop
    (fun c _ => wotsSafe_checksumChain c)
    (fun _ _ => rfl)
    (fun c _ => by
      unfold checksumChain
      rw [getLast?_append_of_ne_nil (by intro h; cases h)]
      rfl)
    rfl

private theorem wotsSafe_wotsPlusBodyOpsTail : WotsPeepholeSafe wotsPlusBodyOpsTail := by
  unfold wotsPlusBodyOpsTail
  have hPre : WotsPeepholeSafe
      [ op "OP_SIZE", int N, op "OP_EQUALVERIFY"
      , op "OP_ROT", op "OP_ROT"
      , int N, op "OP_SPLIT"
      , int ADDRESS_BYTES, op "OP_SPLIT"
      , int ADDRESS_BYTES, op "OP_SPLIT"
      , op "OP_TOALTSTACK"
      , int 0, int 32, op "OP_NUM2BIN", int 3, op "OP_ROLL"
      , int 0, int 31, op "OP_NUM2BIN", int 3, op "OP_CAT"
      , .swap, op "OP_CAT"
      , op "OP_ROT", op "OP_OVER", .swap, op "OP_CAT", op "OP_TOALTSTACK"
      , op "OP_ROT", op "OP_CAT"
      , op "OP_2SWAP"
      , op "OP_SIZE", int SIG_BYTES, op "OP_EQUALVERIFY"
      , int 0, op "OP_0", int 3, op "OP_ROLL" ] := {
    allOpsSafe := by
      intro x hx; simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
      rcases hx with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
        rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
        rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
        rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> rfl
    adjSafe := by repeat (constructor; rfl); trivial
    ifBranchesSafe := by
      intro t e hm; simp only [List.mem_cons, List.not_mem_nil, or_false] at hm
      rcases hm with h | h | h | h | h | h | h | h | h | h |
        h | h | h | h | h | h | h | h | h | h |
        h | h | h | h | h | h | h | h | h | h |
        h | h | h | h | h | h | h | h | h <;> cases h
  }
  have hCsumPrep : WotsPeepholeSafe
      [ .swap
      , op "OP_DUP", int 16, op "OP_MOD", op "OP_TOALTSTACK"
      , op "OP_DUP", int 16, op "OP_DIV", int 16, op "OP_MOD", op "OP_TOALTSTACK"
      , int 256, op "OP_DIV", int 16, op "OP_MOD", op "OP_TOALTSTACK" ] := {
    allOpsSafe := by
      intro x hx; simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
      rcases hx with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
        rfl | rfl | rfl | rfl | rfl | rfl <;> rfl
    adjSafe := by repeat (constructor; rfl); trivial
    ifBranchesSafe := by
      intro t e hm; simp only [List.mem_cons, List.not_mem_nil, or_false] at hm
      rcases hm with h | h | h | h | h | h | h | h | h | h |
        h | h | h | h | h | h <;> cases h
  }
  have hLtreePrep : WotsPeepholeSafe
      [ .swap, .drop
      , op "OP_ROT", op "OP_ROT", op "OP_2DROP"
      , op "OP_FROMALTSTACK", .swap, op "OP_0", .swap ] := {
    allOpsSafe := by
      intro x hx; simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
      rcases hx with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> rfl
    adjSafe := by repeat (constructor; rfl); trivial
    ifBranchesSafe := by
      intro t e hm; simp only [List.mem_cons, List.not_mem_nil, or_false] at hm
      rcases hm with h | h | h | h | h | h | h | h | h <;> cases h
  }
  have hFinal : WotsPeepholeSafe [op "OP_FROMALTSTACK", op "OP_EQUAL", op "OP_NIP", op "OP_NIP"] := {
    allOpsSafe := by intro x hx; simp at hx; rcases hx with rfl | rfl | rfl | rfl <;> rfl
    adjSafe := ⟨rfl, rfl, rfl, trivial⟩
    ifBranchesSafe := by intro t e h; simp [op] at h
  }
  have h1 := wotsPeepholeSafe_append hPre wotsSafe_msgBytes_all (fun a b hal hbh => by
    have ha : a = op "OP_ROLL" := by
      change some (op "OP_ROLL") = some a at hal; exact (Option.some.inj hal).symm
    rw [ha]; exact isWotsSafePair_left_opcode "OP_ROLL" (by decide) (by decide) b)
  have hMsgLast : ((List.range N).flatMap msgByte).getLast? = some (op "OP_CAT") := by
    have hr : List.range N = List.range (N - 1) ++ [N - 1] := by decide
    rw [hr, List.flatMap_append, List.flatMap_cons, List.flatMap_nil, List.append_nil]
    have hlast : (msgByte (N - 1)).getLast? = some (op "OP_CAT") := by
      unfold msgByte
      simp only [↓reduceIte, List.nil_append, List.append_nil]
      rw [getLast?_append_of_ne_nil (by intro hc; have := chain_head? (2 * (N - 1) + 1); simp [hc] at this)]
      exact chain_getLast? (2 * (N - 1) + 1)
    have hne : msgByte (N - 1) ≠ [] := by intro hc; simp [hc] at hlast
    rw [getLast?_append_of_ne_nil hne]; exact hlast
  have h2 := wotsPeepholeSafe_append h1 hCsumPrep (fun a b hal hbh => by
    have hne : (List.range N).flatMap msgByte ≠ [] := by intro hc; simp [hc] at hMsgLast
    rw [getLast?_append_of_ne_nil hne, hMsgLast] at hal
    cases hal; cases hbh; rfl)
  have h3 := wotsPeepholeSafe_append h2 wotsSafe_checksumChains (fun a b hal hbh => by
    have hne : [ .swap
               , op "OP_DUP", int 16, op "OP_MOD", op "OP_TOALTSTACK"
               , op "OP_DUP", int 16, op "OP_DIV", int 16, op "OP_MOD", op "OP_TOALTSTACK"
               , int 256, op "OP_DIV", int 16, op "OP_MOD", op "OP_TOALTSTACK" ] ≠ [] := by intro h; cases h
    rw [getLast?_append_of_ne_nil hne] at hal
    have ha : a = op "OP_TOALTSTACK" := by
      change some (op "OP_TOALTSTACK") = some a at hal; exact (Option.some.inj hal).symm
    rw [ha]; cases b <;> rfl)
  have h4 := wotsPeepholeSafe_append h3 hLtreePrep (fun a b hal hbh => by
    have hcsLast : ((List.range 3).flatMap checksumChain).getLast? = some .drop := by
      have hr : List.range 3 = [0, 1, 2] := rfl
      rw [hr]; simp only [List.flatMap_cons, List.flatMap_nil, List.append_nil]
      have hne2 : checksumChain 2 ≠ [] := by unfold checksumChain; intro hc; simp at hc
      rw [getLast?_append_of_ne_nil (by intro hc; simp [hne2] at hc),
          getLast?_append_of_ne_nil hne2]
      unfold checksumChain
      rw [getLast?_append_of_ne_nil (by intro h; cases h)]; rfl
    have hne : (List.range 3).flatMap checksumChain ≠ [] := by intro hc; simp [hc] at hcsLast
    rw [getLast?_append_of_ne_nil hne, hcsLast] at hal
    cases hal; cases hbh; rfl)
  have h5 := wotsPeepholeSafe_append h4 wotsSafe_ltree (fun a b hal hbh => by
    have hne : [ .swap, .drop
               , op "OP_ROT", op "OP_ROT", op "OP_2DROP"
               , op "OP_FROMALTSTACK", .swap, op "OP_0", .swap ] ≠ [] := by intro h; cases h
    rw [getLast?_append_of_ne_nil hne] at hal
    have ha : a = .swap := by
      change some StackOp.swap = some a at hal; exact (Option.some.inj hal).symm
    have hb : b = int 64 := by
      have hhd : ltree.head? = some (int 64) := by
        unfold ltree ltree.go
        have hnot : ¬ LEN ≤ 1 := by decide
        simp only [hnot, ↓reduceIte]
        have hneL : ltreeLevel 0 LEN ≠ [] := by
          unfold ltreeLevel; intro hc; have := congrArg List.length hc; simp at this
        rw [head?_append_of_ne_nil hneL]
        unfold ltreeLevel
        have hr : List.range (LEN / 2) = 0 :: (List.range (LEN / 2)).tail := by decide
        rw [hr, List.flatMap_cons]
        have hneN : ltreeNode 0 0 ≠ [] := by intro hc; simp [ltreeNode] at hc
        rw [head?_append_of_ne_nil (by intro hc; simp [hneN] at hc),
            head?_append_of_ne_nil (by intro hc; simp [hneN] at hc),
            head?_append_of_ne_nil hneN]
        rfl
      rw [hhd] at hbh; exact (Option.some.inj hbh).symm
    rw [ha, hb]; rfl)
  refine wotsPeepholeSafe_append h5 hFinal ?_
  intro a b hal hbh
  have hne : ltree ≠ [] := by intro hc; have := ltree_getLast?; simp [hc] at this
  rw [getLast?_append_of_ne_nil hne, ltree_getLast?] at hal
  cases hal; cases hbh; rfl

theorem wotsSafe_wotsPlusBodyOps : WotsPeepholeSafe WotsPlus.wotsPlusBodyOps := by
  rw [wotsPlusBodyOps_eq_rot_cons_tail]
  exact wotsPeepholeSafe_cons rfl (fun _ _ h => nomatch h) wotsSafe_wotsPlusBodyOpsTail
    (fun b hbh => by
      have hb : b = op "OP_SIZE" := by
        change some (op "OP_SIZE") = some b at hbh; exact (Option.some.inj hbh).symm
      rw [hb]; rfl)

/-- **Structural peephole identity on `WotsPlus.wotsPlusBodyOps`:**
All four production peephole passes leave `wotsPlusBodyOps` byte-for-byte unchanged. -/
theorem peepholeMethodOps_wotsPlusBodyOps_eq :
    peepholeRollPickFold
      (peepholeChainFold
        (peepholePostFold
          (peepholePassAll WotsPlus.wotsPlusBodyOps))) =
    WotsPlus.wotsPlusBodyOps :=
  peepholeMethodOps_id_of_wotsSafe wotsSafe_wotsPlusBodyOps

/-! ## Section 4: Full `Pipeline.compile` connection for `PostQuantumWOTSPlusWallet` -/

/-- The 26-op prefix emitted by `Lower.lower` for `PostQuantumWOTSPlusWallet.spend`
immediately before `WotsPlus.wotsPlusBodyOps` (before `applyDoubleSwap` eliminates
the three `[.swap, .swap]` pairs, `applyCheckSigVerifyFuse`/`applyEqualVerifyFuse`
fuse the three `VERIFY` pairs, and `applyRot3Elim` cancels `ROT⁶ → []`). -/
def walletLowerPrefix (ecdsaPKH wotsPKH : ByteArray) : List StackOp :=
  [ .dup, op "OP_HASH160", .push (.bytes ecdsaPKH), .swap, .swap, op "OP_EQUAL", op "OP_VERIFY"
  , .over, .swap, .swap, .swap, op "OP_CHECKSIG", op "OP_VERIFY"
  , .over, op "OP_SHA256", .push (.bytes wotsPKH), .swap, .swap, op "OP_EQUAL", op "OP_VERIFY"
  , op "OP_SHA256", .rot, .rot, .rot, .rot, .rot ]

/-- Single-binding step helper for `Lower.lowerBindingsP` (avoids unfolding the
well-founded `lowerBindingsP` recursively inside `simp`). -/
private theorem step_lb
    {progMethods : List ANFMethod} {props : List ANFProperty}
    {budget idx : Nat} {lastUses : List (String × Nat)}
    {outer localB : List String} {constInts : List (String × Int)}
    {sm : Lower.StackMap} {name : String} {v : ANFValue} {rest : List ANFBinding}
    {rawSlots : List String} {inBr : Bool} {arrElems : List (String × List String)}
    {ops1 ops2 : List StackOp} {sm1 sm2 : Lower.StackMap} {localB1 : List String}
    (h1 : Lower.lowerValueP progMethods props budget idx lastUses outer localB constInts sm name v rawSlots inBr arrElems =
          (ops1, sm1, localB1))
    (h2 : Lower.lowerBindingsP progMethods props budget (idx + 1) lastUses outer localB1 constInts sm1 rest rawSlots inBr arrElems =
          (ops2, sm2)) :
    Lower.lowerBindingsP progMethods props budget idx lastUses outer localB constInts sm (ANFBinding.mk name v :: rest) rawSlots inBr arrElems =
      (ops1 ++ ops2, sm2) := by
  rw [Lower.lowerBindingsP, h1]
  dsimp only
  rw [h2]

/-- General O(1) helper for `Lower.lowerMethodCore` on a public method ending in
`assert` whose `lowerBindingsP` emits `pre ++ body ++ [OP_VERIFY]` with empty
final stack map. Never unfolds `body`. -/
private theorem lowerMethodCore_append_verify_eq
    (progMethods : List ANFMethod) (props : List ANFProperty) (m : ANFMethod)
    (pre body : List StackOp)
    (hPub : m.isPublic = true)
    (hAssert : Lower.bodyEndsInAssert m.body = true)
    (hNotIf : Lower.bodyEndsInIf m.body = false)
    (hSL : Lower.programNeedsScriptLevelCodeSeparator progMethods props m = false)
    (hPre : Lower.bindingsUseCheckPreimage m.body = false)
    (hRaw :
      Lower.lowerBindingsP progMethods props Lower.defaultInlineBudget 0
        (Lower.computeLastUses m.body) [] (m.body.map (·.name))
        (Lower.collectConstInts m.body) ((m.params.map (fun p => some p.name)).reverse) m.body
        (Lower.collectRawSlots m.body) false (Lower.arrayElemsOf m.body)
      = (pre ++ body ++ [op "OP_VERIFY"], [])) :
    Lower.lowerMethodCore progMethods props m =
      { name := m.name, ops := pre ++ body, maxStackDepth := 0, needsCodeSeparator := false } := by
  unfold Lower.lowerMethodCore
  simp only [hPub, hAssert, hNotIf, hSL, hPre, Bool.and_false, Bool.true_and,
    Bool.false_eq_true, ↓reduceIte]
  rw [hRaw]
  rw [getLast?_append_of_ne_nil (by intro h; cases h)]
  change ({ name := m.name
          , ops := (if true = true then (pre ++ body ++ [op "OP_VERIFY"]).dropLast
                    else pre ++ body ++ [op "OP_VERIFY"]) ++ List.replicate 0 StackOp.nip
          , maxStackDepth := 0
          , needsCodeSeparator := false } : StackMethod) = _
  simp only [↓reduceIte, List.replicate_zero, List.append_nil, dropLast_append_singleton]

/-- Exact `Lower.lower` output for `postQuantumWOTSPlusWalletProg`. Proved without
unfolding `WotsPlus.wotsPlusBodyOps` in O(1). -/
theorem lower_postQuantumWOTSPlusWallet_eq (ecdsaPKH wotsPKH : ByteArray) :
    Lower.lower (postQuantumWOTSPlusWalletProg ecdsaPKH wotsPKH) =
      { contractName := "PostQuantumWOTSPlusWallet"
      , methods :=
          [{ name := "spend"
           , ops := walletLowerPrefix ecdsaPKH wotsPKH ++ WotsPlus.wotsPlusBodyOps
           , maxStackDepth := 0
           , needsCodeSeparator := false }] } := by
  unfold Lower.lower postQuantumWOTSPlusWalletProg
  simp only [List.filter_cons, List.filter_nil, Bool.false_eq_true, ↓reduceIte,
    List.map_cons, List.map_nil]
  rw [Lower.lowerMethod_of_noShadow _ _ _ rfl]
  refine congrArg (fun m : StackMethod => ({ contractName := "PostQuantumWOTSPlusWallet", methods := [m] } : StackProgram)) ?_
  refine lowerMethodCore_append_verify_eq _ _ _ (walletLowerPrefix ecdsaPKH wotsPKH)
    WotsPlus.wotsPlusBodyOps rfl rfl rfl
    (by simp [Lower.programNeedsScriptLevelCodeSeparator, Lower.methodNeedsCodePart,
              Lower.varLenPropNames, Lower.bindingsUseCodePart, Lower.bindingsReadVarLenState,
              Lower.listContains])
    (by simp [Lower.bindingsUseCheckPreimage]) ?_
  let lu : List (String × Nat) :=
    [ ("t18", 19), ("t17", 18), ("t16", 18), ("t15", 18), ("wotsPubKey", 17)
    , ("wotsSig", 16), ("t14", 15), ("sig", 14), ("t12", 13), ("t11", 12)
    , ("t10", 12), ("t9", 10), ("t7", 8), ("t6", 7), ("t5", 7), ("pubKey", 6)
    , ("t3", 4), ("t2", 3), ("t1", 3), ("t0", 1) ]
  let lb : List String :=
    [ "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9"
    , "t10", "t11", "t12", "t13", "t14", "t15", "t16", "t17", "t18", "t19" ]
  let pm := (postQuantumWOTSPlusWalletProg ecdsaPKH wotsPKH).methods
  let pr := (postQuantumWOTSPlusWalletProg ecdsaPKH wotsPKH).properties
  have s0 : Lower.lowerValueP pm pr Lower.defaultInlineBudget 0 lu [] lb []
      [some "pubKey", some "sig", some "wotsPubKey", some "wotsSig"]
      "t0" (.loadParam "pubKey") [] false [] =
      ([.dup], [some "t0", some "pubKey", some "sig", some "wotsPubKey", some "wotsSig"], lb) := by
    unfold Lower.lowerValueP; rfl
  have s1 : Lower.lowerValueP pm pr Lower.defaultInlineBudget 1 lu [] lb []
      [some "t0", some "pubKey", some "sig", some "wotsPubKey", some "wotsSig"]
      "t1" (.call "hash160" ["t0"]) [] false [] =
      ([op "OP_HASH160"], [some "t1", some "pubKey", some "sig", some "wotsPubKey", some "wotsSig"], lb) := by
    unfold Lower.lowerValueP
    simp [Lower.isExtractor, show "hash160".startsWith "extract" = false by decide +kernel]
    exact ⟨rfl, rfl⟩
  have s2 : Lower.lowerValueP pm pr Lower.defaultInlineBudget 2 lu [] lb []
      [some "t1", some "pubKey", some "sig", some "wotsPubKey", some "wotsSig"]
      "t2" (.loadProp "ecdsaPubKeyHash") [] false [] =
      ([.push (.bytes ecdsaPKH)], [some "t2", some "t1", some "pubKey", some "sig", some "wotsPubKey", some "wotsSig"], lb) := by
    unfold Lower.lowerValueP; rfl
  have s3 : Lower.lowerValueP pm pr Lower.defaultInlineBudget 3 lu [] lb []
      [some "t2", some "t1", some "pubKey", some "sig", some "wotsPubKey", some "wotsSig"]
      "t3" (.binOp "===" "t1" "t2" (some "bytes")) [] false [] =
      ([.swap, .swap, op "OP_EQUAL"], [some "t3", some "pubKey", some "sig", some "wotsPubKey", some "wotsSig"], lb) := by
    unfold Lower.lowerValueP; simp; exact ⟨rfl, rfl⟩
  have s4 : Lower.lowerValueP pm pr Lower.defaultInlineBudget 4 lu [] lb []
      [some "t3", some "pubKey", some "sig", some "wotsPubKey", some "wotsSig"]
      "t4" (.assert "t3") [] false [] =
      ([op "OP_VERIFY"], [some "pubKey", some "sig", some "wotsPubKey", some "wotsSig"], lb) := by
    unfold Lower.lowerValueP; rfl
  have s5 : Lower.lowerValueP pm pr Lower.defaultInlineBudget 5 lu [] lb []
      [some "pubKey", some "sig", some "wotsPubKey", some "wotsSig"]
      "t5" (.loadParam "sig") [] false [] =
      ([.over], [some "t5", some "pubKey", some "sig", some "wotsPubKey", some "wotsSig"], lb) := by
    unfold Lower.lowerValueP; rfl
  have s6 : Lower.lowerValueP pm pr Lower.defaultInlineBudget 6 lu [] lb []
      [some "t5", some "pubKey", some "sig", some "wotsPubKey", some "wotsSig"]
      "t6" (.loadParam "pubKey") [] false [] =
      ([.swap], [some "t6", some "t5", some "sig", some "wotsPubKey", some "wotsSig"], lb) := by
    unfold Lower.lowerValueP; rfl
  have s7 : Lower.lowerValueP pm pr Lower.defaultInlineBudget 7 lu [] lb []
      [some "t6", some "t5", some "sig", some "wotsPubKey", some "wotsSig"]
      "t7" (.call "checkSig" ["t5", "t6"]) [] false [] =
      ([.swap, .swap, op "OP_CHECKSIG"], [some "t7", some "sig", some "wotsPubKey", some "wotsSig"], lb) := by
    unfold Lower.lowerValueP; simp [Lower.isExtractor]; exact ⟨rfl, rfl⟩
  have s8 : Lower.lowerValueP pm pr Lower.defaultInlineBudget 8 lu [] lb []
      [some "t7", some "sig", some "wotsPubKey", some "wotsSig"]
      "t8" (.assert "t7") [] false [] =
      ([op "OP_VERIFY"], [some "sig", some "wotsPubKey", some "wotsSig"], lb) := by
    unfold Lower.lowerValueP; rfl
  have s9 : Lower.lowerValueP pm pr Lower.defaultInlineBudget 9 lu [] lb []
      [some "sig", some "wotsPubKey", some "wotsSig"]
      "t9" (.loadParam "wotsPubKey") [] false [] =
      ([.over], [some "t9", some "sig", some "wotsPubKey", some "wotsSig"], lb) := by
    unfold Lower.lowerValueP; rfl
  have s10 : Lower.lowerValueP pm pr Lower.defaultInlineBudget 10 lu [] lb []
      [some "t9", some "sig", some "wotsPubKey", some "wotsSig"]
      "t10" (.call "sha256" ["t9"]) [] false [] =
      ([op "OP_SHA256"], [some "t10", some "sig", some "wotsPubKey", some "wotsSig"], lb) := by
    unfold Lower.lowerValueP
    simp [Lower.isExtractor, show "sha256".startsWith "extract" = false by decide +kernel]
    exact ⟨rfl, rfl⟩
  have s11 : Lower.lowerValueP pm pr Lower.defaultInlineBudget 11 lu [] lb []
      [some "t10", some "sig", some "wotsPubKey", some "wotsSig"]
      "t11" (.loadProp "wotsPubKeyHash") [] false [] =
      ([.push (.bytes wotsPKH)], [some "t11", some "t10", some "sig", some "wotsPubKey", some "wotsSig"], lb) := by
    unfold Lower.lowerValueP; rfl
  have s12 : Lower.lowerValueP pm pr Lower.defaultInlineBudget 12 lu [] lb []
      [some "t11", some "t10", some "sig", some "wotsPubKey", some "wotsSig"]
      "t12" (.binOp "===" "t10" "t11" (some "bytes")) [] false [] =
      ([.swap, .swap, op "OP_EQUAL"], [some "t12", some "sig", some "wotsPubKey", some "wotsSig"], lb) := by
    unfold Lower.lowerValueP; simp; exact ⟨rfl, rfl⟩
  have s13 : Lower.lowerValueP pm pr Lower.defaultInlineBudget 13 lu [] lb []
      [some "t12", some "sig", some "wotsPubKey", some "wotsSig"]
      "t13" (.assert "t12") [] false [] =
      ([op "OP_VERIFY"], [some "sig", some "wotsPubKey", some "wotsSig"], lb) := by
    unfold Lower.lowerValueP; rfl
  have s14 : Lower.lowerValueP pm pr Lower.defaultInlineBudget 14 lu [] lb []
      [some "sig", some "wotsPubKey", some "wotsSig"]
      "t14" (.loadParam "sig") [] false [] =
      ([], [some "t14", some "wotsPubKey", some "wotsSig"], lb) := by
    unfold Lower.lowerValueP; rfl
  have s15 : Lower.lowerValueP pm pr Lower.defaultInlineBudget 15 lu [] lb []
      [some "t14", some "wotsPubKey", some "wotsSig"]
      "t15" (.call "sha256" ["t14"]) [] false [] =
      ([op "OP_SHA256"], [some "t15", some "wotsPubKey", some "wotsSig"], lb) := by
    unfold Lower.lowerValueP
    simp [Lower.isExtractor, show "sha256".startsWith "extract" = false by decide +kernel]
    exact ⟨rfl, rfl⟩
  have s16 : Lower.lowerValueP pm pr Lower.defaultInlineBudget 16 lu [] lb []
      [some "t15", some "wotsPubKey", some "wotsSig"]
      "t16" (.loadParam "wotsSig") [] false [] =
      ([.rot], [some "t16", some "t15", some "wotsPubKey"], lb) := by
    unfold Lower.lowerValueP; rfl
  have s17 : Lower.lowerValueP pm pr Lower.defaultInlineBudget 17 lu [] lb []
      [some "t16", some "t15", some "wotsPubKey"]
      "t17" (.loadParam "wotsPubKey") [] false [] =
      ([.rot], [some "t17", some "t16", some "t15"], lb) := by
    unfold Lower.lowerValueP; rfl
  have s18 : Lower.lowerValueP pm pr Lower.defaultInlineBudget 18 lu [] lb []
      [some "t17", some "t16", some "t15"]
      "t18" (.call "verifyWOTSPlus" ["t15", "t16", "t17"]) [] false [] =
      ([.rot, .rot, .rot] ++ WotsPlus.wotsPlusBodyOps, [some "t18"], lb) := by
    unfold Lower.lowerValueP
    simp [Lower.isExtractor, show "verifyWOTSPlus".startsWith "extract" = false by decide +kernel]
    exact ⟨rfl, rfl⟩
  have s19 : Lower.lowerValueP pm pr Lower.defaultInlineBudget 19 lu [] lb []
      [some "t18"] "t19" (.assert "t18") [] false [] =
      ([op "OP_VERIFY"], [], lb) := by
    unfold Lower.lowerValueP; rfl
  have s20 : Lower.lowerBindingsP pm pr Lower.defaultInlineBudget 20 lu [] lb [] [] [] [] false [] =
      ([], []) := by
    rw [Lower.lowerBindingsP]
  have hall :=
    step_lb s0 <| step_lb s1 <| step_lb s2 <| step_lb s3 <| step_lb s4 <|
    step_lb s5 <| step_lb s6 <| step_lb s7 <| step_lb s8 <| step_lb s9 <|
    step_lb s10 <| step_lb s11 <| step_lb s12 <| step_lb s13 <| step_lb s14 <|
    step_lb s15 <| step_lb s16 <| step_lb s17 <| step_lb s18 <| step_lb s19 s20
  let spendBody : List ANFBinding :=
    [ ANFBinding.mk "t0" (.loadParam "pubKey")
    , ANFBinding.mk "t1" (.call "hash160" ["t0"])
    , ANFBinding.mk "t2" (.loadProp "ecdsaPubKeyHash")
    , ANFBinding.mk "t3" (.binOp "===" "t1" "t2" (some "bytes"))
    , ANFBinding.mk "t4" (.assert "t3")
    , ANFBinding.mk "t5" (.loadParam "sig")
    , ANFBinding.mk "t6" (.loadParam "pubKey")
    , ANFBinding.mk "t7" (.call "checkSig" ["t5", "t6"])
    , ANFBinding.mk "t8" (.assert "t7")
    , ANFBinding.mk "t9" (.loadParam "wotsPubKey")
    , ANFBinding.mk "t10" (.call "sha256" ["t9"])
    , ANFBinding.mk "t11" (.loadProp "wotsPubKeyHash")
    , ANFBinding.mk "t12" (.binOp "===" "t10" "t11" (some "bytes"))
    , ANFBinding.mk "t13" (.assert "t12")
    , ANFBinding.mk "t14" (.loadParam "sig")
    , ANFBinding.mk "t15" (.call "sha256" ["t14"])
    , ANFBinding.mk "t16" (.loadParam "wotsSig")
    , ANFBinding.mk "t17" (.loadParam "wotsPubKey")
    , ANFBinding.mk "t18" (.call "verifyWOTSPlus" ["t15", "t16", "t17"])
    , ANFBinding.mk "t19" (.assert "t18") ]
  have hLU : Lower.computeLastUses spendBody = lu := by
    simp [spendBody, lu, Lower.computeLastUses, Lower.computeLastUses.go, Lower.collectRefs, Lower.lastUsesUpdate]
  have hCI : Lower.collectConstInts spendBody = [] := by
    simp [spendBody, Lower.collectConstInts]
  have hRS : Lower.collectRawSlots spendBody = [] := by
    simp [spendBody, Lower.collectRawSlots]
  have hAE : Lower.arrayElemsOf spendBody = [] := by
    simp [spendBody, Lower.arrayElemsOf]
  change Lower.lowerBindingsP pm pr Lower.defaultInlineBudget 0
    (Lower.computeLastUses spendBody) [] lb (Lower.collectConstInts spendBody)
    [some "pubKey", some "sig", some "wotsPubKey", some "wotsSig"] spendBody
    (Lower.collectRawSlots spendBody) false (Lower.arrayElemsOf spendBody) = _
  rw [hLU, hCI, hRS, hAE]
  simpa [walletLowerPrefix, List.append_assoc] using hall

private theorem peepholePassAllFlat_walletLower (ecdsaPKH wotsPKH : ByteArray)
    (suf : List StackOp) :
    peepholePassAllFlat (walletLowerPrefix ecdsaPKH wotsPKH ++ .rot :: suf) =
      walletPrefix ecdsaPKH wotsPKH ++ [.rot, .rot, .rot, .rot, .rot, .rot] ++
        peepholePassAllFlat suf := by
  unfold peepholePassAllFlat passAllInner15 passStage4 passStage3 passStage2 passStage1
  let afterSwap : List StackOp :=
    [ .dup, op "OP_HASH160", .push (.bytes ecdsaPKH), op "OP_EQUAL", op "OP_VERIFY"
    , .over, .swap, op "OP_CHECKSIG", op "OP_VERIFY"
    , .over, op "OP_SHA256", .push (.bytes wotsPKH), op "OP_EQUAL", op "OP_VERIFY"
    , op "OP_SHA256", .rot, .rot, .rot, .rot, .rot ]
  have h1 : ∀ t, applyDropAfterPush (walletLowerPrefix ecdsaPKH wotsPKH ++ .rot :: t) =
      walletLowerPrefix ecdsaPKH wotsPKH ++ .rot :: applyDropAfterPush t := fun _ => rfl
  have h2 : ∀ t, applyDupDrop (walletLowerPrefix ecdsaPKH wotsPKH ++ .rot :: t) =
      walletLowerPrefix ecdsaPKH wotsPKH ++ .rot :: applyDupDrop t := fun _ => rfl
  have h3 : ∀ t, applyDoubleSwap (walletLowerPrefix ecdsaPKH wotsPKH ++ .rot :: t) =
      afterSwap ++ .rot :: applyDoubleSwap t := fun _ => rfl
  have h4 : ∀ t, applyPushPushAdd (afterSwap ++ .rot :: t) =
      afterSwap ++ .rot :: applyPushPushAdd t := fun _ => rfl
  have h5 : ∀ t, applyPushPushSub (afterSwap ++ .rot :: t) =
      afterSwap ++ .rot :: applyPushPushSub t := fun _ => rfl
  have h6 : ∀ t, applyPushPushMul (afterSwap ++ .rot :: t) =
      afterSwap ++ .rot :: applyPushPushMul t := fun _ => rfl
  have h7 : ∀ t, applyAddZero (afterSwap ++ .rot :: t) =
      afterSwap ++ .rot :: applyAddZero t := fun _ => rfl
  have h8 : ∀ t, applySubZero (afterSwap ++ .rot :: t) =
      afterSwap ++ .rot :: applySubZero t := fun _ => rfl
  have h9 : ∀ t, applyOneAdd (afterSwap ++ .rot :: t) =
      afterSwap ++ .rot :: applyOneAdd t := fun _ => rfl
  have h10 : ∀ t, applyOneSub (afterSwap ++ .rot :: t) =
      afterSwap ++ .rot :: applyOneSub t := fun _ => rfl
  have h11 : ∀ t, applyDoubleNegate (afterSwap ++ .rot :: t) =
      afterSwap ++ .rot :: applyDoubleNegate t := fun _ => rfl
  have h12 : ∀ t, applyDoubleNot (afterSwap ++ .rot :: t) =
      afterSwap ++ .rot :: applyDoubleNot t := fun _ => rfl
  have h13 : ∀ t, applyDoubleOver (afterSwap ++ .rot :: t) =
      afterSwap ++ .rot :: applyDoubleOver t := fun _ => rfl
  have h14 : ∀ t, applyDoubleDrop (afterSwap ++ .rot :: t) =
      afterSwap ++ .rot :: applyDoubleDrop t := fun _ => rfl
  have h15 : ∀ t, applyDoubleSha256 (afterSwap ++ .rot :: t) =
      afterSwap ++ .rot :: applyDoubleSha256 t := fun _ => rfl
  have h16 : ∀ t, applyCheckMultiSigVerifyFuse (afterSwap ++ .rot :: t) =
      afterSwap ++ .rot :: applyCheckMultiSigVerifyFuse t := fun _ => rfl
  have h17 : ∀ t, applyZeroNumEqual (afterSwap ++ .rot :: t) =
      afterSwap ++ .rot :: applyZeroNumEqual t := fun _ => rfl
  have h18 : ∀ t, applyNumEqualVerifyFuse (afterSwap ++ .rot :: t) =
      afterSwap ++ .rot :: applyNumEqualVerifyFuse t := fun _ => rfl
  let mid : List StackOp :=
    [ .dup, op "OP_HASH160", .push (.bytes ecdsaPKH), op "OP_EQUAL", op "OP_VERIFY"
    , .over, .swap, op "OP_CHECKSIGVERIFY"
    , .over, op "OP_SHA256", .push (.bytes wotsPKH), op "OP_EQUAL", op "OP_VERIFY"
    , op "OP_SHA256", .rot, .rot, .rot, .rot, .rot ]
  have h19 : ∀ t, applyCheckSigVerifyFuse (afterSwap ++ .rot :: t) =
      mid ++ .rot :: applyCheckSigVerifyFuse t := fun _ => rfl
  have h20 : ∀ t, applyEqualVerifyFuse (mid ++ .rot :: t) =
      walletPrefix ecdsaPKH wotsPKH ++ [.rot, .rot, .rot, .rot, .rot, .rot] ++
        applyEqualVerifyFuse t := fun _ => rfl
  rw [h1, h2, h3, h4, h5, h6, h7, h8, h9, h10, h11, h12, h13, h14, h15, h16, h17, h18, h19, h20]

private theorem peepholePostFoldFlat_walletPrefix (ecdsaPKH wotsPKH : ByteArray)
    (suf : List StackOp) :
    applyPushOneSub
      (applyPushOneAdd
        (walletPrefix ecdsaPKH wotsPKH ++ [.rot, .rot, .rot, .rot, .rot, .rot] ++ suf)) =
      walletPrefix ecdsaPKH wotsPKH ++ [.rot, .rot, .rot, .rot, .rot, .rot] ++
        applyPushOneSub (applyPushOneAdd suf) := rfl

private theorem peepholeChainFoldStep_walletPrefix (ecdsaPKH wotsPKH : ByteArray)
    (suf : List StackOp) :
    applyPushAddPushSub
      (applyPushAddPushAdd
        (walletPrefix ecdsaPKH wotsPKH ++ [.rot, .rot, .rot, .rot, .rot, .rot] ++ suf)) =
      walletPrefix ecdsaPKH wotsPKH ++ [.rot, .rot, .rot, .rot, .rot, .rot] ++
        applyPushAddPushSub (applyPushAddPushAdd suf) := rfl

private theorem applyRot3Elim_walletPrefix (ecdsaPKH wotsPKH : ByteArray)
    (suf : List StackOp) :
    applyRot3Elim (walletPrefix ecdsaPKH wotsPKH ++ [.rot, .rot, .rot, .rot, .rot, .rot] ++ suf) =
      walletPrefix ecdsaPKH wotsPKH ++ applyRot3Elim suf := rfl

private theorem walletLowerPrefix_noIf (ecdsaPKH wotsPKH : ByteArray) :
    ∀ thn els, .ifOp thn els ∈ walletLowerPrefix ecdsaPKH wotsPKH → False := by
  intro t e hm
  unfold walletLowerPrefix at hm
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hm
  rcases hm with h | h | h | h | h | h | h | h | h | h |
    h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h <;> cases h

private theorem walletPrefix6_noIf (ecdsaPKH wotsPKH : ByteArray) :
    ∀ thn els, .ifOp thn els ∈
      (walletPrefix ecdsaPKH wotsPKH ++ [.rot, .rot, .rot, .rot, .rot, .rot]) → False := by
  intro t e hm
  unfold walletPrefix at hm
  simp only [List.cons_append, List.nil_append, List.mem_cons, List.not_mem_nil, or_false] at hm
  rcases hm with h | h | h | h | h | h | h | h | h | h |
    h | h | h | h | h | h | h | h <;> cases h

private theorem walletPrefix6_noSmallRP (ecdsaPKH wotsPKH : ByteArray) :
    ∀ x, x ∈ (walletPrefix ecdsaPKH wotsPKH ++ [.rot, .rot, .rot, .rot, .rot, .rot]) →
      x ≠ .roll 0 ∧ x ≠ .roll 1 ∧ x ≠ .roll 2 ∧ x ≠ .pick 0 ∧ x ≠ .pick 1 := by
  intro x hx
  unfold walletPrefix at hx
  simp only [List.cons_append, List.nil_append, List.mem_cons, List.not_mem_nil, or_false] at hx
  rcases hx with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    exact ⟨(by intro h; cases h), (by intro h; cases h), (by intro h; cases h),
           (by intro h; cases h), (by intro h; cases h)⟩

/-- **Full peephole proof for `PostQuantumWOTSPlusWallet.spend`:**
Fuses the 3 `OP_* + OP_VERIFY` pairs, cancels the 6 consecutive `.rot`s at the
`verifyWOTSPlus` boundary, and preserves `wotsPlusBodyOpsTail` unchanged. -/
theorem peephole_walletLower_eq (ecdsaPKH wotsPKH : ByteArray) :
    peepholeRollPickFold
      (peepholeChainFold
        (peepholePostFold
          (peepholePassAll (walletLowerPrefix ecdsaPKH wotsPKH ++ WotsPlus.wotsPlusBodyOps)))) =
    walletDeployedOps ecdsaPKH wotsPKH := by
  rw [wotsPlusBodyOps_eq_rot_cons_tail]
  have hTail := wotsSafe_wotsPlusBodyOpsTail
  -- Pass 1: peepholePassAll
  have hP1 : peepholePassAll (walletLowerPrefix ecdsaPKH wotsPKH ++ .rot :: wotsPlusBodyOpsTail) =
      walletPrefix ecdsaPKH wotsPKH ++ [.rot, .rot, .rot, .rot, .rot, .rot] ++ wotsPlusBodyOpsTail := by
    rw [peepholePassAll_eq_flat_of_ifFixed]
    · rw [peepholePassAllFlat_walletLower, peepholePassAllFlat_id hTail.allOpsSafe hTail.adjSafe]
    · intro thn els hmem
      rcases List.mem_append.mp hmem with h1 | h2
      · exact absurd h1 (walletLowerPrefix_noIf ecdsaPKH wotsPKH thn els)
      · rcases List.mem_cons.mp h2 with hrot | htail
        · cases hrot
        · rcases hTail.ifBranchesSafe thn els htail with ⟨rfl, hAllT, hAdjT, hNoIfT⟩
          refine ⟨?_, fun _ hc => nomatch hc⟩
          rw [peepholePassAll_eq_flat_of_ifFixed thn (fun t e hm => absurd hm (hNoIfT t e))]
          exact peepholePassAllFlat_id hAllT hAdjT
  rw [hP1]
  -- Pass 2: peepholePostFold
  have hP2 : peepholePostFold
        (walletPrefix ecdsaPKH wotsPKH ++ [.rot, .rot, .rot, .rot, .rot, .rot] ++ wotsPlusBodyOpsTail) =
      walletPrefix ecdsaPKH wotsPKH ++ [.rot, .rot, .rot, .rot, .rot, .rot] ++ wotsPlusBodyOpsTail := by
    rw [peepholePostFold_eq_flat_of_ifFixed]
    · rw [peepholePostFoldFlat_walletPrefix,
          applyPushOneAdd_id hTail.allOpsSafe, applyPushOneSub_id hTail.allOpsSafe]
    · intro thn els hmem
      rcases List.mem_append.mp hmem with h1 | h2
      · exact absurd h1 (walletPrefix6_noIf ecdsaPKH wotsPKH thn els)
      · rcases hTail.ifBranchesSafe thn els h2 with ⟨rfl, hAllT, _, hNoIfT⟩
        refine ⟨?_, fun _ hc => nomatch hc⟩
        rw [peepholePostFold_eq_flat_of_ifFixed thn (fun t e hm => absurd hm (hNoIfT t e)),
            applyPushOneAdd_id hAllT, applyPushOneSub_id hAllT]
  rw [hP2]
  -- Pass 3: peepholeChainFold
  have hP3 : peepholeChainFold
        (walletPrefix ecdsaPKH wotsPKH ++ [.rot, .rot, .rot, .rot, .rot, .rot] ++ wotsPlusBodyOpsTail) =
      walletPrefix ecdsaPKH wotsPKH ++ [.rot, .rot, .rot, .rot, .rot, .rot] ++ wotsPlusBodyOpsTail := by
    refine peepholeChainFold_eq_self_of_ifFixed_stepId _ ?_ ?_
    · intro thn els hmem
      rcases List.mem_append.mp hmem with h1 | h2
      · exact absurd h1 (walletPrefix6_noIf ecdsaPKH wotsPKH thn els)
      · rcases hTail.ifBranchesSafe thn els h2 with ⟨rfl, _, hAdjT, hNoIfT⟩
        refine ⟨?_, fun _ hc => nomatch hc⟩
        refine peepholeChainFold_eq_self_of_ifFixed_stepId thn (fun t e hm => absurd hm (hNoIfT t e)) ?_
        rw [applyPushAddPushAdd_id hAdjT, applyPushAddPushSub_id hAdjT]
    · rw [peepholeChainFoldStep_walletPrefix,
          applyPushAddPushAdd_id hTail.adjSafe, applyPushAddPushSub_id hTail.adjSafe]
  rw [hP3]
  -- Pass 4: peepholeRollPickFold (cancels ROT⁶ → [])
  rw [peepholeRollPickFold_eq_rot3_of_ifFixed_noSmallRollPick]
  · rw [applyRot3Elim_walletPrefix, applyRot3Elim_id hTail.adjSafe]
    rfl
  · intro thn els hmem
    rcases List.mem_append.mp hmem with h1 | h2
    · exact absurd h1 (walletPrefix6_noIf ecdsaPKH wotsPKH thn els)
    · rcases hTail.ifBranchesSafe thn els h2 with ⟨rfl, hAllT, hAdjT, hNoIfT⟩
      refine ⟨?_, fun _ hc => nomatch hc⟩
      rw [peepholeRollPickFold_eq_rot3_of_ifFixed_noSmallRollPick thn
            (fun t e hm => absurd hm (hNoIfT t e))
            (noSmallRollPick_of_allOpsSafe hAllT)]
      exact applyRot3Elim_id hAdjT
  · intro op hmem
    rcases List.mem_append.mp hmem with h1 | h2
    · exact walletPrefix6_noSmallRP ecdsaPKH wotsPKH op h1
    · exact noSmallRollPick_of_allOpsSafe hTail.allOpsSafe op h2

/-- **Full production compiler identity for `PostQuantumWOTSPlusWallet`:**
`Pipeline.compile (postQuantumWOTSPlusWalletProg ecdsaPKH wotsPKH)` equals
`walletDeployedBytes ecdsaPKH wotsPKH`. -/
theorem compile_postQuantumWOTSPlusWallet_eq (ecdsaPKH wotsPKH : ByteArray) :
    Pipeline.compile (postQuantumWOTSPlusWalletProg ecdsaPKH wotsPKH) =
      walletDeployedBytes ecdsaPKH wotsPKH := by
  unfold Pipeline.compile Pipeline.peepholeProgram
  rw [lower_postQuantumWOTSPlusWallet_eq ecdsaPKH wotsPKH]
  simp only [List.map_cons, List.map_nil, peephole_walletLower_eq]
  rfl

/-- **Headline E2E Compiler Correctness — `PostQuantumWOTSPlusWallet`:**
Directly on the output of `Pipeline.compile`: for all `ecdsaPKH`, `wotsPKH`
(lengths in `[2, 75]`), all witness byte strings `pubKey`, `sig`, `wotsPubKey`,
`wotsSig`, and any `tail`/`alt`, the compiled Bitcoin Script accepts **iff**
all 4 security conditions hold (ECDSA PKH match, ECDSA signature check, WOTS+
PKH match, and RFC 8391 WOTS+ + XMSS L-tree verification). -/
theorem postQuantumWOTSPlusWallet_compile_iff
    (hSha32 : ∀ b, (sha256 b).size = 32)
    (ecdsaPKH wotsPKH : ByteArray)
    (hE1 : 2 ≤ ecdsaPKH.size) (hE2 : ecdsaPKH.size ≤ 75)
    (hW1 : 2 ≤ wotsPKH.size) (hW2 : wotsPKH.size ≤ 75)
    (pubKey sig wotsPubKey wotsSig : ByteArray)
    (tail alt : List Value) :
    scriptAccepts
      (runParsedBytes (Pipeline.compile (postQuantumWOTSPlusWalletProg ecdsaPKH wotsPKH))
        { stack := .vBytes pubKey :: .vBytes sig :: .vBytes wotsPubKey :: .vBytes wotsSig :: tail
        , altstack := alt }) = true
    ↔
      (hash160 pubKey).toList = ecdsaPKH.toList ∧
      checkSig sig pubKey = true ∧
      (sha256 wotsPubKey).toList = wotsPKH.toList ∧
      WotsPlusSpec.verifyWOTSPlus sha256 (sha256 sig) wotsSig wotsPubKey = true := by
  rw [compile_postQuantumWOTSPlusWallet_eq]
  exact postQuantumWOTSPlusWallet_deployed_iff hSha32 ecdsaPKH wotsPKH hE1 hE2 hW1 hW2
    pubKey sig wotsPubKey wotsSig tail alt

/-- **Headline Stack-Underflow Safety — `PostQuantumWOTSPlusWallet`:**
Directly on `Pipeline.compile`: any unlocking script supplying `< 4` stack
items is unconditionally rejected. -/
theorem postQuantumWOTSPlusWallet_compile_underflow_rejects
    (ecdsaPKH wotsPKH : ByteArray)
    (hE1 : 2 ≤ ecdsaPKH.size) (hE2 : ecdsaPKH.size ≤ 75)
    (hW1 : 2 ≤ wotsPKH.size) (hW2 : wotsPKH.size ≤ 75)
    (stk alt : List Value) (hShort : stk.length < 4) :
    scriptAccepts
      (runParsedBytes (Pipeline.compile (postQuantumWOTSPlusWalletProg ecdsaPKH wotsPKH))
        { stack := stk, altstack := alt }) = false := by
  rw [compile_postQuantumWOTSPlusWallet_eq]
  exact postQuantumWOTSPlusWallet_deployed_underflow_rejects ecdsaPKH wotsPKH hE1 hE2 hW1 hW2
    stk alt hShort

/-! ## Section 5: Standalone `VerifyWOTSPlusContract` — Axiom-Free `ANF.Eval` ↔ `Pipeline.compile` -/

/-- Minimal single-method contract exposing `assert(verifyWOTSPlus(msg, sig, pubkey))`. -/
def verifyWOTSPlusMethod : ANFMethod :=
  { name := "verify"
  , params :=
      [ { name := "msg", type := .byteString }
      , { name := "sig", type := .byteString }
      , { name := "pubkey", type := .byteString } ]
  , body :=
      [ ANFBinding.mk "t0" (.loadParam "msg")
      , ANFBinding.mk "t1" (.loadParam "sig")
      , ANFBinding.mk "t2" (.loadParam "pubkey")
      , ANFBinding.mk "t3" (.call "verifyWOTSPlus" ["t0", "t1", "t2"])
      , ANFBinding.mk "t4" (.assert "t3") ]
  , isPublic := true }

def verifyWOTSPlusContract : ANFProgram :=
  { contractName := "VerifyWOTSPlusContract"
  , properties := []
  , methods := [verifyWOTSPlusMethod] }

private theorem lower_verifyWOTSPlusContract_eq :
    Lower.lower verifyWOTSPlusContract =
      { contractName := "VerifyWOTSPlusContract"
      , methods :=
          [{ name := "verify"
           , ops := [.rot, .rot, .rot, .rot, .rot, .rot] ++ WotsPlus.wotsPlusBodyOps
           , maxStackDepth := 0
           , needsCodeSeparator := false }] } := by
  unfold Lower.lower verifyWOTSPlusContract verifyWOTSPlusMethod
  simp only [List.filter_cons, List.filter_nil, ↓reduceIte, List.map_cons, List.map_nil]
  rw [Lower.lowerMethod_of_noShadow _ _ _ rfl]
  refine congrArg (fun m : StackMethod => ({ contractName := "VerifyWOTSPlusContract", methods := [m] } : StackProgram)) ?_
  refine lowerMethodCore_append_verify_eq _ _ _
    [.rot, .rot, .rot, .rot, .rot, .rot] WotsPlus.wotsPlusBodyOps rfl rfl rfl
    (by simp [Lower.programNeedsScriptLevelCodeSeparator, Lower.methodNeedsCodePart,
              Lower.varLenPropNames, Lower.bindingsUseCodePart, Lower.bindingsReadVarLenState])
    (by simp [Lower.bindingsUseCheckPreimage]) ?_
  let lu : List (String × Nat) :=
    [("t3", 4), ("t2", 3), ("t1", 3), ("t0", 3), ("pubkey", 2), ("sig", 1), ("msg", 0)]
  let lb : List String := ["t0", "t1", "t2", "t3", "t4"]
  let pm := [verifyWOTSPlusMethod]
  have s0 : Lower.lowerValueP pm [] Lower.defaultInlineBudget 0 lu [] lb []
      [some "pubkey", some "sig", some "msg"] "t0" (.loadParam "msg") [] false [] =
      ([.rot], [some "t0", some "pubkey", some "sig"], lb) := by
    unfold Lower.lowerValueP; rfl
  have s1 : Lower.lowerValueP pm [] Lower.defaultInlineBudget 1 lu [] lb []
      [some "t0", some "pubkey", some "sig"] "t1" (.loadParam "sig") [] false [] =
      ([.rot], [some "t1", some "t0", some "pubkey"], lb) := by
    unfold Lower.lowerValueP; rfl
  have s2 : Lower.lowerValueP pm [] Lower.defaultInlineBudget 2 lu [] lb []
      [some "t1", some "t0", some "pubkey"] "t2" (.loadParam "pubkey") [] false [] =
      ([.rot], [some "t2", some "t1", some "t0"], lb) := by
    unfold Lower.lowerValueP; rfl
  have s3 : Lower.lowerValueP pm [] Lower.defaultInlineBudget 3 lu [] lb []
      [some "t2", some "t1", some "t0"] "t3" (.call "verifyWOTSPlus" ["t0", "t1", "t2"]) [] false [] =
      ([.rot, .rot, .rot] ++ WotsPlus.wotsPlusBodyOps, [some "t3"], lb) := by
    unfold Lower.lowerValueP
    simp [Lower.isExtractor, show "verifyWOTSPlus".startsWith "extract" = false by decide +kernel]
    exact ⟨rfl, rfl⟩
  have s4 : Lower.lowerValueP pm [] Lower.defaultInlineBudget 4 lu [] lb []
      [some "t3"] "t4" (.assert "t3") [] false [] =
      ([op "OP_VERIFY"], [], lb) := by
    unfold Lower.lowerValueP; rfl
  have s5 : Lower.lowerBindingsP pm [] Lower.defaultInlineBudget 5 lu [] lb [] [] [] [] false [] =
      ([], []) := by
    rw [Lower.lowerBindingsP]
  have hall := step_lb s0 <| step_lb s1 <| step_lb s2 <| step_lb s3 <| step_lb s4 s5
  have hLU : Lower.computeLastUses verifyWOTSPlusMethod.body = lu := by
    simp [verifyWOTSPlusMethod, lu, Lower.computeLastUses, Lower.computeLastUses.go, Lower.collectRefs, Lower.lastUsesUpdate]
  have hCI : Lower.collectConstInts verifyWOTSPlusMethod.body = [] := by
    simp [verifyWOTSPlusMethod, Lower.collectConstInts]
  have hRS : Lower.collectRawSlots verifyWOTSPlusMethod.body = [] := by
    simp [verifyWOTSPlusMethod, Lower.collectRawSlots]
  have hAE : Lower.arrayElemsOf verifyWOTSPlusMethod.body = [] := by
    simp [verifyWOTSPlusMethod, Lower.arrayElemsOf]
  change Lower.lowerBindingsP pm [] Lower.defaultInlineBudget 0
    (Lower.computeLastUses verifyWOTSPlusMethod.body) [] lb (Lower.collectConstInts verifyWOTSPlusMethod.body)
    [some "pubkey", some "sig", some "msg"] verifyWOTSPlusMethod.body
    (Lower.collectRawSlots verifyWOTSPlusMethod.body) false (Lower.arrayElemsOf verifyWOTSPlusMethod.body) = _
  rw [hLU, hCI, hRS, hAE]
  simpa [List.append_assoc] using hall

private theorem peepholePassAllFlat_rot6 (suf : List StackOp) :
    peepholePassAllFlat ([.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: suf) =
      [.rot, .rot, .rot, .rot, .rot, .rot, .rot] ++ peepholePassAllFlat suf := by
  unfold peepholePassAllFlat passAllInner15 passStage4 passStage3 passStage2 passStage1
  have h1 : ∀ t, applyDropAfterPush ([.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: t) =
      [.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: applyDropAfterPush t := fun _ => rfl
  have h2 : ∀ t, applyDupDrop ([.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: t) =
      [.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: applyDupDrop t := fun _ => rfl
  have h3 : ∀ t, applyDoubleSwap ([.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: t) =
      [.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: applyDoubleSwap t := fun _ => rfl
  have h4 : ∀ t, applyPushPushAdd ([.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: t) =
      [.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: applyPushPushAdd t := fun _ => rfl
  have h5 : ∀ t, applyPushPushSub ([.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: t) =
      [.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: applyPushPushSub t := fun _ => rfl
  have h6 : ∀ t, applyPushPushMul ([.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: t) =
      [.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: applyPushPushMul t := fun _ => rfl
  have h7 : ∀ t, applyAddZero ([.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: t) =
      [.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: applyAddZero t := fun _ => rfl
  have h8 : ∀ t, applySubZero ([.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: t) =
      [.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: applySubZero t := fun _ => rfl
  have h9 : ∀ t, applyOneAdd ([.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: t) =
      [.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: applyOneAdd t := fun _ => rfl
  have h10 : ∀ t, applyOneSub ([.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: t) =
      [.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: applyOneSub t := fun _ => rfl
  have h11 : ∀ t, applyDoubleNegate ([.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: t) =
      [.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: applyDoubleNegate t := fun _ => rfl
  have h12 : ∀ t, applyDoubleNot ([.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: t) =
      [.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: applyDoubleNot t := fun _ => rfl
  have h13 : ∀ t, applyDoubleOver ([.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: t) =
      [.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: applyDoubleOver t := fun _ => rfl
  have h14 : ∀ t, applyDoubleDrop ([.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: t) =
      [.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: applyDoubleDrop t := fun _ => rfl
  have h15 : ∀ t, applyDoubleSha256 ([.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: t) =
      [.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: applyDoubleSha256 t := fun _ => rfl
  have h16 : ∀ t, applyCheckMultiSigVerifyFuse ([.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: t) =
      [.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: applyCheckMultiSigVerifyFuse t := fun _ => rfl
  have h17 : ∀ t, applyZeroNumEqual ([.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: t) =
      [.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: applyZeroNumEqual t := fun _ => rfl
  have h18 : ∀ t, applyNumEqualVerifyFuse ([.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: t) =
      [.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: applyNumEqualVerifyFuse t := fun _ => rfl
  have h19 : ∀ t, applyCheckSigVerifyFuse ([.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: t) =
      [.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: applyCheckSigVerifyFuse t := fun _ => rfl
  have h20 : ∀ t, applyEqualVerifyFuse ([.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: t) =
      [.rot, .rot, .rot, .rot, .rot, .rot, .rot] ++ applyEqualVerifyFuse t := fun _ => rfl
  rw [h1, h2, h3, h4, h5, h6, h7, h8, h9, h10, h11, h12, h13, h14, h15, h16, h17, h18, h19, h20]

private theorem peepholePostFoldFlat_rot7 (suf : List StackOp) :
    applyPushOneSub (applyPushOneAdd ([.rot, .rot, .rot, .rot, .rot, .rot, .rot] ++ suf)) =
      [.rot, .rot, .rot, .rot, .rot, .rot, .rot] ++ applyPushOneSub (applyPushOneAdd suf) := rfl

private theorem peepholeChainFoldStep_rot7 (suf : List StackOp) :
    applyPushAddPushSub (applyPushAddPushAdd ([.rot, .rot, .rot, .rot, .rot, .rot, .rot] ++ suf)) =
      [.rot, .rot, .rot, .rot, .rot, .rot, .rot] ++ applyPushAddPushSub (applyPushAddPushAdd suf) := rfl

private theorem applyRot3Elim_rot7 (suf : List StackOp) :
    applyRot3Elim ([.rot, .rot, .rot, .rot, .rot, .rot, .rot] ++ suf) =
      applyRot3Elim (.rot :: suf) := rfl

theorem compile_verifyWOTSPlusContract_eq :
    Pipeline.compile verifyWOTSPlusContract = Emit.emitOpsFast WotsPlus.wotsPlusBodyOps := by
  unfold Pipeline.compile Pipeline.peepholeProgram
  rw [lower_verifyWOTSPlusContract_eq]
  simp only [List.map_cons, List.map_nil]
  have hTail := wotsSafe_wotsPlusBodyOpsTail
  have hBody := wotsSafe_wotsPlusBodyOps
  have hRot6NoIf : ∀ thn els, .ifOp thn els ∈ [StackOp.rot, .rot, .rot, .rot, .rot, .rot] → False := by
    intro t e h; simp at h
  have hRot7NoIf : ∀ thn els, .ifOp thn els ∈ [StackOp.rot, .rot, .rot, .rot, .rot, .rot, .rot] → False := by
    intro t e h; simp at h
  have hRot7NoRP : ∀ x, x ∈ [StackOp.rot, .rot, .rot, .rot, .rot, .rot, .rot] →
      x ≠ .roll 0 ∧ x ≠ .roll 1 ∧ x ≠ .roll 2 ∧ x ≠ .pick 0 ∧ x ≠ .pick 1 := by
    intro x hx; simp at hx; subst hx
    exact ⟨(by intro h; cases h), (by intro h; cases h), (by intro h; cases h),
           (by intro h; cases h), (by intro h; cases h)⟩
  have hPeep :
      peepholeRollPickFold
        (peepholeChainFold
          (peepholePostFold
            (peepholePassAll ([StackOp.rot, .rot, .rot, .rot, .rot, .rot] ++ WotsPlus.wotsPlusBodyOps)))) =
      WotsPlus.wotsPlusBodyOps := by
    rw [wotsPlusBodyOps_eq_rot_cons_tail]
    have hP1 : peepholePassAll ([StackOp.rot, .rot, .rot, .rot, .rot, .rot] ++ .rot :: wotsPlusBodyOpsTail) =
        [StackOp.rot, .rot, .rot, .rot, .rot, .rot, .rot] ++ wotsPlusBodyOpsTail := by
      rw [peepholePassAll_eq_flat_of_ifFixed]
      · rw [peepholePassAllFlat_rot6, peepholePassAllFlat_id hTail.allOpsSafe hTail.adjSafe]
      · intro thn els hmem
        rcases List.mem_append.mp hmem with h1 | h2
        · exact absurd h1 (hRot6NoIf thn els)
        · rcases List.mem_cons.mp h2 with hrot | htail
          · cases hrot
          · rcases hTail.ifBranchesSafe thn els htail with ⟨rfl, hAllT, hAdjT, hNoIfT⟩
            refine ⟨?_, fun _ hc => nomatch hc⟩
            rw [peepholePassAll_eq_flat_of_ifFixed thn (fun t e hm => absurd hm (hNoIfT t e))]
            exact peepholePassAllFlat_id hAllT hAdjT
    rw [hP1]
    have hP2 : peepholePostFold ([StackOp.rot, .rot, .rot, .rot, .rot, .rot, .rot] ++ wotsPlusBodyOpsTail) =
        [StackOp.rot, .rot, .rot, .rot, .rot, .rot, .rot] ++ wotsPlusBodyOpsTail := by
      rw [peepholePostFold_eq_flat_of_ifFixed]
      · rw [peepholePostFoldFlat_rot7,
            applyPushOneAdd_id hTail.allOpsSafe, applyPushOneSub_id hTail.allOpsSafe]
      · intro thn els hmem
        rcases List.mem_append.mp hmem with h1 | h2
        · exact absurd h1 (hRot7NoIf thn els)
        · rcases hTail.ifBranchesSafe thn els h2 with ⟨rfl, hAllT, _, hNoIfT⟩
          refine ⟨?_, fun _ hc => nomatch hc⟩
          rw [peepholePostFold_eq_flat_of_ifFixed thn (fun t e hm => absurd hm (hNoIfT t e)),
              applyPushOneAdd_id hAllT, applyPushOneSub_id hAllT]
    rw [hP2]
    have hP3 : peepholeChainFold ([StackOp.rot, .rot, .rot, .rot, .rot, .rot, .rot] ++ wotsPlusBodyOpsTail) =
        [StackOp.rot, .rot, .rot, .rot, .rot, .rot, .rot] ++ wotsPlusBodyOpsTail := by
      refine peepholeChainFold_eq_self_of_ifFixed_stepId _ ?_ ?_
      · intro thn els hmem
        rcases List.mem_append.mp hmem with h1 | h2
        · exact absurd h1 (hRot7NoIf thn els)
        · rcases hTail.ifBranchesSafe thn els h2 with ⟨rfl, _, hAdjT, hNoIfT⟩
          refine ⟨?_, fun _ hc => nomatch hc⟩
          refine peepholeChainFold_eq_self_of_ifFixed_stepId thn (fun t e hm => absurd hm (hNoIfT t e)) ?_
          rw [applyPushAddPushAdd_id hAdjT, applyPushAddPushSub_id hAdjT]
      · rw [peepholeChainFoldStep_rot7,
            applyPushAddPushAdd_id hTail.adjSafe, applyPushAddPushSub_id hTail.adjSafe]
    rw [hP3]
    rw [peepholeRollPickFold_eq_rot3_of_ifFixed_noSmallRollPick]
    · rw [applyRot3Elim_rot7, ← wotsPlusBodyOps_eq_rot_cons_tail]
      exact applyRot3Elim_id hBody.adjSafe
    · intro thn els hmem
      rcases List.mem_append.mp hmem with h1 | h2
      · exact absurd h1 (hRot7NoIf thn els)
      · rcases hTail.ifBranchesSafe thn els h2 with ⟨rfl, hAllT, hAdjT, hNoIfT⟩
        refine ⟨?_, fun _ hc => nomatch hc⟩
        rw [peepholeRollPickFold_eq_rot3_of_ifFixed_noSmallRollPick thn
              (fun t e hm => absurd hm (hNoIfT t e))
              (noSmallRollPick_of_allOpsSafe hAllT)]
        exact applyRot3Elim_id hAdjT
    · intro op hmem
      rcases List.mem_append.mp hmem with h1 | h2
      · exact hRot7NoRP op h1
      · exact noSmallRollPick_of_allOpsSafe hTail.allOpsSafe op h2
  rw [hPeep]; rfl

/-- Exact ANF evaluation of `verifyWOTSPlusMethod.body`: succeeds iff
`WotsPlusSpec.verifyWOTSPlus sha256 msg sig pubkey = true`. -/
theorem evalBindings_verifyWOTSPlusMethod_ok (msg sig pubkey : ByteArray) :
    (match ANF.Eval.evalBindings
             { params := [("msg", .vBytes msg), ("sig", .vBytes sig), ("pubkey", .vBytes pubkey)] }
             verifyWOTSPlusMethod.body with
     | .ok _ => true
     | .error _ => false) =
    WotsPlusSpec.verifyWOTSPlus sha256 msg sig pubkey := by
  unfold verifyWOTSPlusMethod
  dsimp only
  rw [ANF.Eval.evalBindings]
  have e0 : evalValue { params := [("msg", .vBytes msg), ("sig", .vBytes sig), ("pubkey", .vBytes pubkey)] }
      (.loadParam "msg") = .ok (.vBytes msg, { params := [("msg", .vBytes msg), ("sig", .vBytes sig), ("pubkey", .vBytes pubkey)] }) := by
    rw [evalValue]; rfl
  rw [e0]; dsimp only [Bind.bind, Except.bind, State.addBinding]
  rw [ANF.Eval.evalBindings]
  have e1 : evalValue { params := [("msg", .vBytes msg), ("sig", .vBytes sig), ("pubkey", .vBytes pubkey)], bindings := [("t0", .vBytes msg)] }
      (.loadParam "sig") = .ok (.vBytes sig, { params := [("msg", .vBytes msg), ("sig", .vBytes sig), ("pubkey", .vBytes pubkey)], bindings := [("t0", .vBytes msg)] }) := by
    rw [evalValue]; rfl
  rw [e1]; dsimp only [Bind.bind, Except.bind, State.addBinding]
  rw [ANF.Eval.evalBindings]
  have e2 : evalValue { params := [("msg", .vBytes msg), ("sig", .vBytes sig), ("pubkey", .vBytes pubkey)], bindings := [("t1", .vBytes sig), ("t0", .vBytes msg)] }
      (.loadParam "pubkey") = .ok (.vBytes pubkey, { params := [("msg", .vBytes msg), ("sig", .vBytes sig), ("pubkey", .vBytes pubkey)], bindings := [("t1", .vBytes sig), ("t0", .vBytes msg)] }) := by
    rw [evalValue]; rfl
  rw [e2]; dsimp only [Bind.bind, Except.bind, State.addBinding]
  rw [ANF.Eval.evalBindings]
  have e3 : evalValue { params := [("msg", .vBytes msg), ("sig", .vBytes sig), ("pubkey", .vBytes pubkey)], bindings := [("t2", .vBytes pubkey), ("t1", .vBytes sig), ("t0", .vBytes msg)] }
      (.call "verifyWOTSPlus" ["t0", "t1", "t2"]) =
      .ok (.vBool (WotsPlusSpec.verifyWOTSPlus sha256 msg sig pubkey),
           { params := [("msg", .vBytes msg), ("sig", .vBytes sig), ("pubkey", .vBytes pubkey)], bindings := [("t2", .vBytes pubkey), ("t1", .vBytes sig), ("t0", .vBytes msg)] }) := by
    rw [evalValue]; rfl
  rw [e3]; dsimp only [Bind.bind, Except.bind, State.addBinding]
  rw [ANF.Eval.evalBindings]
  cases h : WotsPlusSpec.verifyWOTSPlus sha256 msg sig pubkey with
  | true =>
      have e4 : evalValue { params := [("msg", .vBytes msg), ("sig", .vBytes sig), ("pubkey", .vBytes pubkey)], bindings := [("t3", .vBool true), ("t2", .vBytes pubkey), ("t1", .vBytes sig), ("t0", .vBytes msg)] }
          (.assert "t3") =
          .ok (.vBool true, { params := [("msg", .vBytes msg), ("sig", .vBytes sig), ("pubkey", .vBytes pubkey)], bindings := [("t3", .vBool true), ("t2", .vBytes pubkey), ("t1", .vBytes sig), ("t0", .vBytes msg)] }) := by
        rw [evalValue]; rfl
      rw [e4]; dsimp only [Bind.bind, Except.bind, State.addBinding]
      rw [ANF.Eval.evalBindings]
  | false =>
      have e4 : evalValue { params := [("msg", .vBytes msg), ("sig", .vBytes sig), ("pubkey", .vBytes pubkey)], bindings := [("t3", .vBool false), ("t2", .vBytes pubkey), ("t1", .vBytes sig), ("t0", .vBytes msg)] }
          (.assert "t3") = .error .assertFailed := by
        rw [evalValue]; rfl
      rw [e4]; rfl

/-- **Headline Axiom-Free `acceptAgrees` — `ANF.Eval` ↔ `Pipeline.compile` for `verifyWOTSPlus`:**
For EVERY `msg`, `sig`, `pubkey : ByteArray`, the ANF interpreter's acceptance
verdict on `verifyWOTSPlusContract` is IDENTICAL to Bitcoin Script consensus
acceptance on the wire bytes produced by `Pipeline.compile verifyWOTSPlusContract`. -/
theorem verifyWOTSPlusContract_acceptAgrees
    (hSha32 : ∀ b, (sha256 b).size = 32)
    (msg sig pubkey : ByteArray) :
    (match ANF.Eval.evalBindings
             { params := [("msg", .vBytes msg), ("sig", .vBytes sig), ("pubkey", .vBytes pubkey)] }
             verifyWOTSPlusMethod.body with
     | .ok _ => true
     | .error _ => false)
    =
    scriptAccepts
      (runParsedBytes (Pipeline.compile verifyWOTSPlusContract)
        { stack := [.vBytes pubkey, .vBytes sig, .vBytes msg] }) := by
  rw [evalBindings_verifyWOTSPlusMethod_ok,
      compile_verifyWOTSPlusContract_eq,
      runParsedBytes_wotsPlusBodyOps_scriptAccepts_eq hSha32 msg sig pubkey [] []]

/-- Stack-underflow safety directly on `Pipeline.compile verifyWOTSPlusContract`. -/
theorem verifyWOTSPlusContract_compile_underflow_rejects
    (stk alt : List Value) (hShort : stk.length < 3) :
    scriptAccepts
      (runParsedBytes (Pipeline.compile verifyWOTSPlusContract)
        { stack := stk, altstack := alt }) = false := by
  rw [compile_verifyWOTSPlusContract_eq]
  exact runParsedBytes_wotsPlusBodyOps_underflow_rejects stk alt hShort

/-! ## Section 6: Build-enforced `#audit_axioms` gates

Every headline theorem is checked at compile time by `AxiomAuditCmd`:
* Zero `sorryAx`
* Zero new axioms (only Lean's standard logical axioms + pre-existing `hashBackend` / `authBackend`)
* `native_decide in TCB: false` -/

#audit_axioms RunarVerification.Crypto.WotsPlusSpec.wotsPlus_no_strict_dominance
#audit_axioms RunarVerification.Stack.WotsPlusProof.wotsPlusBodyOps_scriptAccepts_eq
#audit_axioms RunarVerification.Stack.WotsPlusProof.wotsPlusBodyOps_underflow_rejects
#audit_axioms RunarVerification.Stack.WotsPlusEndToEnd.runParsedBytes_wotsPlusBodyOps_eq
#audit_axioms RunarVerification.Stack.WotsPlusCompile.peepholeMethodOps_wotsPlusBodyOps_eq
#audit_axioms RunarVerification.Stack.WotsPlusCompile.compile_postQuantumWOTSPlusWallet_eq
#audit_axioms RunarVerification.Stack.WotsPlusCompile.postQuantumWOTSPlusWallet_compile_iff
#audit_axioms RunarVerification.Stack.WotsPlusCompile.postQuantumWOTSPlusWallet_compile_underflow_rejects
#audit_axioms RunarVerification.Stack.WotsPlusCompile.verifyWOTSPlusContract_acceptAgrees
#audit_axioms RunarVerification.Stack.WotsPlusCompile.verifyWOTSPlusContract_compile_underflow_rejects

end WotsPlusCompile
end RunarVerification.Stack
