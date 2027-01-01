import RunarVerification.Stack.Lower
import RunarVerification.Stack.CompSim.Word32Sim
import RunarVerification.Stack.CompSim.Blake3Proof
import RunarVerification.Stack.CompSim.StatefulEmit

/-!
# Compositional Simulation — SHA-256 Operational Proof (`Sha256Proof`)

Zero-axiom, zero-`sorry`, zero-`native_decide` operational simulation of
`Stack.Lower.shaEmitCompress` and `Stack.Lower.shaEmitFinalize` (structured via
`structureFlatIfs`) against `Crypto.HashBackend.Sha256.sha256Compress` and
`sha256Finalize` (FIPS 180-4 single-block compression + 1/2-block finalization,
with F-114 operand length guards and GK-BUG-013 `0 ≤ msgBitLen < 2^64` range
check).

All operational lemmas are polymorphic over `StackState` metadata (`altstack`,
`outputs`, `props`, `preimage`) so both stateless and stateful contracts are
covered directly.
-/

namespace RunarVerification.Stack
namespace CompSim
namespace Sha256Proof

open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.Sim hiding runOps_append
open RunarVerification.Stack.Lower
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.Word32Sim
open RunarVerification.Stack.CompSim.Blake3Proof (rollList rollList_append runOps_b3Roll runOps_b3Pick)
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Crypto.HashBackend (u32ToLE u32ToBE beU32At rotr32 u64ToBE)
open RunarVerification.Crypto.HashBackend.Sha256

/-! ## `shaPick` / `shaRoll` definitional bridge -/

private theorem shaPick_eq_b3 (d : Nat) : shaPick d = Stack.Blake3.b3Pick d := rfl
private theorem shaRoll_eq_b3 (d : Nat) : shaRoll d = Stack.Blake3.b3Roll d := rfl
private theorem shaK_eq_K (t : Nat) : shaK t = K t := by
  unfold shaK K; cases t <;> rfl

private theorem runOps_dup_dup (s : StackState) (x : Value) (rest : List Value)
    (hStk : s.stack = x :: rest) :
    runOps [.dup, .dup] s = .ok { s with stack := x :: x :: x :: rest } := by
  cases s; simp only at hStk; subst hStk; simp [runOps, stepNonIf, applyDup, StackState.push]

private theorem runOps_swap_1 (s : StackState) (a b : Value) (rest : List Value)
    (hStk : s.stack = a :: b :: rest) :
    runOps [.swap] s = .ok { s with stack := b :: a :: rest } := by
  cases s; simp only at hStk; subst hStk; simp [runOps, stepNonIf, applySwap]

private theorem runOps_drop_1 (s : StackState) (a : Value) (rest : List Value)
    (hStk : s.stack = a :: rest) :
    runOps [.drop] s = .ok { s with stack := rest } := by
  cases s; simp only at hStk; subst hStk; simp [runOps, stepNonIf, applyDrop]

private theorem runOps_over_1 (s : StackState) (a b : Value) (rest : List Value)
    (hStk : s.stack = a :: b :: rest) :
    runOps [.over] s = .ok { s with stack := b :: a :: b :: rest } := by
  cases s; simp only at hStk; subst hStk; simp [runOps, stepNonIf, applyOver]

private theorem runOps_toAlt_1 (s : StackState) (a : Value) (rest : List Value)
    (hStk : s.stack = a :: rest) :
    runOps [shaOpc "OP_TOALTSTACK"] s = .ok { s with stack := rest, altstack := a :: s.altstack } := by
  cases s; simp only at hStk; subst hStk; simp [shaOpc, runOps, stepNonIf, runOpcode, StackState.pop?]

private theorem runOps_fromAlt_1 (s : StackState) (a : Value) (altTail : List Value)
    (hAlt : s.altstack = a :: altTail) :
    runOps [shaOpc "OP_FROMALTSTACK"] s = .ok { s with stack := a :: s.stack, altstack := altTail } := by
  cases s; simp only at hAlt; subst hAlt; simp [shaOpc, runOps, stepNonIf, runOpcode, StackState.push]

private theorem runOps_swap_drop_1 (s : StackState) (a b : Value) (rest : List Value)
    (hStk : s.stack = a :: b :: rest) :
    runOps [.swap, .drop] s = .ok { s with stack := a :: rest } := by
  cases s; simp only at hStk; subst hStk; simp [runOps, stepNonIf, applySwap, applyDrop]

private theorem runOps_ifOp_true (thn els : List StackOp) (s : StackState) (rest : List Value)
    (hStk : s.stack = .vBool true :: rest) :
    runOps [.ifOp thn (some els)] s = runOps thn { s with stack := rest } := by
  cases s; simp only at hStk; subst hStk
  simp only [runOps, StackState.pop?, asBool?]
  cases runOps thn _ <;> simp

private theorem runOps_ifOp_false (thn els : List StackOp) (s : StackState) (rest : List Value)
    (hStk : s.stack = .vBool false :: rest) :
    runOps [.ifOp thn (some els)] s = runOps els { s with stack := rest } := by
  cases s; simp only at hStk; subst hStk
  simp only [runOps, StackState.pop?, asBool?]
  cases runOps els _ <;> simp

private theorem runOps_xor_u32BE (s : StackState) (a b : UInt32) (rest : List Value)
    (hStk : s.stack = .vBytes (u32ToBE b) :: .vBytes (u32ToBE a) :: rest) :
    runOps [shaOpc "OP_XOR"] s = .ok { s with stack := .vBytes (u32ToBE (a ^^^ b)) :: rest } := by
  cases s; simp only at hStk; subst hStk
  simp only [shaOpc, runOps, stepNonIf]
  rw [runOpcode_XOR_u32BE _ a b rest rfl]

/-! ## Sigma, `Ch`, and `Maj` word operations -/

theorem runOps_shaBigSigma0 (s : StackState) (x : UInt32) (rest : List Value)
    (hStk : s.stack = .vBytes (u32ToLE x) :: rest) :
    runOps shaBigSigma0 s = .ok { s with stack := .vBytes (u32ToLE (bigSigma0 x)) :: rest } := by
  cases s; simp only at hStk; subst hStk
  unfold shaBigSigma0
  repeat rw [runOps_append]
  rw [shaReverseBytes4_eq_b3, runOps_reverseBytes4_le2be _ x rest rfl]
  simp only []
  rw [runOps_dup_dup _ (.vBytes (u32ToBE x)) rest rfl]; simp only []
  rw [shaRotrBE_eq_b3, runOps_rotrBE _ x 2 (by omega) (by omega) _ rfl]
  simp only []
  rw [runOps_swap_1 _ _ _ _ rfl]; simp only []
  rw [shaRotrBE_eq_b3, runOps_rotrBE _ x 13 (by omega) (by omega) _ rfl]
  simp only []
  rw [runOps_xor_u32BE _ (rotr32 x 2) (rotr32 x 13) (.vBytes (u32ToBE x) :: rest) rfl]
  simp only []
  rw [runOps_swap_1 _ _ _ _ rfl]; simp only []
  rw [shaRotrBE_eq_b3, runOps_rotrBE _ x 22 (by omega) (by omega) _ rfl]
  simp only []
  rw [runOps_xor_u32BE _ (rotr32 x 2 ^^^ rotr32 x 13) (rotr32 x 22) rest rfl]
  simp only []
  exact runOps_reverseBytes4_be2le _ (bigSigma0 x) rest rfl

theorem runOps_shaBigSigma1 (s : StackState) (x : UInt32) (rest : List Value)
    (hStk : s.stack = .vBytes (u32ToLE x) :: rest) :
    runOps shaBigSigma1 s = .ok { s with stack := .vBytes (u32ToLE (bigSigma1 x)) :: rest } := by
  cases s; simp only at hStk; subst hStk
  unfold shaBigSigma1
  repeat rw [runOps_append]
  rw [shaReverseBytes4_eq_b3, runOps_reverseBytes4_le2be _ x rest rfl]
  simp only []
  rw [runOps_dup_dup _ (.vBytes (u32ToBE x)) rest rfl]; simp only []
  rw [shaRotrBE_eq_b3, runOps_rotrBE _ x 6 (by omega) (by omega) _ rfl]
  simp only []
  rw [runOps_swap_1 _ _ _ _ rfl]; simp only []
  rw [shaRotrBE_eq_b3, runOps_rotrBE _ x 11 (by omega) (by omega) _ rfl]
  simp only []
  rw [runOps_xor_u32BE _ (rotr32 x 6) (rotr32 x 11) (.vBytes (u32ToBE x) :: rest) rfl]
  simp only []
  rw [runOps_swap_1 _ _ _ _ rfl]; simp only []
  rw [shaRotrBE_eq_b3, runOps_rotrBE _ x 25 (by omega) (by omega) _ rfl]
  simp only []
  rw [runOps_xor_u32BE _ (rotr32 x 6 ^^^ rotr32 x 11) (rotr32 x 25) rest rfl]
  simp only []
  exact runOps_reverseBytes4_be2le _ (bigSigma1 x) rest rfl

theorem runOps_shaSmallSigma0 (s : StackState) (x : UInt32) (rest : List Value)
    (hStk : s.stack = .vBytes (u32ToLE x) :: rest) :
    runOps shaSmallSigma0 s = .ok { s with stack := .vBytes (u32ToLE (smallSigma0 x)) :: rest } := by
  cases s; simp only at hStk; subst hStk
  unfold shaSmallSigma0
  repeat rw [runOps_append]
  rw [shaReverseBytes4_eq_b3, runOps_reverseBytes4_le2be _ x rest rfl]
  simp only []
  rw [runOps_dup_dup _ (.vBytes (u32ToBE x)) rest rfl]; simp only []
  rw [shaRotrBE_eq_b3, runOps_rotrBE _ x 7 (by omega) (by omega) _ rfl]
  simp only []
  rw [runOps_swap_1 _ _ _ _ rfl]; simp only []
  rw [shaRotrBE_eq_b3, runOps_rotrBE _ x 18 (by omega) (by omega) _ rfl]
  simp only []
  rw [runOps_xor_u32BE _ (rotr32 x 7) (rotr32 x 18) (.vBytes (u32ToBE x) :: rest) rfl]
  simp only []
  rw [runOps_swap_1 _ _ _ _ rfl]; simp only []
  rw [runOps_shrBE _ x 3 (by omega) (by omega) _ rfl]
  simp only []
  rw [runOps_xor_u32BE _ (rotr32 x 7 ^^^ rotr32 x 18) (x >>> 3) rest rfl]
  simp only []
  exact runOps_reverseBytes4_be2le _ (smallSigma0 x) rest rfl

theorem runOps_shaSmallSigma1 (s : StackState) (x : UInt32) (rest : List Value)
    (hStk : s.stack = .vBytes (u32ToLE x) :: rest) :
    runOps shaSmallSigma1 s = .ok { s with stack := .vBytes (u32ToLE (smallSigma1 x)) :: rest } := by
  cases s; simp only at hStk; subst hStk
  unfold shaSmallSigma1
  repeat rw [runOps_append]
  rw [shaReverseBytes4_eq_b3, runOps_reverseBytes4_le2be _ x rest rfl]
  simp only []
  rw [runOps_dup_dup _ (.vBytes (u32ToBE x)) rest rfl]; simp only []
  rw [shaRotrBE_eq_b3, runOps_rotrBE _ x 17 (by omega) (by omega) _ rfl]
  simp only []
  rw [runOps_swap_1 _ _ _ _ rfl]; simp only []
  rw [shaRotrBE_eq_b3, runOps_rotrBE _ x 19 (by omega) (by omega) _ rfl]
  simp only []
  rw [runOps_xor_u32BE _ (rotr32 x 17) (rotr32 x 19) (.vBytes (u32ToBE x) :: rest) rfl]
  simp only []
  rw [runOps_swap_1 _ _ _ _ rfl]; simp only []
  rw [runOps_shrBE _ x 10 (by omega) (by omega) _ rfl]
  simp only []
  rw [runOps_xor_u32BE _ (rotr32 x 17 ^^^ rotr32 x 19) (x >>> 10) rest rfl]
  simp only []
  exact runOps_reverseBytes4_be2le _ (smallSigma1 x) rest rfl

theorem runOps_shaCh (s : StackState) (e f g : UInt32) (rest : List Value)
    (hStk : s.stack = .vBytes (u32ToLE g) :: .vBytes (u32ToLE f) :: .vBytes (u32ToLE e) :: rest) :
    runOps shaCh s = .ok { s with stack := .vBytes (u32ToLE (ch e f g)) :: rest } := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  have hSplit : shaCh =
      [.rot, .dup] ++ [shaOpc "OP_INVERT"] ++ [.rot] ++ [shaOpc "OP_AND"] ++
      [shaOpc "OP_TOALTSTACK"] ++ [shaOpc "OP_AND"] ++ [shaOpc "OP_FROMALTSTACK"] ++
      [shaOpc "OP_XOR"] := rfl
  rw [hSplit]; repeat rw [runOps_append]
  have h1 : runOps [.rot, .dup]
      { stack := .vBytes (u32ToLE g) :: .vBytes (u32ToLE f) :: .vBytes (u32ToLE e) :: rest,
        altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes (u32ToLE e) :: .vBytes (u32ToLE e) :: .vBytes (u32ToLE g) :: .vBytes (u32ToLE f) :: rest,
            altstack := alt, outputs := o, props := p, preimage := pre } := by
    simp [runOps, stepNonIf, applyRot, applyDup, StackState.push]
  rw [h1]; dsimp only
  simp only [shaOpc, runOps, stepNonIf]
  rw [runOpcode_INVERT_u32LE _ e _ rfl]; dsimp only
  have h2 : applyRot
      { stack := .vBytes (u32ToLE (~~~ e)) :: .vBytes (u32ToLE e) :: .vBytes (u32ToLE g) :: .vBytes (u32ToLE f) :: rest,
        altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes (u32ToLE g) :: .vBytes (u32ToLE (~~~ e)) :: .vBytes (u32ToLE e) :: .vBytes (u32ToLE f) :: rest,
            altstack := alt, outputs := o, props := p, preimage := pre } := by
    simp [applyRot]
  rw [h2]; dsimp only
  rw [runOpcode_AND_u32LE _ (~~~ e) g _ rfl]; dsimp only
  have h3 : runOpcode "OP_TOALTSTACK"
      { stack := .vBytes (u32ToLE ((~~~ e) &&& g)) :: .vBytes (u32ToLE e) :: .vBytes (u32ToLE f) :: rest,
        altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes (u32ToLE e) :: .vBytes (u32ToLE f) :: rest,
            altstack := .vBytes (u32ToLE ((~~~ e) &&& g)) :: alt, outputs := o, props := p, preimage := pre } := by
    simp [runOpcode, StackState.pop?]
  rw [h3]; dsimp only
  rw [runOpcode_AND_u32LE _ f e rest rfl, uint32_and_comm f e]; dsimp only
  have h4 : runOpcode "OP_FROMALTSTACK"
      { stack := .vBytes (u32ToLE (e &&& f)) :: rest,
        altstack := .vBytes (u32ToLE ((~~~ e) &&& g)) :: alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes (u32ToLE ((~~~ e) &&& g)) :: .vBytes (u32ToLE (e &&& f)) :: rest,
            altstack := alt, outputs := o, props := p, preimage := pre } := by
    simp [runOpcode, StackState.push]
  rw [h4]; dsimp only
  rw [runOpcode_XOR_u32LE _ (e &&& f) ((~~~ e) &&& g) rest rfl]
  rfl

theorem runOps_shaMaj (s : StackState) (a b c : UInt32) (rest : List Value)
    (hStk : s.stack = .vBytes (u32ToLE c) :: .vBytes (u32ToLE b) :: .vBytes (u32ToLE a) :: rest) :
    runOps shaMaj s = .ok { s with stack := .vBytes (u32ToLE (maj a b c)) :: rest } := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  have hSplit : shaMaj =
      [shaOpc "OP_TOALTSTACK", shaOpc "OP_2DUP"] ++ [shaOpc "OP_AND"] ++
      [shaOpc "OP_TOALTSTACK"] ++ [shaOpc "OP_XOR"] ++
      [shaOpc "OP_FROMALTSTACK"] ++ [.swap] ++ [shaOpc "OP_FROMALTSTACK"] ++
      [shaOpc "OP_AND"] ++ [shaOpc "OP_OR"] := rfl
  rw [hSplit]; repeat rw [runOps_append]
  have h1 : runOps [shaOpc "OP_TOALTSTACK", shaOpc "OP_2DUP"]
      { stack := .vBytes (u32ToLE c) :: .vBytes (u32ToLE b) :: .vBytes (u32ToLE a) :: rest,
        altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes (u32ToLE b) :: .vBytes (u32ToLE a) :: .vBytes (u32ToLE b) :: .vBytes (u32ToLE a) :: rest,
            altstack := .vBytes (u32ToLE c) :: alt, outputs := o, props := p, preimage := pre } := by
    simp [shaOpc, runOps, stepNonIf, runOpcode, applyOver, StackState.pop?]
  rw [h1]; dsimp only
  have hAnd1 : runOps [shaOpc "OP_AND"]
      { stack := .vBytes (u32ToLE b) :: .vBytes (u32ToLE a) :: .vBytes (u32ToLE b) :: .vBytes (u32ToLE a) :: rest,
        altstack := .vBytes (u32ToLE c) :: alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes (u32ToLE (a &&& b)) :: .vBytes (u32ToLE b) :: .vBytes (u32ToLE a) :: rest,
            altstack := .vBytes (u32ToLE c) :: alt, outputs := o, props := p, preimage := pre } := by
    simp only [shaOpc, runOps, stepNonIf]
    rw [runOpcode_AND_u32LE _ a b (.vBytes (u32ToLE b) :: .vBytes (u32ToLE a) :: rest) rfl]
  rw [hAnd1]; dsimp only
  rw [runOps_toAlt_1 _ _ _ rfl]; dsimp only
  have hXor : runOps [shaOpc "OP_XOR"]
      { stack := .vBytes (u32ToLE b) :: .vBytes (u32ToLE a) :: rest,
        altstack := .vBytes (u32ToLE (a &&& b)) :: .vBytes (u32ToLE c) :: alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes (u32ToLE (a ^^^ b)) :: rest,
            altstack := .vBytes (u32ToLE (a &&& b)) :: .vBytes (u32ToLE c) :: alt, outputs := o, props := p, preimage := pre } := by
    simp only [shaOpc, runOps, stepNonIf]
    rw [runOpcode_XOR_u32LE _ a b rest rfl]
  rw [hXor]; dsimp only
  rw [runOps_fromAlt_1 _ _ _ rfl]; dsimp only
  rw [runOps_swap_1 _ _ _ _ rfl]; dsimp only
  rw [runOps_fromAlt_1 _ _ _ rfl]; dsimp only
  have hAnd2 : runOps [shaOpc "OP_AND"]
      { stack := .vBytes (u32ToLE c) :: .vBytes (u32ToLE (a ^^^ b)) :: .vBytes (u32ToLE (a &&& b)) :: rest,
        altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes (u32ToLE (c &&& (a ^^^ b))) :: .vBytes (u32ToLE (a &&& b)) :: rest,
            altstack := alt, outputs := o, props := p, preimage := pre } := by
    simp only [shaOpc, runOps, stepNonIf]
    rw [runOpcode_AND_u32LE _ (a ^^^ b) c (.vBytes (u32ToLE (a &&& b)) :: rest) rfl, uint32_and_comm (a ^^^ b) c]
  rw [hAnd2]; dsimp only
  simp only [shaOpc, runOps, stepNonIf]
  rw [runOpcode_OR_u32LE _ (a &&& b) (c &&& (a ^^^ b)) rest rfl]
  rfl

/-! ## Bulk BE → LE conversions (`shaBeWordsToLE`, `shaBeWordsToLEReversed8`) -/

private theorem runOps_shaBeWordsToLEAux1 :
    ∀ (n : Nat) (s : StackState) (ws : List UInt32) (rest : List Value),
      ws.length = n →
      s.stack = ws.map (fun w => .vBytes (u32ToBE w)) ++ rest →
      runOps (shaBeWordsToLEAux1 n) s =
        .ok { s with
              stack := rest
              altstack := ws.reverse.map (fun w => .vBytes (u32ToLE w)) ++ s.altstack }
  | 0, s, [], rest, _, hStk => by
      cases s; simp only at hStk; subst hStk; simp [shaBeWordsToLEAux1, runOps]
  | n + 1, s, w :: ws, rest, hLen, hStk => by
      cases s with | mk stk alt o p pre =>
      simp only at hStk; subst hStk
      unfold shaBeWordsToLEAux1
      rw [runOps_append, runOps_append, shaReverseBytes4_eq_b3]
      rw [runOps_reverseBytes4_be2le _ w _ rfl]
      simp only []
      rw [runOps_toAlt_1 _ _ _ rfl]; simp only []
      rw [runOps_shaBeWordsToLEAux1 n _ ws rest (by simp at hLen; omega) rfl]
      simp [List.reverse_cons, List.map_append, List.append_assoc]

private theorem runOps_shaBeWordsToLEAux2 :
    ∀ (n : Nat) (s : StackState) (xs altTail : List Value),
      xs.length = n →
      s.altstack = xs ++ altTail →
      runOps (shaBeWordsToLEAux2 n) s =
        .ok { s with stack := xs.reverse ++ s.stack, altstack := altTail }
  | 0, s, [], altTail, _, hAlt => by
      cases s; simp only at hAlt; subst hAlt; simp [shaBeWordsToLEAux2, runOps]
  | n + 1, s, x :: xs, altTail, hLen, hAlt => by
      cases s; simp only at hAlt; subst hAlt
      unfold shaBeWordsToLEAux2
      rw [runOps_append]
      rw [runOps_fromAlt_1 _ x (xs ++ altTail) (by simp)]; simp only []
      rw [runOps_shaBeWordsToLEAux2 n _ xs altTail (by simp at hLen; omega) rfl]
      simp [List.reverse_cons, List.append_assoc]

theorem runOps_shaBeWordsToLE (n : Nat) (s : StackState) (ws : List UInt32) (rest : List Value)
    (hLen : ws.length = n)
    (hStk : s.stack = ws.map (fun w => .vBytes (u32ToBE w)) ++ rest) :
    runOps (shaBeWordsToLE n) s =
      .ok { s with stack := ws.map (fun w => .vBytes (u32ToLE w)) ++ rest } := by
  unfold shaBeWordsToLE
  rw [runOps_append]
  rw [runOps_shaBeWordsToLEAux1 n s ws rest hLen hStk]
  simp only []
  rw [runOps_shaBeWordsToLEAux2 n _ (ws.reverse.map (fun w => .vBytes (u32ToLE w))) s.altstack
        (by simp [hLen]) rfl]
  simp [List.map_reverse]

private theorem runOps_shaBeWordsToLEReversed8P1 :
    ∀ (n : Nat) (s : StackState) (ws : List UInt32) (rest : List Value),
      ws.length = n + 1 →
      s.stack = ws.reverse.map (fun w => .vBytes (u32ToBE w)) ++ rest →
      runOps (shaBeWordsToLEReversed8P1 n) s =
        .ok { s with
              stack := rest
              altstack := ws.reverse.map (fun w => .vBytes (u32ToLE w)) ++ s.altstack }
  | 0, s, [w0], rest, _, hStk => by
      cases s; simp only at hStk; subst hStk
      unfold shaBeWordsToLEReversed8P1
      rw [runOps_append, runOps_append, shaRoll_eq_b3, shaReverseBytes4_eq_b3]
      simp only [Stack.Blake3.b3Roll, runOps]
      rw [runOps_reverseBytes4_be2le _ w0 rest rfl]
      simp [shaOpc, runOps, stepNonIf, runOpcode, StackState.pop?]
  | n + 1, s, w :: ws, rest, hLen, hStk => by
      cases s with | mk stk alt o p pre =>
      simp only at hStk; subst hStk
      unfold shaBeWordsToLEReversed8P1
      repeat rw [runOps_append]
      have hWL : ws.length = n + 1 := by simp at hLen; omega
      have hRevLen : (ws.reverse.map (fun x => Value.vBytes (u32ToBE x))).length = n + 1 := by simp [hWL]
      rw [shaRoll_eq_b3]
      have hStkEq : (w :: ws).reverse.map (fun x => Value.vBytes (u32ToBE x)) ++ rest =
          ws.reverse.map (fun x => Value.vBytes (u32ToBE x)) ++ (.vBytes (u32ToBE w) :: rest) := by
        simp [List.reverse_cons, List.map_append, List.append_assoc]
      rw [runOps_b3Roll (n + 1) _ (by rw [hStkEq]; simp; omega)]
      rw [hStkEq]
      have hRollEq : rollList (n + 1) (ws.reverse.map (fun x => Value.vBytes (u32ToBE x)) ++ (.vBytes (u32ToBE w) :: rest)) =
          .vBytes (u32ToBE w) :: (ws.reverse.map (fun x => Value.vBytes (u32ToBE x)) ++ rest) := by
        unfold rollList
        rw [List.getElem?_append_right (by omega), hRevLen, Nat.sub_self, List.getElem?_cons_zero]
        rw [List.eraseIdx_append_of_length_le (by omega), hRevLen, Nat.sub_self,
          List.eraseIdx_zero, List.tail_cons]
      rw [hRollEq]; simp only []
      rw [shaReverseBytes4_eq_b3, runOps_reverseBytes4_be2le _ w _ rfl]
      simp only []
      rw [runOps_toAlt_1 _ _ _ rfl]; simp only []
      rw [runOps_shaBeWordsToLEReversed8P1 n _ ws rest hWL rfl]
      simp [List.reverse_cons, List.map_append, List.append_assoc]

theorem runOps_shaBeWordsToLEReversed8 (s : StackState) (h0 h1 h2 h3 h4 h5 h6 h7 : UInt32)
    (rest : List Value)
    (hStk : s.stack =
      .vBytes (u32ToBE h7) :: .vBytes (u32ToBE h6) :: .vBytes (u32ToBE h5) :: .vBytes (u32ToBE h4) ::
      .vBytes (u32ToBE h3) :: .vBytes (u32ToBE h2) :: .vBytes (u32ToBE h1) :: .vBytes (u32ToBE h0) :: rest) :
    runOps shaBeWordsToLEReversed8 s =
      .ok { s with
            stack :=
              .vBytes (u32ToLE h0) :: .vBytes (u32ToLE h1) :: .vBytes (u32ToLE h2) :: .vBytes (u32ToLE h3) ::
              .vBytes (u32ToLE h4) :: .vBytes (u32ToLE h5) :: .vBytes (u32ToLE h6) :: .vBytes (u32ToLE h7) :: rest } := by
  unfold shaBeWordsToLEReversed8
  rw [runOps_append]
  have hP1 := runOps_shaBeWordsToLEReversed8P1 7 s [h0, h1, h2, h3, h4, h5, h6, h7] rest rfl hStk
  rw [hP1]; simp only []
  rw [runOps_shaBeWordsToLEAux2 8 _ ([h0, h1, h2, h3, h4, h5, h6, h7].reverse.map (fun w => .vBytes (u32ToLE w)))
        s.altstack rfl rfl]
  rfl

/-! ## Phase 2: Message schedule expansion (`shaWExpandFromTo 16 48`) -/

private theorem expandLoop_length : ∀ (count : Nat) (w : List UInt32),
    (expandLoop count w).length = w.length + count
  | 0, _ => by simp [expandLoop]
  | n + 1, w => by simp [expandLoop, expandLoop_length n]; omega

private theorem list_getElem?_map_u32 (w : List UInt32) (rest : List Value) (k : Nat) (hk : k < w.length) :
    (w.map (fun x => Value.vBytes (u32ToLE x)) ++ rest)[k]? =
      some (.vBytes (u32ToLE (w.getD k 0))) := by
  rw [List.getElem?_append_left (by simp [hk]), List.getElem?_map]
  rw [List.getElem?_eq_getElem hk]
  simp [List.getD, hk]

theorem runOps_shaWExpandFromTo :
    ∀ (t count : Nat) (s : StackState) (w : List UInt32) (rest : List Value),
      w.length ≥ 16 →
      s.stack = w.map (fun x => .vBytes (u32ToLE x)) ++ rest →
      runOps (shaWExpandFromTo t count) s =
        .ok { s with stack := (expandLoop count w).map (fun x => .vBytes (u32ToLE x)) ++ rest }
  | _, 0, s, w, rest, _, hStk => by
      cases s; simp only at hStk; subst hStk; simp [shaWExpandFromTo, expandLoop, runOps]
  | t, n + 1, s, w, rest, hLen, hStk => by
      cases s with | mk stk alt o p pre =>
      simp only at hStk; subst hStk
      unfold shaWExpandFromTo expandLoop
      rw [runOps_append]
      have hStep :
          runOps ([.over] ++ shaSmallSigma1 ++ shaPick 7 ++ shaPick 16 ++ shaSmallSigma0 ++
                  shaPick 18 ++ shaAddN 4)
            { stack := w.map (fun x => .vBytes (u32ToLE x)) ++ rest,
              altstack := alt, outputs := o, props := p, preimage := pre } =
          .ok { stack := .vBytes (u32ToLE (expandStep w)) :: (w.map (fun x => .vBytes (u32ToLE x)) ++ rest),
                altstack := alt, outputs := o, props := p, preimage := pre } := by
        repeat rw [runOps_append]
        have hOver : runOps [.over]
            { stack := w.map (fun x => .vBytes (u32ToLE x)) ++ rest,
              altstack := alt, outputs := o, props := p, preimage := pre } =
            .ok { stack := .vBytes (u32ToLE (w.getD 1 0)) :: (w.map (fun x => .vBytes (u32ToLE x)) ++ rest),
                  altstack := alt, outputs := o, props := p, preimage := pre } := by
          rcases w with _ | ⟨x0, _ | ⟨x1, ws⟩⟩
          · simp at hLen
          · simp at hLen
          · simp [runOps, stepNonIf, applyOver]
        rw [hOver]; simp only []
        rw [runOps_shaSmallSigma1 _ (w.getD 1 0) _ rfl]
        simp only []
        rw [shaPick_eq_b3, runOps_b3Pick 7 _ (.vBytes (u32ToLE (w.getD 6 0)))
              (by rw [List.getElem?_cons_succ]; exact list_getElem?_map_u32 w rest 6 (by omega))]
        simp only []
        rw [shaPick_eq_b3, runOps_b3Pick 16 _ (.vBytes (u32ToLE (w.getD 14 0)))
              (by rw [List.getElem?_cons_succ, List.getElem?_cons_succ]
                  exact list_getElem?_map_u32 w rest 14 (by omega))]
        simp only []
        rw [runOps_shaSmallSigma0 _ (w.getD 14 0) _ rfl]
        simp only []
        rw [shaPick_eq_b3, runOps_b3Pick 18 _ (.vBytes (u32ToLE (w.getD 15 0)))
              (by rw [List.getElem?_cons_succ, List.getElem?_cons_succ, List.getElem?_cons_succ]
                  exact list_getElem?_map_u32 w rest 15 (by omega))]
        simp only []
        rw [shaAddN_eq_b3, runOps_addN_4 _ (w.getD 15 0) (smallSigma0 (w.getD 14 0))
              (w.getD 6 0) (smallSigma1 (w.getD 1 0)) _ rfl]
        have hSum : w.getD 15 0 + smallSigma0 (w.getD 14 0) + w.getD 6 0 + smallSigma1 (w.getD 1 0) =
            expandStep w := by
          unfold expandStep
          let a := smallSigma1 (w.getD 1 0)
          let b := w.getD 6 0
          let c := smallSigma0 (w.getD 14 0)
          let d := w.getD 15 0
          calc d + c + b + a = (d + c) + (b + a) := by rw [uint32_add_assoc]
            _ = (b + a) + (d + c) := by rw [uint32_add_comm]
            _ = (a + b) + (c + d) := by rw [uint32_add_comm b a, uint32_add_comm d c]
            _ = a + b + c + d := by rw [← uint32_add_assoc]
        rw [hSum]
      rw [hStep]; simp only []
      exact runOps_shaWExpandFromTo (t + 1) n _ (expandStep w :: w) rest (by simp; omega) rfl

/-! ## Phase 4: 64 compression rounds (`shaEmitRound`, `shaRoundsFromTo`) -/

/-- Working state `(a..h)` on top of stack (`a` = TOS, `h` at depth 7). -/
def workStack (st : WorkState) : List Value :=
  [ .vBytes (u32ToLE st.a), .vBytes (u32ToLE st.b), .vBytes (u32ToLE st.c), .vBytes (u32ToLE st.d),
    .vBytes (u32ToLE st.e), .vBytes (u32ToLE st.f), .vBytes (u32ToLE st.g), .vBytes (u32ToLE st.h) ]

theorem runOps_shaEmitRound (t : Nat) (ht : t < 64) (s : StackState)
    (st : WorkState) (wRev : List UInt32) (rest : List Value)
    (hWLen : wRev.length = 64)
    (hStk : s.stack = workStack st ++ wRev.map (fun x => .vBytes (u32ToLE x)) ++ rest) :
    runOps (shaEmitRound t) s =
      .ok { s with
            stack := workStack (compressRound t (wRev.getD (63 - t) 0) st) ++
                     wRev.map (fun x => .vBytes (u32ToLE x)) ++ rest } := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  let wt : UInt32 := wRev.getD (63 - t) 0
  let t1 : UInt32 := bigSigma1 st.e + ch st.e st.f st.g + st.h + K t + wt
  let t2 : UInt32 := bigSigma0 st.a + maj st.a st.b st.c
  let tail : List Value := wRev.map (fun x => .vBytes (u32ToLE x)) ++ rest
  have hTailEq : workStack st ++ wRev.map (fun x => .vBytes (u32ToLE x)) ++ rest =
      .vBytes (u32ToLE st.a) :: .vBytes (u32ToLE st.b) :: .vBytes (u32ToLE st.c) :: .vBytes (u32ToLE st.d) ::
      .vBytes (u32ToLE st.e) :: .vBytes (u32ToLE st.f) :: .vBytes (u32ToLE st.g) :: .vBytes (u32ToLE st.h) :: tail := by
    simp [workStack, tail]
  rw [hTailEq]
  unfold shaEmitRound
  simp only [shaPick_eq_b3, shaRoll_eq_b3]
  repeat rw [runOps_append]
  -- Pick e (depth 4), Σ1(e)
  rw [runOps_b3Pick 4 _ (.vBytes (u32ToLE st.e)) rfl]; simp only []
  rw [runOps_shaBigSigma1 _ st.e _ rfl]; simp only []
  -- Pick e (5), f (7), g (9), Ch(e,f,g)
  rw [runOps_b3Pick 5 _ (.vBytes (u32ToLE st.e)) rfl]; simp only []
  rw [runOps_b3Pick 7 _ (.vBytes (u32ToLE st.f)) rfl]; simp only []
  rw [runOps_b3Pick 9 _ (.vBytes (u32ToLE st.g)) rfl]; simp only []
  rw [runOps_shaCh _ st.e st.f st.g _ rfl]; simp only []
  -- Pick h (9), push K[t], pick W[t] (75 - t)
  rw [runOps_b3Pick 9 _ (.vBytes (u32ToLE st.h)) rfl]; simp only []
  have hPushK : runOps [shaPushU32LE (shaK t)]
      { stack := .vBytes (u32ToLE st.h) :: .vBytes (u32ToLE (ch st.e st.f st.g)) ::
                 .vBytes (u32ToLE (bigSigma1 st.e)) ::
                 .vBytes (u32ToLE st.a) :: .vBytes (u32ToLE st.b) :: .vBytes (u32ToLE st.c) :: .vBytes (u32ToLE st.d) ::
                 .vBytes (u32ToLE st.e) :: .vBytes (u32ToLE st.f) :: .vBytes (u32ToLE st.g) :: .vBytes (u32ToLE st.h) :: tail,
        altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes (u32ToLE (K t)) :: .vBytes (u32ToLE st.h) ::
                     .vBytes (u32ToLE (ch st.e st.f st.g)) :: .vBytes (u32ToLE (bigSigma1 st.e)) ::
                     .vBytes (u32ToLE st.a) :: .vBytes (u32ToLE st.b) :: .vBytes (u32ToLE st.c) :: .vBytes (u32ToLE st.d) ::
                     .vBytes (u32ToLE st.e) :: .vBytes (u32ToLE st.f) :: .vBytes (u32ToLE st.g) :: .vBytes (u32ToLE st.h) :: tail,
            altstack := alt, outputs := o, props := p, preimage := pre } := by
    rw [shaK_eq_K, shaPushU32LE_eq]; simp [runOps, stepNonIf, StackState.push]
  rw [hPushK]; simp only []
  have hPickW :
      (.vBytes (u32ToLE (K t)) :: .vBytes (u32ToLE st.h) ::
       .vBytes (u32ToLE (ch st.e st.f st.g)) :: .vBytes (u32ToLE (bigSigma1 st.e)) ::
       .vBytes (u32ToLE st.a) :: .vBytes (u32ToLE st.b) :: .vBytes (u32ToLE st.c) :: .vBytes (u32ToLE st.d) ::
       .vBytes (u32ToLE st.e) :: .vBytes (u32ToLE st.f) :: .vBytes (u32ToLE st.g) :: .vBytes (u32ToLE st.h) :: tail)[75 - t]? =
      some (.vBytes (u32ToLE wt)) := by
    have hIdx : 75 - t = 12 + (63 - t) := by omega
    rw [hIdx]
    have h12 : ∀ (x0 x1 x2 x3 x4 x5 x6 x7 x8 x9 x10 x11 : Value) (ys : List Value) (k : Nat),
        (x0 :: x1 :: x2 :: x3 :: x4 :: x5 :: x6 :: x7 :: x8 :: x9 :: x10 :: x11 :: ys)[12 + k]? = ys[k]? := by
      intro _ _ _ _ _ _ _ _ _ _ _ _ _ k
      have : 12 + k = k + 12 := Nat.add_comm 12 k
      rw [this]; rfl
    rw [h12]
    exact list_getElem?_map_u32 wRev rest (63 - t) (by omega)
  rw [runOps_b3Pick (75 - t) _ _ hPickW]; simp only []
  -- addN 5 → T1
  rw [shaAddN_eq_b3, runOps_addN_5 _ wt (K t) st.h (ch st.e st.f st.g) (bigSigma1 st.e) _ rfl]
  have hT1Eq : wt + K t + st.h + ch st.e st.f st.g + bigSigma1 st.e = t1 := by
    let u0 := bigSigma1 st.e; let u1 := ch st.e st.f st.g; let u2 := st.h; let u3 := K t; let u4 := wt
    calc u4 + u3 + u2 + u1 + u0 = (u4 + u3) + (u2 + (u1 + u0)) := by simp [uint32_add_assoc]
      _ = (u2 + (u1 + u0)) + (u4 + u3) := by rw [uint32_add_comm]
      _ = ((u0 + u1) + u2) + (u3 + u4) := by rw [uint32_add_comm u2, uint32_add_comm u1 u0, uint32_add_comm u4 u3]
      _ = u0 + u1 + u2 + u3 + u4 := by simp [uint32_add_assoc]
  rw [hT1Eq]; simp only []
  -- dup, TOALT (save copy of T1 to alt)
  have hSaveT1 : runOps [.dup, shaOpc "OP_TOALTSTACK"]
      { stack := .vBytes (u32ToLE t1) ::
                 .vBytes (u32ToLE st.a) :: .vBytes (u32ToLE st.b) :: .vBytes (u32ToLE st.c) :: .vBytes (u32ToLE st.d) ::
                 .vBytes (u32ToLE st.e) :: .vBytes (u32ToLE st.f) :: .vBytes (u32ToLE st.g) :: .vBytes (u32ToLE st.h) :: tail,
        altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes (u32ToLE t1) ::
                     .vBytes (u32ToLE st.a) :: .vBytes (u32ToLE st.b) :: .vBytes (u32ToLE st.c) :: .vBytes (u32ToLE st.d) ::
                     .vBytes (u32ToLE st.e) :: .vBytes (u32ToLE st.f) :: .vBytes (u32ToLE st.g) :: .vBytes (u32ToLE st.h) :: tail,
            altstack := .vBytes (u32ToLE t1) :: alt, outputs := o, props := p, preimage := pre } := by
    simp [shaOpc, runOps, stepNonIf, runOpcode, applyDup, StackState.pop?, StackState.push]
  rw [hSaveT1]; simp only []
  -- T2 = Σ0(a) + Maj(a,b,c)
  rw [runOps_b3Pick 1 _ (.vBytes (u32ToLE st.a)) rfl]; simp only []
  rw [runOps_shaBigSigma0 _ st.a _ rfl]; simp only []
  rw [runOps_b3Pick 2 _ (.vBytes (u32ToLE st.a)) rfl]; simp only []
  rw [runOps_b3Pick 4 _ (.vBytes (u32ToLE st.b)) rfl]; simp only []
  rw [runOps_b3Pick 6 _ (.vBytes (u32ToLE st.c)) rfl]; simp only []
  rw [runOps_shaMaj _ st.a st.b st.c _ rfl]; simp only []
  rw [shaAdd32_eq_b3, runOps_add32 _ (bigSigma0 st.a) (maj st.a st.b st.c) _ rfl]
  simp only []
  -- new_a = T1 + T2 (FROMALT, swap, add32)
  rw [runOps_fromAlt_1 _ _ _ rfl]; simp only []
  rw [runOps_swap_1 _ _ _ _ rfl]; simp only []
  rw [runOps_add32 _ t1 t2 _ rfl]
  simp only []
  -- new_e = d + T1 (swap, roll 5, add32)
  rw [runOps_swap_1 _ _ _ _ rfl]; simp only []
  rw [runOps_b3Roll 5 _ (by simp)]; simp only [rollList, List.getElem?_cons_succ, List.getElem?_cons_zero,
    List.eraseIdx_cons_succ, List.eraseIdx_zero, List.tail_cons]
  rw [runOps_add32 _ t1 st.d _ rfl, uint32_add_comm t1 st.d]
  simp only []
  -- drop h (roll 8, drop) + rotate (swap, roll 4, roll 4, roll 4, roll 3)
  rw [runOps_b3Roll 8 _ (by simp)]; simp only [rollList, List.getElem?_cons_succ, List.getElem?_cons_zero,
    List.eraseIdx_cons_succ, List.eraseIdx_zero, List.tail_cons]
  rw [runOps_drop_1 _ _ _ rfl]; simp only []
  rw [runOps_swap_1 _ _ _ _ rfl]; simp only []
  rw [runOps_b3Roll 4 _ (by simp)]; simp only [rollList, List.getElem?_cons_succ, List.getElem?_cons_zero,
    List.eraseIdx_cons_succ, List.eraseIdx_zero, List.tail_cons]
  rw [runOps_b3Roll 4 _ (by simp)]; simp only [rollList, List.getElem?_cons_succ, List.getElem?_cons_zero,
    List.eraseIdx_cons_succ, List.eraseIdx_zero, List.tail_cons]
  rw [runOps_b3Roll 4 _ (by simp)]; simp only [rollList, List.getElem?_cons_succ, List.getElem?_cons_zero,
    List.eraseIdx_cons_succ, List.eraseIdx_zero, List.tail_cons]
  rw [runOps_b3Roll 3 _ (by simp)]; simp only [rollList, List.getElem?_cons_succ, List.getElem?_cons_zero,
    List.eraseIdx_cons_succ, List.eraseIdx_zero, List.tail_cons]
  simp [workStack, compressRound, tail, t1, t2, wt]

theorem runOps_shaRoundsFromTo :
    ∀ (t count : Nat) (s : StackState) (st : WorkState) (wRev : List UInt32) (rest : List Value),
      t + count ≤ 64 →
      wRev.length = 64 →
      s.stack = workStack st ++ wRev.map (fun x => .vBytes (u32ToLE x)) ++ rest →
      runOps (shaRoundsFromTo t count) s =
        .ok { s with
              stack := workStack (compressRounds wRev t count st) ++
                       wRev.map (fun x => .vBytes (u32ToLE x)) ++ rest }
  | _, 0, s, st, wRev, rest, _, _, hStk => by
      cases s; simp only at hStk; subst hStk; simp [shaRoundsFromTo, compressRounds, runOps]
  | t, n + 1, s, st, wRev, rest, hBound, hWLen, hStk => by
      unfold shaRoundsFromTo compressRounds
      rw [runOps_append]
      rw [runOps_shaEmitRound t (by omega) s st wRev rest hWLen hStk]
      simp only []
      exact runOps_shaRoundsFromTo (t + 1) n _ (compressRound t (wRev.getD (63 - t) 0) st) wRev rest
        (by omega) hWLen rfl

/-! ## Phase 5: Final add, pack, and drop 64 W words -/

theorem runOps_shaFinalAddSeq (s : StackState)
    (h0 h1 h2 h3 h4 h5 h6 h7 : UInt32) (fin : WorkState) (rest : List Value)
    (hStk : s.stack =
      .vBytes (u32ToLE h0) :: .vBytes (u32ToLE h1) :: .vBytes (u32ToLE h2) :: .vBytes (u32ToLE h3) ::
      .vBytes (u32ToLE h4) :: .vBytes (u32ToLE h5) :: .vBytes (u32ToLE h6) :: .vBytes (u32ToLE h7) ::
      (workStack fin ++ rest)) :
    runOps shaFinalAddSeq s =
      .ok { s with
            stack := rest
            altstack :=
              .vBytes (u32ToLE (h7 + fin.h)) :: .vBytes (u32ToLE (h6 + fin.g)) ::
              .vBytes (u32ToLE (h5 + fin.f)) :: .vBytes (u32ToLE (h4 + fin.e)) ::
              .vBytes (u32ToLE (h3 + fin.d)) :: .vBytes (u32ToLE (h2 + fin.c)) ::
              .vBytes (u32ToLE (h1 + fin.b)) :: .vBytes (u32ToLE (h0 + fin.a)) :: s.altstack } := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  have hGrp : shaFinalAddSeq =
      (shaRoll 8 ++ shaAdd32 ++ [shaOpc "OP_TOALTSTACK"]) ++
      (shaRoll 7 ++ shaAdd32 ++ [shaOpc "OP_TOALTSTACK"]) ++
      (shaRoll 6 ++ shaAdd32 ++ [shaOpc "OP_TOALTSTACK"]) ++
      (shaRoll 5 ++ shaAdd32 ++ [shaOpc "OP_TOALTSTACK"]) ++
      (shaRoll 4 ++ shaAdd32 ++ [shaOpc "OP_TOALTSTACK"]) ++
      (shaRoll 3 ++ shaAdd32 ++ [shaOpc "OP_TOALTSTACK"]) ++
      (shaRoll 2 ++ shaAdd32 ++ [shaOpc "OP_TOALTSTACK"]) ++
      (shaRoll 1 ++ shaAdd32 ++ [shaOpc "OP_TOALTSTACK"]) := by
    unfold shaFinalAddSeq; simp [List.append_assoc]
  rw [hGrp]
  rw [runOps_append, runOps_append, runOps_append, runOps_append,
      runOps_append, runOps_append, runOps_append]
  have hStep : ∀ (d : Nat) (s0 : StackState) (hi wi : UInt32) (mid tail : List Value),
      mid.length = d - 1 → d ≥ 1 →
      s0.stack = .vBytes (u32ToLE hi) :: (mid ++ .vBytes (u32ToLE wi) :: tail) →
      runOps (shaRoll d ++ shaAdd32 ++ [shaOpc "OP_TOALTSTACK"]) s0 =
        .ok { s0 with
              stack := mid ++ tail
              altstack := .vBytes (u32ToLE (hi + wi)) :: s0.altstack } := by
    intro d s0 hi wi mid tail hML hd hS
    rw [runOps_append, runOps_append, shaRoll_eq_b3]
    rw [runOps_b3Roll d s0 (by rw [hS]; simp [hML]; omega)]
    have hRollEq : rollList d s0.stack = .vBytes (u32ToLE wi) :: .vBytes (u32ToLE hi) :: (mid ++ tail) := by
      rw [hS]; unfold rollList
      have hIdx : d = (d - 1) + 1 := by omega
      rw [hIdx]
      simp only [List.getElem?_cons_succ, List.eraseIdx_cons_succ]
      rw [List.getElem?_append_right (by omega : mid.length ≤ d - 1)]
      rw [hML, Nat.sub_self, List.getElem?_cons_zero]
      rw [List.eraseIdx_append_of_length_le (by omega : mid.length ≤ d - 1)]
      rw [hML, Nat.sub_self, List.eraseIdx_zero, List.tail_cons]
    rw [hRollEq]; simp only []
    rw [shaAdd32_eq_b3, runOps_add32 _ hi wi (mid ++ tail) rfl]
    simp only []
    exact runOps_toAlt_1 _ _ _ rfl
  -- Apply hStep 8 times
  rw [hStep 8 _ h0 fin.a
    [.vBytes (u32ToLE h1), .vBytes (u32ToLE h2), .vBytes (u32ToLE h3), .vBytes (u32ToLE h4),
     .vBytes (u32ToLE h5), .vBytes (u32ToLE h6), .vBytes (u32ToLE h7)]
    (.vBytes (u32ToLE fin.b) :: .vBytes (u32ToLE fin.c) :: .vBytes (u32ToLE fin.d) ::
     .vBytes (u32ToLE fin.e) :: .vBytes (u32ToLE fin.f) :: .vBytes (u32ToLE fin.g) ::
     .vBytes (u32ToLE fin.h) :: rest) rfl (by omega) (by simp [workStack])]
  simp only [List.cons_append, List.nil_append]
  rw [hStep 7 _ h1 fin.b
    [.vBytes (u32ToLE h2), .vBytes (u32ToLE h3), .vBytes (u32ToLE h4),
     .vBytes (u32ToLE h5), .vBytes (u32ToLE h6), .vBytes (u32ToLE h7)]
    (.vBytes (u32ToLE fin.c) :: .vBytes (u32ToLE fin.d) :: .vBytes (u32ToLE fin.e) ::
     .vBytes (u32ToLE fin.f) :: .vBytes (u32ToLE fin.g) :: .vBytes (u32ToLE fin.h) :: rest) rfl (by omega) rfl]
  simp only [List.cons_append, List.nil_append]
  rw [hStep 6 _ h2 fin.c
    [.vBytes (u32ToLE h3), .vBytes (u32ToLE h4), .vBytes (u32ToLE h5),
     .vBytes (u32ToLE h6), .vBytes (u32ToLE h7)]
    (.vBytes (u32ToLE fin.d) :: .vBytes (u32ToLE fin.e) :: .vBytes (u32ToLE fin.f) ::
     .vBytes (u32ToLE fin.g) :: .vBytes (u32ToLE fin.h) :: rest) rfl (by omega) rfl]
  simp only [List.cons_append, List.nil_append]
  rw [hStep 5 _ h3 fin.d
    [.vBytes (u32ToLE h4), .vBytes (u32ToLE h5), .vBytes (u32ToLE h6), .vBytes (u32ToLE h7)]
    (.vBytes (u32ToLE fin.e) :: .vBytes (u32ToLE fin.f) :: .vBytes (u32ToLE fin.g) ::
     .vBytes (u32ToLE fin.h) :: rest) rfl (by omega) rfl]
  simp only [List.cons_append, List.nil_append]
  rw [hStep 4 _ h4 fin.e
    [.vBytes (u32ToLE h5), .vBytes (u32ToLE h6), .vBytes (u32ToLE h7)]
    (.vBytes (u32ToLE fin.f) :: .vBytes (u32ToLE fin.g) :: .vBytes (u32ToLE fin.h) :: rest) rfl (by omega) rfl]
  simp only [List.cons_append, List.nil_append]
  rw [hStep 3 _ h5 fin.f
    [.vBytes (u32ToLE h6), .vBytes (u32ToLE h7)]
    (.vBytes (u32ToLE fin.g) :: .vBytes (u32ToLE fin.h) :: rest) rfl (by omega) rfl]
  simp only [List.cons_append, List.nil_append]
  rw [hStep 2 _ h6 fin.g
    [.vBytes (u32ToLE h7)]
    (.vBytes (u32ToLE fin.h) :: rest) rfl (by omega) rfl]
  simp only [List.cons_append, List.nil_append]
  rw [hStep 1 _ h7 fin.h [] rest rfl (by omega) rfl]
  simp

theorem runOps_shaFinalPack_step (s : StackState) (acc : ByteArray) (w : UInt32)
    (rest altTail : List Value)
    (hStk : s.stack = .vBytes acc :: rest)
    (hAlt : s.altstack = .vBytes (u32ToLE w) :: altTail) :
    runOps ([shaOpc "OP_FROMALTSTACK"] ++ shaReverseBytes4 ++ [.swap, shaOpc "OP_CAT"]) s =
      .ok { s with stack := .vBytes (u32ToBE w ++ acc) :: rest, altstack := altTail } := by
  cases s; simp only at hStk hAlt; subst hStk; subst hAlt
  rw [runOps_append, runOps_append, shaReverseBytes4_eq_b3]
  rw [runOps_fromAlt_1 _ _ _ rfl]; simp only []
  rw [runOps_reverseBytes4_le2be _ w _ rfl]; simp only []
  simp [shaOpc, runOps, stepNonIf, runOpcode, applySwap, liftBytesBin, popN,
    StackState.pop?, StackState.push, asBytesNum?, asBytes?]

theorem runOps_shaDropN :
    ∀ (n : Nat) (s : StackState) (top : Value) (xs rest : List Value),
      xs.length = n →
      s.stack = top :: (xs ++ rest) →
      runOps (shaDropN n) s = .ok { s with stack := top :: rest }
  | 0, s, top, [], rest, _, hStk => by
      cases s; simp only at hStk; subst hStk; simp [shaDropN, runOps]
  | n + 1, s, top, x :: xs, rest, hLen, hStk => by
      cases s; simp only at hStk; subst hStk
      unfold shaDropN
      rw [runOps_append]
      simp only [List.cons_append]
      rw [runOps_swap_drop_1 _ top x (xs ++ rest) rfl]; simp only []
      exact runOps_shaDropN n _ top xs rest (by simp at hLen; omega) rfl

/-! ## Full compression (`shaCompressOpsGen`, `shaCompressOps`, `shaEmitCompress`) -/

private theorem runOps_shaPhase5 (s : StackState)
    (state : ByteArray) (fin : WorkState) (wRev : List UInt32) (rest : List Value)
    (alt : List Value)
    (hSt : state.size = 32) (hWRevLen : wRev.length = 64)
    (hStk : s.stack = workStack fin ++ wRev.map (fun x => .vBytes (u32ToLE x)) ++ rest)
    (hAlt : s.altstack = .vBytes state :: alt) :
    let h0 := beU32At state 0; let h1 := beU32At state 4
    let h2 := beU32At state 8; let h3 := beU32At state 12
    let h4 := beU32At state 16; let h5 := beU32At state 20
    let h6 := beU32At state 24; let h7 := beU32At state 28
    runOps ([shaOpc "OP_FROMALTSTACK"] ++ shaSplit4N 7 ++ shaBeWordsToLEReversed8 ++
            shaFinalAddSeq ++ [shaOpc "OP_FROMALTSTACK"] ++ shaReverseBytes4 ++
            shaFinalPack 7 ++ shaDropN 64) s =
      .ok { s with
            stack := .vBytes (u32ToBE (h0 + fin.a) ++ (u32ToBE (h1 + fin.b) ++
              (u32ToBE (h2 + fin.c) ++ (u32ToBE (h3 + fin.d) ++ (u32ToBE (h4 + fin.e) ++
              (u32ToBE (h5 + fin.f) ++ (u32ToBE (h6 + fin.g) ++ u32ToBE (h7 + fin.h)))))))) :: rest
            altstack := alt } := by
  cases s with | mk stk alt0 o p pre =>
  simp only at hStk hAlt; subst hStk; subst hAlt
  let h0 := beU32At state 0; let h1 := beU32At state 4
  let h2 := beU32At state 8; let h3 := beU32At state 12
  let h4 := beU32At state 16; let h5 := beU32At state 20
  let h6 := beU32At state 24; let h7 := beU32At state 28
  repeat rw [runOps_append]
  have hFrom2 : runOps [shaOpc "OP_FROMALTSTACK"]
      { stack := workStack fin ++ wRev.map (fun x => .vBytes (u32ToLE x)) ++ rest,
        altstack := .vBytes state :: alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes state :: (workStack fin ++ (wRev.map (fun x => .vBytes (u32ToLE x)) ++ rest)),
            altstack := alt, outputs := o, props := p, preimage := pre } := by
    simp [shaOpc, runOps, stepNonIf, runOpcode, StackState.push, List.append_assoc]
  rw [hFrom2]; simp only []
  rw [runOps_split4N_be 7 _ state (workStack fin ++ (wRev.map (fun x => .vBytes (u32ToLE x)) ++ rest)) hSt rfl]
  simp only []
  have hSt8' :
      ((List.range 8).reverse.map (fun k => Value.vBytes (u32ToBE (beU32At state (4 * k))))) ++
        (workStack fin ++ (wRev.map (fun x => .vBytes (u32ToLE x)) ++ rest)) =
      .vBytes (u32ToBE h7) :: .vBytes (u32ToBE h6) :: .vBytes (u32ToBE h5) :: .vBytes (u32ToBE h4) ::
      .vBytes (u32ToBE h3) :: .vBytes (u32ToBE h2) :: .vBytes (u32ToBE h1) :: .vBytes (u32ToBE h0) ::
      (workStack fin ++ (wRev.map (fun x => .vBytes (u32ToLE x)) ++ rest)) := rfl
  rw [runOps_shaBeWordsToLEReversed8 _ h0 h1 h2 h3 h4 h5 h6 h7 _ hSt8']
  simp only []
  rw [runOps_shaFinalAddSeq _ h0 h1 h2 h3 h4 h5 h6 h7 fin (wRev.map (fun x => .vBytes (u32ToLE x)) ++ rest) rfl]
  simp only []
  rw [runOps_fromAlt_1 _ _ _ rfl]; simp only []
  rw [shaReverseBytes4_eq_b3, runOps_reverseBytes4_le2be _ (h7 + fin.h) _ rfl]
  simp only []
  have hPackDef : shaFinalPack 7 =
      ([shaOpc "OP_FROMALTSTACK"] ++ shaReverseBytes4 ++ [.swap, shaOpc "OP_CAT"]) ++
      ([shaOpc "OP_FROMALTSTACK"] ++ shaReverseBytes4 ++ [.swap, shaOpc "OP_CAT"]) ++
      ([shaOpc "OP_FROMALTSTACK"] ++ shaReverseBytes4 ++ [.swap, shaOpc "OP_CAT"]) ++
      ([shaOpc "OP_FROMALTSTACK"] ++ shaReverseBytes4 ++ [.swap, shaOpc "OP_CAT"]) ++
      ([shaOpc "OP_FROMALTSTACK"] ++ shaReverseBytes4 ++ [.swap, shaOpc "OP_CAT"]) ++
      ([shaOpc "OP_FROMALTSTACK"] ++ shaReverseBytes4 ++ [.swap, shaOpc "OP_CAT"]) ++
      ([shaOpc "OP_FROMALTSTACK"] ++ shaReverseBytes4 ++ [.swap, shaOpc "OP_CAT"]) := by
    simp [shaFinalPack, List.append_assoc]
  rw [hPackDef]
  rw [runOps_append, runOps_append, runOps_append, runOps_append, runOps_append, runOps_append]
  rw [runOps_shaFinalPack_step _ _ (h6 + fin.g) _ _ rfl rfl]; simp only []
  rw [runOps_shaFinalPack_step _ _ (h5 + fin.f) _ _ rfl rfl]; simp only []
  rw [runOps_shaFinalPack_step _ _ (h4 + fin.e) _ _ rfl rfl]; simp only []
  rw [runOps_shaFinalPack_step _ _ (h3 + fin.d) _ _ rfl rfl]; simp only []
  rw [runOps_shaFinalPack_step _ _ (h2 + fin.c) _ _ rfl rfl]; simp only []
  rw [runOps_shaFinalPack_step _ _ (h1 + fin.b) _ _ rfl rfl]; simp only []
  rw [runOps_shaFinalPack_step _ _ (h0 + fin.a) _ _ rfl rfl]; simp only []
  rw [runOps_shaDropN 64 _ _ (wRev.map (fun x => .vBytes (u32ToLE x))) rest (by simp [hWRevLen]) rfl]

private theorem runOps_shaPhase1to2 (guardOperands : Bool)
    (s : StackState) (state block : ByteArray) (rest : List Value)
    (hSt : state.size = 32) (hBlk : block.size = 64)
    (hStk : s.stack = .vBytes block :: .vBytes state :: rest) :
    runOps ((if guardOperands then [shaOpc "OP_SIZE", shaPushI 64, shaOpc "OP_EQUALVERIFY"] else [])
            ++ [.swap]
            ++ (if guardOperands then [shaOpc "OP_SIZE", shaPushI 32, shaOpc "OP_EQUALVERIFY"] else [])
            ++ [.dup, shaOpc "OP_TOALTSTACK", shaOpc "OP_TOALTSTACK"]
            ++ shaSplit4N 15 ++ shaBeWordsToLE 16 ++ shaWExpandFromTo 16 48) s =
      .ok { s with
            stack := (scheduleRev block).map (fun x => .vBytes (u32ToLE x)) ++ rest
            altstack := .vBytes state :: .vBytes state :: s.altstack } := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  repeat rw [runOps_append]
  have hG1 : runOps (if guardOperands then [shaOpc "OP_SIZE", shaPushI 64, shaOpc "OP_EQUALVERIFY"] else [])
      { stack := .vBytes block :: .vBytes state :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes block :: .vBytes state :: rest, altstack := alt, outputs := o, props := p, preimage := pre } := by
    cases guardOperands
    · simp [runOps]
    · simp [shaOpc, shaPushI, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
        asBytesNum?, asBytes?, asInt?, hBlk]
  rw [hG1]; simp only []
  rw [runOps_swap_1 _ _ _ _ rfl]; simp only []
  have hG2 : runOps (if guardOperands then [shaOpc "OP_SIZE", shaPushI 32, shaOpc "OP_EQUALVERIFY"] else [])
      { stack := .vBytes state :: .vBytes block :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes state :: .vBytes block :: rest, altstack := alt, outputs := o, props := p, preimage := pre } := by
    cases guardOperands
    · simp [runOps]
    · simp [shaOpc, shaPushI, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
        asBytesNum?, asBytes?, asInt?, hSt]
  rw [hG2]; simp only []
  have hSaveSt : runOps [.dup, shaOpc "OP_TOALTSTACK", shaOpc "OP_TOALTSTACK"]
      { stack := .vBytes state :: .vBytes block :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes block :: rest,
            altstack := .vBytes state :: .vBytes state :: alt,
            outputs := o, props := p, preimage := pre } := by
    simp [shaOpc, runOps, stepNonIf, runOpcode, applyDup, StackState.pop?, StackState.push]
  rw [hSaveSt]; simp only []
  rw [runOps_split4N_be 15 _ block rest hBlk rfl]; simp only []
  let initW : List UInt32 := (List.range 16).reverse.map (fun i => beU32At block (4 * i))
  have hMapEq : ((List.range 16).reverse.map (fun k => Value.vBytes (u32ToBE (beU32At block (4 * k))))) =
      initW.map (fun w => Value.vBytes (u32ToBE w)) := by
    simp [initW, List.map_map, Function.comp_def]
  rw [hMapEq]
  rw [runOps_shaBeWordsToLE 16 _ initW rest (by simp [initW]) rfl]; simp only []
  rw [runOps_shaWExpandFromTo 16 48 _ initW rest (by simp [initW]) rfl]
  rfl

private theorem runOps_shaPhase3to4 (s : StackState)
    (state : ByteArray) (wRev : List UInt32) (rest alt : List Value)
    (hSt : state.size = 32) (hWRevLen : wRev.length = 64)
    (hStk : s.stack = wRev.map (fun x => .vBytes (u32ToLE x)) ++ rest)
    (hAlt : s.altstack = .vBytes state :: alt) :
    let h0 := beU32At state 0; let h1 := beU32At state 4
    let h2 := beU32At state 8; let h3 := beU32At state 12
    let h4 := beU32At state 16; let h5 := beU32At state 20
    let h6 := beU32At state 24; let h7 := beU32At state 28
    runOps ([shaOpc "OP_FROMALTSTACK"] ++ shaSplit4N 7 ++ shaBeWordsToLEReversed8 ++
            shaRoundsFromTo 0 64) s =
      .ok { s with
            stack := workStack (compressRounds wRev 0 64 ⟨h0, h1, h2, h3, h4, h5, h6, h7⟩) ++
                     wRev.map (fun x => .vBytes (u32ToLE x)) ++ rest
            altstack := alt } := by
  cases s with | mk stk alt0 o p pre =>
  simp only at hStk hAlt; subst hStk; subst hAlt
  repeat rw [runOps_append]
  rw [runOps_fromAlt_1 _ _ _ rfl]; simp only []
  rw [runOps_split4N_be 7 _ state (wRev.map (fun x => .vBytes (u32ToLE x)) ++ rest) hSt rfl]
  simp only []
  let h0 := beU32At state 0; let h1 := beU32At state 4
  let h2 := beU32At state 8; let h3 := beU32At state 12
  let h4 := beU32At state 16; let h5 := beU32At state 20
  let h6 := beU32At state 24; let h7 := beU32At state 28
  have hSt8 :
      ((List.range 8).reverse.map (fun k => Value.vBytes (u32ToBE (beU32At state (4 * k))))) ++
        (wRev.map (fun x => .vBytes (u32ToLE x)) ++ rest) =
      .vBytes (u32ToBE h7) :: .vBytes (u32ToBE h6) :: .vBytes (u32ToBE h5) :: .vBytes (u32ToBE h4) ::
      .vBytes (u32ToBE h3) :: .vBytes (u32ToBE h2) :: .vBytes (u32ToBE h1) :: .vBytes (u32ToBE h0) ::
      (wRev.map (fun x => .vBytes (u32ToLE x)) ++ rest) := rfl
  rw [runOps_shaBeWordsToLEReversed8 _ h0 h1 h2 h3 h4 h5 h6 h7 _ hSt8]
  simp only []
  let st0 : WorkState := ⟨h0, h1, h2, h3, h4, h5, h6, h7⟩
  have hWork0 :
      .vBytes (u32ToLE h0) :: .vBytes (u32ToLE h1) :: .vBytes (u32ToLE h2) :: .vBytes (u32ToLE h3) ::
      .vBytes (u32ToLE h4) :: .vBytes (u32ToLE h5) :: .vBytes (u32ToLE h6) :: .vBytes (u32ToLE h7) ::
      (wRev.map (fun x => .vBytes (u32ToLE x)) ++ rest) =
      workStack st0 ++ wRev.map (fun x => .vBytes (u32ToLE x)) ++ rest := by
    simp [workStack, st0]
  rw [runOps_shaRoundsFromTo 0 64 _ st0 wRev rest (by omega) hWRevLen hWork0]

private theorem scheduleRev_length (block : ByteArray) :
    (scheduleRev block).length = 64 := by
  have hEq : scheduleRev block = expandLoop 48 ((List.range 16).reverse.map (fun i => beU32At block (4 * i))) := rfl
  rw [hEq, expandLoop_length]
  simp

theorem runOps_shaCompressOpsGen_valid (guardOperands : Bool)
    (s : StackState) (state block : ByteArray) (rest : List Value)
    (hSt : state.size = 32) (hBlk : block.size = 64)
    (hStk : s.stack = .vBytes block :: .vBytes state :: rest) :
    runOps (shaCompressOpsGen guardOperands) s =
      .ok { s with stack := .vBytes (Crypto.HashBackend.Sha256.sha256Compress state block) :: rest } := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  have hSplitPhases : shaCompressOpsGen guardOperands =
      ((if guardOperands then [shaOpc "OP_SIZE", shaPushI 64, shaOpc "OP_EQUALVERIFY"] else [])
       ++ [.swap]
       ++ (if guardOperands then [shaOpc "OP_SIZE", shaPushI 32, shaOpc "OP_EQUALVERIFY"] else [])
       ++ [.dup, shaOpc "OP_TOALTSTACK", shaOpc "OP_TOALTSTACK"]
       ++ shaSplit4N 15 ++ shaBeWordsToLE 16 ++ shaWExpandFromTo 16 48)
      ++ ([shaOpc "OP_FROMALTSTACK"] ++ shaSplit4N 7 ++ shaBeWordsToLEReversed8
          ++ shaRoundsFromTo 0 64)
      ++ ([shaOpc "OP_FROMALTSTACK"] ++ shaSplit4N 7 ++ shaBeWordsToLEReversed8
          ++ shaFinalAddSeq ++ [shaOpc "OP_FROMALTSTACK"] ++ shaReverseBytes4
          ++ shaFinalPack 7 ++ shaDropN 64) := by
    unfold shaCompressOpsGen; simp only [List.append_assoc]
  rw [hSplitPhases, runOps_append, runOps_append]
  rw [runOps_shaPhase1to2 guardOperands _ state block rest hSt hBlk rfl]
  simp only []
  have hWRevLen : (scheduleRev block).length = 64 := scheduleRev_length block
  rw [runOps_shaPhase3to4 _ state (scheduleRev block) rest (.vBytes state :: alt) hSt hWRevLen rfl rfl]
  simp only []
  unfold Crypto.HashBackend.Sha256.sha256Compress
  dsimp only
  generalize compressRounds (scheduleRev block) 0 64
    ⟨beU32At state 0, beU32At state 4, beU32At state 8, beU32At state 12,
     beU32At state 16, beU32At state 20, beU32At state 24, beU32At state 28⟩ = fin
  rw [runOps_shaPhase5 _ state fin (scheduleRev block) rest alt hSt hWRevLen rfl rfl]
  have hAssoc : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : ByteArray),
      a0 ++ (a1 ++ (a2 ++ (a3 ++ (a4 ++ (a5 ++ (a6 ++ a7)))))) =
      a0 ++ a1 ++ a2 ++ a3 ++ a4 ++ a5 ++ a6 ++ a7 := by
    intros; simp only [ByteArray.append_assoc]
  rw [hAssoc]

theorem runOps_shaEmitCompress_abort (s : StackState) (state block : ByteArray) (rest : List Value)
    (hBad : ¬ (state.size = 32 ∧ block.size = 64))
    (hStk : s.stack = .vBytes block :: .vBytes state :: rest) :
    ∃ e, runOps shaEmitCompress s = .error e := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  unfold shaEmitCompress shaCompressOpsGen
  by_cases hBlk : block.size = 64
  · have hSt : state.size ≠ 32 := fun h => hBad ⟨h, hBlk⟩
    have hPre :
        runOps ([shaOpc "OP_SIZE", shaPushI 64, shaOpc "OP_EQUALVERIFY"] ++ [.swap] ++
          [shaOpc "OP_SIZE", shaPushI 32, shaOpc "OP_EQUALVERIFY"])
          { stack := .vBytes block :: .vBytes state :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
        .error .assertFailed := by
      simp only [shaOpc, shaPushI, runOps, stepNonIf, runOpcode, applySwap, popN, StackState.pop?, StackState.push,
        asBytesNum?, asBytes?, asInt?, hBlk, List.cons_append, List.nil_append]
      have hNe : ¬ ((state.size : Int) = 32) := by omega
      simp [hNe]
    simp only [↓reduceIte]
    let suf1 : List StackOp :=
      [.dup, shaOpc "OP_TOALTSTACK", shaOpc "OP_TOALTSTACK"] ++ shaSplit4N 15 ++
      shaBeWordsToLE 16 ++ shaWExpandFromTo 16 48 ++ [shaOpc "OP_FROMALTSTACK"] ++
      shaSplit4N 7 ++ shaBeWordsToLEReversed8 ++ shaRoundsFromTo 0 64 ++
      [shaOpc "OP_FROMALTSTACK"] ++ shaSplit4N 7 ++ shaBeWordsToLEReversed8 ++
      shaFinalAddSeq ++ [shaOpc "OP_FROMALTSTACK"] ++ shaReverseBytes4 ++
      shaFinalPack 7 ++ shaDropN 64
    have hSplit :
        ([shaOpc "OP_SIZE", shaPushI 64, shaOpc "OP_EQUALVERIFY"] ++ [.swap] ++
          [shaOpc "OP_SIZE", shaPushI 32, shaOpc "OP_EQUALVERIFY"] ++
          [.dup, shaOpc "OP_TOALTSTACK", shaOpc "OP_TOALTSTACK"] ++ shaSplit4N 15 ++
          shaBeWordsToLE 16 ++ shaWExpandFromTo 16 48 ++ [shaOpc "OP_FROMALTSTACK"] ++
          shaSplit4N 7 ++ shaBeWordsToLEReversed8 ++ shaRoundsFromTo 0 64 ++
          [shaOpc "OP_FROMALTSTACK"] ++ shaSplit4N 7 ++ shaBeWordsToLEReversed8 ++
          shaFinalAddSeq ++ [shaOpc "OP_FROMALTSTACK"] ++ shaReverseBytes4 ++
          shaFinalPack 7 ++ shaDropN 64) =
        ([shaOpc "OP_SIZE", shaPushI 64, shaOpc "OP_EQUALVERIFY"] ++ [.swap] ++
          [shaOpc "OP_SIZE", shaPushI 32, shaOpc "OP_EQUALVERIFY"]) ++ suf1 := by
      simp [suf1, List.append_assoc]
    rw [hSplit, runOps_append, hPre]
    exact ⟨.assertFailed, rfl⟩
  · have hG1 : runOps [shaOpc "OP_SIZE", shaPushI 64, shaOpc "OP_EQUALVERIFY"]
        { stack := .vBytes block :: .vBytes state :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
        .error .assertFailed := by
      simp only [shaOpc, shaPushI, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
        asBytesNum?, asBytes?, asInt?]
      have hNe : ¬ ((block.size : Int) = 64) := by omega
      simp [hNe]
    simp only [↓reduceIte]
    let suf2 : List StackOp :=
      [.swap] ++ [shaOpc "OP_SIZE", shaPushI 32, shaOpc "OP_EQUALVERIFY"] ++
      [.dup, shaOpc "OP_TOALTSTACK", shaOpc "OP_TOALTSTACK"] ++ shaSplit4N 15 ++
      shaBeWordsToLE 16 ++ shaWExpandFromTo 16 48 ++ [shaOpc "OP_FROMALTSTACK"] ++
      shaSplit4N 7 ++ shaBeWordsToLEReversed8 ++ shaRoundsFromTo 0 64 ++
      [shaOpc "OP_FROMALTSTACK"] ++ shaSplit4N 7 ++ shaBeWordsToLEReversed8 ++
      shaFinalAddSeq ++ [shaOpc "OP_FROMALTSTACK"] ++ shaReverseBytes4 ++
      shaFinalPack 7 ++ shaDropN 64
    have hSplit :
        ([shaOpc "OP_SIZE", shaPushI 64, shaOpc "OP_EQUALVERIFY"] ++ [.swap] ++
          [shaOpc "OP_SIZE", shaPushI 32, shaOpc "OP_EQUALVERIFY"] ++
          [.dup, shaOpc "OP_TOALTSTACK", shaOpc "OP_TOALTSTACK"] ++ shaSplit4N 15 ++
          shaBeWordsToLE 16 ++ shaWExpandFromTo 16 48 ++ [shaOpc "OP_FROMALTSTACK"] ++
          shaSplit4N 7 ++ shaBeWordsToLEReversed8 ++ shaRoundsFromTo 0 64 ++
          [shaOpc "OP_FROMALTSTACK"] ++ shaSplit4N 7 ++ shaBeWordsToLEReversed8 ++
          shaFinalAddSeq ++ [shaOpc "OP_FROMALTSTACK"] ++ shaReverseBytes4 ++
          shaFinalPack 7 ++ shaDropN 64) =
        [shaOpc "OP_SIZE", shaPushI 64, shaOpc "OP_EQUALVERIFY"] ++ suf2 := by
      simp [suf2, List.append_assoc]
    rw [hSplit, runOps_append, hG1]
    exact ⟨.assertFailed, rfl⟩

theorem runOps_shaEmitCompress_sim (s : StackState) (state block : ByteArray) (rest : List Value)
    (hStk : s.stack = .vBytes block :: .vBytes state :: rest) :
    (∃ v, ANF.Eval.callBuiltin? "sha256Compress" [.vBytes state, .vBytes block] = .ok (some v) ∧
      runOps shaEmitCompress s = .ok { s with stack := v :: rest } ∧
      (match v with | .vBytes _ => True | _ => False)) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "sha256Compress" [.vBytes state, .vBytes block] = .error e1 ∧
      runOps shaEmitCompress s = .error e2) := by
  by_cases hOk : state.size = 32 ∧ block.size = 64
  · left
    refine ⟨.vBytes (ANF.Eval.Crypto.sha256Compress state block), ?_,
            runOps_shaCompressOpsGen_valid true s state block rest hOk.1 hOk.2 hStk, trivial⟩
    simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, hOk]; rfl
  · right
    obtain ⟨e2, hErr⟩ := runOps_shaEmitCompress_abort s state block rest hOk hStk
    refine ⟨.assertFailed, e2, ?_, hErr⟩
    simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, hOk]

/-! ## `noFlatIfTokens` structural proofs for SHA-256 & `shaEmitFinalizeStructured` -/

private theorem noFlatIfTokens_append (xs ys : List StackOp) :
    noFlatIfTokens (xs ++ ys) = (noFlatIfTokens xs && noFlatIfTokens ys) := by
  induction xs with
  | nil => simp [noFlatIfTokens]
  | cons x xs ih =>
      cases x with
      | opcode code =>
          by_cases h : code = "OP_IF" ∨ code = "OP_ELSE" ∨ code = "OP_ENDIF"
          · rcases h with rfl | rfl | rfl <;> simp [noFlatIfTokens]
          · have h1 : code ≠ "OP_IF" := fun hc => h (Or.inl hc)
            have h2 : code ≠ "OP_ELSE" := fun hc => h (Or.inr (Or.inl hc))
            have h3 : code ≠ "OP_ENDIF" := fun hc => h (Or.inr (Or.inr hc))
            simp [noFlatIfTokens, h1, h2, h3, ih]
      | ifOp t e =>
          cases e with
          | none => simp [noFlatIfTokens, ih, Bool.and_assoc]
          | some e => simp [noFlatIfTokens, ih, Bool.and_assoc]
      | push _ | dup | swap | roll _ | pick _ | pickStruct _ | drop | nip | over | rot | tuck
      | placeholder _ _ | pushCodesepIndex | rawBytes _ =>
          simp [noFlatIfTokens, ih]

private theorem noFlatIfTokens_shaPick (d : Nat) : noFlatIfTokens (shaPick d) = true := by
  cases d with | zero => simp [shaPick, noFlatIfTokens] | succ d => cases d <;> simp [shaPick, noFlatIfTokens]

private theorem noFlatIfTokens_shaRoll (d : Nat) : noFlatIfTokens (shaRoll d) = true := by
  cases d with | zero => simp [shaRoll, noFlatIfTokens] | succ d => cases d with | zero => simp [shaRoll, noFlatIfTokens] | succ d => cases d <;> simp [shaRoll, noFlatIfTokens]

private theorem noFlatIfTokens_shaReverseBytes4 : noFlatIfTokens shaReverseBytes4 = true := by
  simp [shaReverseBytes4, shaPushI, shaOpc, noFlatIfTokens]
private theorem noFlatIfTokens_shaLe2Num : noFlatIfTokens shaLe2Num = true := by
  simp [shaLe2Num, shaOpc, noFlatIfTokens]
private theorem noFlatIfTokens_shaNum2Le : noFlatIfTokens shaNum2Le = true := by
  simp [shaNum2Le, shaPushI, shaOpc, noFlatIfTokens]
private theorem noFlatIfTokens_shaAdd32 : noFlatIfTokens shaAdd32 = true := by
  simp [shaAdd32, shaLe2Num, shaNum2Le, shaPushI, shaOpc, noFlatIfTokens]
private theorem noFlatIfTokens_shaRotrBE (n : Nat) : noFlatIfTokens (shaRotrBE n) = true := by
  simp [shaRotrBE, shaPushI, shaOpc, noFlatIfTokens]
private theorem noFlatIfTokens_shaShrBE (n : Nat) : noFlatIfTokens (shaShrBE n) = true := by
  simp [shaShrBE, shaPushI, shaOpc, noFlatIfTokens]
private theorem noFlatIfTokens_shaBigSigma0 : noFlatIfTokens shaBigSigma0 = true := by
  simp [shaBigSigma0, noFlatIfTokens_append, noFlatIfTokens_shaReverseBytes4, noFlatIfTokens_shaRotrBE,
    shaOpc, noFlatIfTokens]
private theorem noFlatIfTokens_shaBigSigma1 : noFlatIfTokens shaBigSigma1 = true := by
  simp [shaBigSigma1, noFlatIfTokens_append, noFlatIfTokens_shaReverseBytes4, noFlatIfTokens_shaRotrBE,
    shaOpc, noFlatIfTokens]
private theorem noFlatIfTokens_shaSmallSigma0 : noFlatIfTokens shaSmallSigma0 = true := by
  simp [shaSmallSigma0, noFlatIfTokens_append, noFlatIfTokens_shaReverseBytes4, noFlatIfTokens_shaRotrBE,
    noFlatIfTokens_shaShrBE, shaOpc, noFlatIfTokens]
private theorem noFlatIfTokens_shaSmallSigma1 : noFlatIfTokens shaSmallSigma1 = true := by
  simp [shaSmallSigma1, noFlatIfTokens_append, noFlatIfTokens_shaReverseBytes4, noFlatIfTokens_shaRotrBE,
    noFlatIfTokens_shaShrBE, shaOpc, noFlatIfTokens]
private theorem noFlatIfTokens_shaCh : noFlatIfTokens shaCh = true := by
  simp [shaCh, shaOpc, noFlatIfTokens]
private theorem noFlatIfTokens_shaMaj : noFlatIfTokens shaMaj = true := by
  simp [shaMaj, shaOpc, noFlatIfTokens]

private theorem noFlatIfTokens_shaAddNAux : ∀ n, noFlatIfTokens (shaAddNAux n) = true
  | 0 => by simp [shaAddNAux, noFlatIfTokens]
  | n + 1 => by
      simp [shaAddNAux, noFlatIfTokens_append, noFlatIfTokens_shaLe2Num, noFlatIfTokens_shaAddNAux n,
        shaOpc, noFlatIfTokens]

private theorem noFlatIfTokens_shaAddN (n : Nat) : noFlatIfTokens (shaAddN n) = true := by
  unfold shaAddN; split
  · simp [noFlatIfTokens]
  · simp [noFlatIfTokens_append, noFlatIfTokens_shaLe2Num, noFlatIfTokens_shaAddNAux, noFlatIfTokens_shaNum2Le]

private theorem noFlatIfTokens_shaSplit4N : ∀ n, noFlatIfTokens (shaSplit4N n) = true
  | 0 => by simp [shaSplit4N, noFlatIfTokens]
  | n + 1 => by
      simp [shaSplit4N, noFlatIfTokens_shaSplit4N n, shaPushI, shaOpc, noFlatIfTokens]

private theorem noFlatIfTokens_shaBeWordsToLEAux1 : ∀ n, noFlatIfTokens (shaBeWordsToLEAux1 n) = true
  | 0 => by simp [shaBeWordsToLEAux1, noFlatIfTokens]
  | n + 1 => by
      simp [shaBeWordsToLEAux1, noFlatIfTokens_append, noFlatIfTokens_shaReverseBytes4,
        noFlatIfTokens_shaBeWordsToLEAux1 n, shaOpc, noFlatIfTokens]

private theorem noFlatIfTokens_shaBeWordsToLEAux2 : ∀ n, noFlatIfTokens (shaBeWordsToLEAux2 n) = true
  | 0 => by simp [shaBeWordsToLEAux2, noFlatIfTokens]
  | n + 1 => by
      simp [shaBeWordsToLEAux2, noFlatIfTokens_shaBeWordsToLEAux2 n, shaOpc, noFlatIfTokens]

private theorem noFlatIfTokens_shaBeWordsToLEReversed8P1 : ∀ n, noFlatIfTokens (shaBeWordsToLEReversed8P1 n) = true
  | 0 => by simp [shaBeWordsToLEReversed8P1, noFlatIfTokens_append, noFlatIfTokens_shaRoll,
              noFlatIfTokens_shaReverseBytes4, shaOpc, noFlatIfTokens]
  | n + 1 => by
      simp [shaBeWordsToLEReversed8P1, noFlatIfTokens_append, noFlatIfTokens_shaRoll,
        noFlatIfTokens_shaReverseBytes4, noFlatIfTokens_shaBeWordsToLEReversed8P1 n, shaOpc, noFlatIfTokens]

private theorem noFlatIfTokens_shaWExpandFromTo : ∀ t n, noFlatIfTokens (shaWExpandFromTo t n) = true
  | _, 0 => by simp [shaWExpandFromTo, noFlatIfTokens]
  | t, n + 1 => by
      simp [shaWExpandFromTo, noFlatIfTokens_append, noFlatIfTokens_shaPick, noFlatIfTokens_shaAddN,
        noFlatIfTokens_shaSmallSigma0, noFlatIfTokens_shaSmallSigma1,
        noFlatIfTokens_shaWExpandFromTo (t + 1) n, noFlatIfTokens]

private theorem noFlatIfTokens_shaEmitRound (t : Nat) : noFlatIfTokens (shaEmitRound t) = true := by
  unfold shaEmitRound
  simp [noFlatIfTokens_append, noFlatIfTokens_shaPick, noFlatIfTokens_shaRoll, noFlatIfTokens_shaAddN,
    noFlatIfTokens_shaBigSigma0, noFlatIfTokens_shaBigSigma1, noFlatIfTokens_shaCh, noFlatIfTokens_shaMaj,
    noFlatIfTokens_shaAdd32, shaPushU32LE, shaOpc, noFlatIfTokens]

private theorem noFlatIfTokens_shaRoundsFromTo : ∀ t n, noFlatIfTokens (shaRoundsFromTo t n) = true
  | _, 0 => by simp [shaRoundsFromTo, noFlatIfTokens]
  | t, n + 1 => by
      simp [shaRoundsFromTo, noFlatIfTokens_append, noFlatIfTokens_shaEmitRound,
        noFlatIfTokens_shaRoundsFromTo (t + 1) n]

private theorem noFlatIfTokens_shaFinalPack : ∀ n, noFlatIfTokens (shaFinalPack n) = true
  | 0 => by simp [shaFinalPack, noFlatIfTokens]
  | n + 1 => by
      simp [shaFinalPack, noFlatIfTokens_append, noFlatIfTokens_shaReverseBytes4,
        noFlatIfTokens_shaFinalPack n, shaOpc, noFlatIfTokens]

private theorem noFlatIfTokens_shaDropN : ∀ n, noFlatIfTokens (shaDropN n) = true
  | 0 => by simp [shaDropN, noFlatIfTokens]
  | n + 1 => by
      simp [shaDropN, noFlatIfTokens_shaDropN n, noFlatIfTokens]

theorem noFlatIfTokens_shaCompressOpsGen (g : Bool) : noFlatIfTokens (shaCompressOpsGen g) = true := by
  unfold shaCompressOpsGen shaBeWordsToLE shaBeWordsToLEReversed8 shaFinalAddSeq
  dsimp only
  cases g <;>
    simp [noFlatIfTokens_append, noFlatIfTokens_shaSplit4N, noFlatIfTokens_shaBeWordsToLEAux1,
      noFlatIfTokens_shaBeWordsToLEAux2, noFlatIfTokens_shaBeWordsToLEReversed8P1,
      noFlatIfTokens_shaWExpandFromTo, noFlatIfTokens_shaRoundsFromTo, noFlatIfTokens_shaFinalPack,
      noFlatIfTokens_shaDropN, noFlatIfTokens_shaRoll, noFlatIfTokens_shaAdd32, noFlatIfTokens_shaReverseBytes4,
      shaPushI, shaOpc, noFlatIfTokens]

theorem noFlatIfTokens_shaCompressOps : noFlatIfTokens shaCompressOps = true :=
  noFlatIfTokens_shaCompressOpsGen false

theorem noFlatIfTokens_shaEmitCompress : noFlatIfTokens shaEmitCompress = true :=
  noFlatIfTokens_shaCompressOpsGen true

/-! ## Structured `shaEmitFinalize` (`shaEmitFinalizeStructured`) -/

/-- F-0389 alignment guard in `shaEmitFinalize`: verifies
`msgBitLen - 8 * len(remaining) >= 0` and `(msgBitLen - 8 * len(remaining)) % 512 == 0`. -/
def shaFinAlignGuard : List StackOp :=
  [ .dup
  , .push (.bytes (ByteArray.mk #[0x00]))
  , shaOpc "OP_CAT"
  , shaOpc "OP_BIN2NUM"
  , .pickStruct 2
  , shaOpc "OP_SIZE"
  , shaOpc "OP_NIP"
  , shaPushI 8
  , shaOpc "OP_MUL"
  , shaOpc "OP_SUB"
  , .dup
  , shaPushI 0
  , shaOpc "OP_GREATERTHANOREQUAL"
  , shaOpc "OP_VERIFY"
  , shaPushI 512
  , shaOpc "OP_MOD"
  , shaOpc "OP_NOT"
  , shaOpc "OP_VERIFY" ]

/-- Prefix of `shaEmitFinalize` before `OP_IF`. -/
def shaFinPrefix : List StackOp :=
  [ shaPushI 9, shaOpc "OP_NUM2BIN"
  , shaPushI 8, shaOpc "OP_SPLIT"
  , .push (.bytes (ByteArray.mk #[0x00])), shaOpc "OP_EQUALVERIFY" ]
  ++ shaFinAlignGuard
  ++ [ shaPushI 4, shaOpc "OP_SPLIT" ]
  ++ shaReverseBytes4
  ++ [.swap]
  ++ shaReverseBytes4
  ++ [ shaOpc "OP_CAT", shaOpc "OP_TOALTSTACK" ]
  ++ [ .swap, shaOpc "OP_SIZE", shaPushI 32, shaOpc "OP_EQUALVERIFY", .swap ]
  ++ [ .push (.bytes (ByteArray.mk #[0x80])), shaOpc "OP_CAT" ]
  ++ [ shaOpc "OP_SIZE" ]
  ++ [ .dup, shaPushI 57, shaOpc "OP_LESSTHAN" ]

/-- 1-block `OP_IF` branch of `shaEmitFinalize`. -/
def shaFinThen : List StackOp :=
  [ shaPushI 56, .swap, shaOpc "OP_SUB"
  , shaPushI 0, .swap, shaOpc "OP_NUM2BIN"
  , shaOpc "OP_CAT"
  , shaOpc "OP_FROMALTSTACK", shaOpc "OP_CAT" ]
  ++ shaCompressOps

/-- 2-block `OP_ELSE` branch of `shaEmitFinalize`. -/
def shaFinElse : List StackOp :=
  [ shaPushI 120, .swap, shaOpc "OP_SUB"
  , shaPushI 0, .swap, shaOpc "OP_NUM2BIN"
  , shaOpc "OP_CAT"
  , shaOpc "OP_FROMALTSTACK", shaOpc "OP_CAT"
  , shaPushI 64, shaOpc "OP_SPLIT", shaOpc "OP_TOALTSTACK" ]
  ++ shaCompressOps
  ++ [ shaOpc "OP_FROMALTSTACK" ]
  ++ shaCompressOps

/-- Structured form of `shaEmitFinalize` produced by `structureFlatIfs`. -/
def shaEmitFinalizeStructured : List StackOp :=
  shaFinPrefix ++ [.ifOp shaFinThen (some shaFinElse)]

theorem shaEmitFinalize_eq_structured :
    shaEmitFinalize = shaEmitFinalizeStructured := by
  simp [shaEmitFinalize, shaEmitFinalizeStructured, shaFinPrefix, shaFinAlignGuard,
    shaFinThen, shaFinElse, shaOpc, List.append_assoc]

theorem noFlatIfTokens_shaFinAlignGuard : noFlatIfTokens shaFinAlignGuard = true := by
  simp [shaFinAlignGuard, shaPushI, shaOpc, noFlatIfTokens]

theorem noFlatIfTokens_shaFinPrefix : noFlatIfTokens shaFinPrefix = true := by
  simp [shaFinPrefix, noFlatIfTokens_append, noFlatIfTokens_shaFinAlignGuard,
    noFlatIfTokens_shaReverseBytes4, shaPushI, shaOpc, noFlatIfTokens]

theorem noFlatIfTokens_shaFinThen : noFlatIfTokens shaFinThen = true := by
  simp [shaFinThen, noFlatIfTokens_shaCompressOps, shaPushI, shaOpc, noFlatIfTokens]

theorem noFlatIfTokens_shaFinElse : noFlatIfTokens shaFinElse = true := by
  simp [shaFinElse, noFlatIfTokens_append, noFlatIfTokens_shaCompressOps, shaPushI, shaOpc, noFlatIfTokens]

theorem noFlatIfTokens_shaEmitFinalize : noFlatIfTokens shaEmitFinalize = true := by
  rw [shaEmitFinalize_eq_structured]
  simp [shaEmitFinalizeStructured, noFlatIfTokens_append, noFlatIfTokens_shaFinPrefix,
    noFlatIfTokens_shaFinThen, noFlatIfTokens_shaFinElse, noFlatIfTokens]

/-! ## Operational simulation of `shaEmitFinalizeStructured` -/

private theorem u32_byte_toNat_sha (w s : UInt32) (hs : s.toNat < 32) :
    ((w >>> s) &&& 0xff).toUInt8.toNat = (w.toNat / 2 ^ s.toNat) % 256 := by
  have h0 : ∀ x : UInt32, (x &&& 0xff).toUInt8.toNat = x.toNat % 256 := by
    intro x
    simp only [UInt32.toUInt8, UInt8.toNat, UInt32.toNat_and, UInt8.ofNat, BitVec.toNat_ofNat]
    have hff : (0xff : UInt32).toNat = 2 ^ 8 - 1 := rfl
    rw [hff, Nat.and_two_pow_sub_one_eq_mod, Nat.mod_mod]
  rw [h0, UInt32.toNat_shiftRight, Nat.mod_eq_of_lt hs, Nat.shiftRight_eq_div_pow]

private theorem decodeMinimalLE_u64LE_zero (n : Nat) (hn : n < 2 ^ 64) :
    decodeMinimalLE
      (u32ToLE (UInt32.ofNat n) ++ u32ToLE (UInt32.ofNat (n / 2 ^ 32)) ++ ByteArray.mk #[0x00]) =
      Int.ofNat n := by
  let w0 : UInt32 := UInt32.ofNat n
  let w1 : UInt32 := UInt32.ofNat (n / 2 ^ 32)
  change decodeMinimalLE (u32ToLE w0 ++ u32ToLE w1 ++ ByteArray.mk #[0x00]) = Int.ofNat n
  unfold u32ToLE
  rw [byteArray_cat_bytes, byteArray_cat_bytes]
  simp only [decodeMinimalLE, ba_toList_mk, List.cons_append, List.nil_append,
    List.reverse_cons, List.reverse_nil]
  change Int.ofNat (decodeMagnitudeLE
    [ (w0 &&& 0xff).toUInt8
    , ((w0 >>> 8) &&& 0xff).toUInt8
    , ((w0 >>> 16) &&& 0xff).toUInt8
    , ((w0 >>> 24) &&& 0xff).toUInt8
    , (w1 &&& 0xff).toUInt8
    , ((w1 >>> 8) &&& 0xff).toUInt8
    , ((w1 >>> 16) &&& 0xff).toUInt8
    , ((w1 >>> 24) &&& 0xff).toUInt8
    , 0 ]) = Int.ofNat n
  congr 1
  simp only [decodeMagnitudeLE]
  have hw0 : w0.toNat = n % 2 ^ 32 := by
    simp [w0]
  have hw1 : w1.toNat = n / 2 ^ 32 := by
    simp only [w1]
    exact Nat.mod_eq_of_lt (by omega)
  have h00 : (w0 &&& 0xff).toUInt8.toNat = w0.toNat % 256 := by
    simpa using u32_byte_toNat_sha w0 0 (by decide)
  have h01 : ((w0 >>> 8) &&& 0xff).toUInt8.toNat = (w0.toNat / 256) % 256 := by
    simpa using u32_byte_toNat_sha w0 8 (by decide)
  have h02 : ((w0 >>> 16) &&& 0xff).toUInt8.toNat = (w0.toNat / 65536) % 256 := by
    simpa using u32_byte_toNat_sha w0 16 (by decide)
  have h03 : ((w0 >>> 24) &&& 0xff).toUInt8.toNat = (w0.toNat / 16777216) % 256 := by
    simpa using u32_byte_toNat_sha w0 24 (by decide)
  have h10 : (w1 &&& 0xff).toUInt8.toNat = w1.toNat % 256 := by
    simpa using u32_byte_toNat_sha w1 0 (by decide)
  have h11 : ((w1 >>> 8) &&& 0xff).toUInt8.toNat = (w1.toNat / 256) % 256 := by
    simpa using u32_byte_toNat_sha w1 8 (by decide)
  have h12 : ((w1 >>> 16) &&& 0xff).toUInt8.toNat = (w1.toNat / 65536) % 256 := by
    simpa using u32_byte_toNat_sha w1 16 (by decide)
  have h13 : ((w1 >>> 24) &&& 0xff).toUInt8.toNat = (w1.toNat / 16777216) % 256 := by
    simpa using u32_byte_toNat_sha w1 24 (by decide)
  rw [h00, h01, h02, h03, h10, h11, h12, h13]
  have h0z : (0 : UInt8).toNat = 0 := rfl
  rw [h0z]
  have hw0Lt : w0.toNat < 2 ^ 32 := w0.toBitVec.isLt
  have hw1Lt : w1.toNat < 2 ^ 32 := w1.toBitVec.isLt
  have hHi : w1.toNat % 256 + 256 * ((w1.toNat / 256) % 256 +
      256 * ((w1.toNat / 65536) % 256 + 256 * ((w1.toNat / 16777216) % 256 + 256 * (0 + 256 * 0)))) =
      w1.toNat := by omega
  have hLo : w0.toNat % 256 + 256 * ((w0.toNat / 256) % 256 +
      256 * ((w0.toNat / 65536) % 256 + 256 * ((w0.toNat / 16777216) % 256 + 256 * w1.toNat))) =
      w0.toNat + 4294967296 * w1.toNat := by omega
  rw [hHi, hLo, hw0, hw1]
  omega

private theorem runOps_shaFinAlignGuard_valid (s : StackState) (rem : ByteArray) (bits : Int)
    (rest : List Value)
    (hBitsLo : 0 ≤ bits) (hBitsHi : bits < 2 ^ 64)
    (hAlign : Int.ofNat (8 * rem.size) ≤ bits ∧ (bits - Int.ofNat (8 * rem.size)) % 512 = 0)
    (hStk : s.stack =
      .vBytes (u32ToLE (UInt32.ofNat bits.toNat) ++ u32ToLE (UInt32.ofNat (bits.toNat / 2 ^ 32))) ::
      .vBytes rem :: rest) :
    runOps shaFinAlignGuard s = .ok s := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  have hBitsEq : Int.ofNat bits.toNat = bits := by rw [Int.ofNat_eq_natCast]; omega
  have hDec : decodeMinimalLE
      (u32ToLE (UInt32.ofNat bits.toNat) ++ u32ToLE (UInt32.ofNat (bits.toNat / 2 ^ 32)) ++
        ByteArray.mk #[0x00]) = bits := by
    rw [decodeMinimalLE_u64LE_zero bits.toNat (by omega), hBitsEq]
  have hMulEq : (rem.size : Int) * 8 = Int.ofNat (8 * rem.size) := by
    rw [Int.ofNat_eq_natCast, Int.natCast_mul]; omega
  have hDiffNonNeg : 0 ≤ bits - Int.ofNat (8 * rem.size) := by omega
  have hDiffGte : decide (bits - Int.ofNat (8 * rem.size) ≥ 0) = true := by
    simp only [decide_eq_true_eq]; omega
  have hTmod : Int.tmod (bits - Int.ofNat (8 * rem.size)) 512 = 0 := by
    rw [Int.tmod_eq_emod_of_nonneg hDiffNonNeg]
    exact hAlign.2
  have hPick : applyPickStruct
      { stack := .vBigint bits ::
          .vBytes (u32ToLE (UInt32.ofNat bits.toNat) ++ u32ToLE (UInt32.ofNat (bits.toNat / 2 ^ 32))) ::
          .vBytes rem :: rest,
        altstack := alt, outputs := o, props := p, preimage := pre } 2 =
      .ok { stack := .vBytes rem :: .vBigint bits ::
              .vBytes (u32ToLE (UInt32.ofNat bits.toNat) ++ u32ToLE (UInt32.ofNat (bits.toNat / 2 ^ 32))) ::
              .vBytes rem :: rest,
            altstack := alt, outputs := o, props := p, preimage := pre } := by
    unfold applyPickStruct; simp [StackState.push]
  simp only [shaFinAlignGuard, shaPushI, shaOpc, runOps, stepNonIf, runOpcode, applyDup, applyNip,
    liftBytesBin, liftIntBinNum, popN, StackState.pop?, StackState.push,
    asBytesNum?, asBytes?, asNum?, asInt?, asBool?, hDec, hPick, hMulEq, hDiffGte, hTmod]
  rfl

private theorem runOps_shaFinAlignGuard_abort (s : StackState) (rem : ByteArray) (bits : Int)
    (rest : List Value)
    (hBitsLo : 0 ≤ bits) (hBitsHi : bits < 2 ^ 64)
    (hBadAlign : ¬ (Int.ofNat (8 * rem.size) ≤ bits ∧ (bits - Int.ofNat (8 * rem.size)) % 512 = 0))
    (hStk : s.stack =
      .vBytes (u32ToLE (UInt32.ofNat bits.toNat) ++ u32ToLE (UInt32.ofNat (bits.toNat / 2 ^ 32))) ::
      .vBytes rem :: rest) :
    runOps shaFinAlignGuard s = .error .assertFailed := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  have hBitsEq : Int.ofNat bits.toNat = bits := by rw [Int.ofNat_eq_natCast]; omega
  have hDec : decodeMinimalLE
      (u32ToLE (UInt32.ofNat bits.toNat) ++ u32ToLE (UInt32.ofNat (bits.toNat / 2 ^ 32)) ++
        ByteArray.mk #[0x00]) = bits := by
    rw [decodeMinimalLE_u64LE_zero bits.toNat (by omega), hBitsEq]
  have hMulEq : (rem.size : Int) * 8 = Int.ofNat (8 * rem.size) := by
    rw [Int.ofNat_eq_natCast, Int.natCast_mul]; omega
  have hPick : applyPickStruct
      { stack := .vBigint bits ::
          .vBytes (u32ToLE (UInt32.ofNat bits.toNat) ++ u32ToLE (UInt32.ofNat (bits.toNat / 2 ^ 32))) ::
          .vBytes rem :: rest,
        altstack := alt, outputs := o, props := p, preimage := pre } 2 =
      .ok { stack := .vBytes rem :: .vBigint bits ::
              .vBytes (u32ToLE (UInt32.ofNat bits.toNat) ++ u32ToLE (UInt32.ofNat (bits.toNat / 2 ^ 32))) ::
              .vBytes rem :: rest,
            altstack := alt, outputs := o, props := p, preimage := pre } := by
    unfold applyPickStruct; simp [StackState.push]
  by_cases hGe : Int.ofNat (8 * rem.size) ≤ bits
  · have hDiffNonNeg : 0 ≤ bits - Int.ofNat (8 * rem.size) := by omega
    have hDiffGte : decide (bits - Int.ofNat (8 * rem.size) ≥ 0) = true := by
      simp only [decide_eq_true_eq]; omega
    have hModNe : (bits - Int.ofNat (8 * rem.size)) % 512 ≠ 0 := fun h => hBadAlign ⟨hGe, h⟩
    have hTmodNe : Int.tmod (bits - Int.ofNat (8 * rem.size)) 512 ≠ 0 := by
      rw [Int.tmod_eq_emod_of_nonneg hDiffNonNeg]; exact hModNe
    have hDecT : decide (Int.tmod (bits - Int.ofNat (8 * rem.size)) 512 ≠ 0) = true :=
      decide_eq_true hTmodNe
    have h512 : ((512 : Int) == 0) = false := by decide
    simp only [shaFinAlignGuard, shaPushI, shaOpc, runOps, stepNonIf, runOpcode, applyDup, applyNip,
      liftBytesBin, liftIntBinNum, popN, StackState.pop?, StackState.push,
      asBytesNum?, asBytes?, asNum?, asInt?, asBool?, hDec, hPick, hMulEq, hDiffGte, h512,
      Bool.false_eq_true, ↓reduceIte, hDecT, Bool.not_true]
  · have hDiffGte : decide (bits - Int.ofNat (8 * rem.size) ≥ 0) = false := by
      simp only [decide_eq_false_iff_not]; omega
    simp only [shaFinAlignGuard, shaPushI, shaOpc, runOps, stepNonIf, runOpcode, applyDup, applyNip,
      liftBytesBin, liftIntBinNum, popN, StackState.pop?, StackState.push,
      asBytesNum?, asBytes?, asNum?, asInt?, asBool?, hDec, hPick, hMulEq, hDiffGte]

private theorem runOps_shaFinPrefix_valid (s : StackState) (state rem : ByteArray) (bits : Int)
    (rest : List Value)
    (hSt : state.size = 32) (hBitsLo : 0 ≤ bits) (hBitsHi : bits < 2 ^ 64)
    (hAlign : Int.ofNat (8 * rem.size) ≤ bits ∧ (bits - Int.ofNat (8 * rem.size)) % 512 = 0)
    (hStk : s.stack = .vBigint bits :: .vBytes rem :: .vBytes state :: rest) :
    let withMarker := rem ++ ByteArray.mk #[0x80]
    runOps shaFinPrefix s =
      .ok { s with
            stack := .vBool (decide (Int.ofNat withMarker.size < 57)) ::
                     .vBigint (Int.ofNat withMarker.size) ::
                     .vBytes withMarker :: .vBytes state :: rest
            altstack := .vBytes (u64ToBE bits.toNat) :: s.altstack } := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  have hBitsEq : bits = Int.ofNat bits.toNat := by rw [Int.ofNat_eq_natCast]; omega
  have hBitsNatLt : bits.toNat < 2 ^ 64 := by omega
  unfold shaFinPrefix
  repeat rw [runOps_append]
  -- Step 1a: push 9, NUM2BIN, push 8, SPLIT, push #[0x00], EQUALVERIFY
  have hS1a :
      runOps [ shaPushI 9, shaOpc "OP_NUM2BIN"
             , shaPushI 8, shaOpc "OP_SPLIT"
             , .push (.bytes (ByteArray.mk #[0x00])), shaOpc "OP_EQUALVERIFY" ]
        { stack := .vBigint bits :: .vBytes rem :: .vBytes state :: rest,
          altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes (u32ToLE (UInt32.ofNat bits.toNat) ++
                              u32ToLE (UInt32.ofNat (bits.toNat / 2 ^ 32))) ::
                     .vBytes rem :: .vBytes state :: rest,
            altstack := alt, outputs := o, props := p, preimage := pre } := by
    rw [hBitsEq]
    have h9NotNeg : ¬ ((9 : Int) < 0) := by decide
    have h9ToNat : (9 : Int).toNat = 9 := rfl
    have h8NotNeg : ¬ ((8 : Int) < 0) := by decide
    have h8ToNat : (8 : Int).toNat = 8 := rfl
    have hEnc9 := num2binEncode?_9_u64 bits.toNat hBitsNatLt
    let lo := u32ToLE (UInt32.ofNat bits.toNat)
    let hi := u32ToLE (UInt32.ofNat (bits.toNat / 2 ^ 32))
    have hSz9 : (lo ++ hi ++ ByteArray.mk #[0x00]).size = 9 := by
      simp [ByteArray.size_append, lo, hi, u32ToLE_size, ba_size_mk]
    have hSz8 : (lo ++ hi).size = 8 := by simp [ByteArray.size_append, lo, hi, u32ToLE_size]
    have hExt8L : (lo ++ hi ++ ByteArray.mk #[0x00]).extract 0 8 = lo ++ hi := by
      simpa [hSz8] using byteArray_append_extract_left (lo ++ hi) (ByteArray.mk #[0x00])
    have hExt8R : (lo ++ hi ++ ByteArray.mk #[0x00]).extract 8 9 = ByteArray.mk #[0x00] := by
      simpa [hSz8, hSz9] using byteArray_append_extract_right (lo ++ hi) (ByteArray.mk #[0x00])
    dsimp only [lo, hi] at hSz9 hSz8 hExt8L hExt8R
    simp only [shaPushI, shaOpc, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
      asNum?, asInt?, asBytesNum?, asBytes?, asNonNegativeNatNum?,
      h9NotNeg, h8NotNeg, ↓reduceIte, h9ToNat, h8ToNat, hEnc9,
      hSz9, show ¬ (8 > 9) by omega, hExt8L, hExt8R, decide_true]
    rfl
  rw [hS1a]; simp only []
  -- Step 1b: F-0389 alignment guard
  rw [runOps_shaFinAlignGuard_valid _ rem bits (.vBytes state :: rest) hBitsLo hBitsHi hAlign rfl]
  simp only []
  -- Step 1c: push 4, OP_SPLIT
  have hS1c :
      runOps [ shaPushI 4, shaOpc "OP_SPLIT" ]
        { stack := .vBytes (u32ToLE (UInt32.ofNat bits.toNat) ++
                            u32ToLE (UInt32.ofNat (bits.toNat / 2 ^ 32))) ::
                   .vBytes rem :: .vBytes state :: rest,
          altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes (u32ToLE (UInt32.ofNat (bits.toNat / 2 ^ 32))) ::
                     .vBytes (u32ToLE (UInt32.ofNat bits.toNat)) ::
                     .vBytes rem :: .vBytes state :: rest,
            altstack := alt, outputs := o, props := p, preimage := pre } := by
    have h4NotNeg : ¬ ((4 : Int) < 0) := by decide
    have h4ToNat : (4 : Int).toNat = 4 := rfl
    let lo := u32ToLE (UInt32.ofNat bits.toNat)
    let hi := u32ToLE (UInt32.ofNat (bits.toNat / 2 ^ 32))
    have hSz8 : (lo ++ hi).size = 8 := by simp [ByteArray.size_append, lo, hi, u32ToLE_size]
    have hExt4L : (lo ++ hi).extract 0 4 = lo := by
      simpa [u32ToLE_size] using byteArray_append_extract_left lo hi
    have hExt4R : (lo ++ hi).extract 4 8 = hi := by
      simpa [u32ToLE_size, hSz8] using byteArray_append_extract_right lo hi
    dsimp only [lo, hi] at hSz8 hExt4L hExt4R
    simp only [shaPushI, shaOpc, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
      asNum?, asInt?, asBytesNum?, asBytes?, asNonNegativeNatNum?,
      h4NotNeg, ↓reduceIte, h4ToNat, hSz8, show ¬ (4 > 8) by omega, hExt4L, hExt4R]
  rw [hS1c]; simp only []
  -- reverseBytes4, swap, reverseBytes4, CAT, TOALT
  rw [shaReverseBytes4_eq_b3, runOps_reverseBytes4_le2be _ (UInt32.ofNat (bits.toNat / 2 ^ 32))
        (.vBytes (u32ToLE (UInt32.ofNat bits.toNat)) :: .vBytes rem :: .vBytes state :: rest) rfl]
  simp only []
  rw [runOps_swap_1 _ _ _ (.vBytes rem :: .vBytes state :: rest) rfl]; simp only []
  rw [runOps_reverseBytes4_le2be _ (UInt32.ofNat bits.toNat)
        (.vBytes (u32ToBE (UInt32.ofNat (bits.toNat / 2 ^ 32))) :: .vBytes rem :: .vBytes state :: rest) rfl]
  simp only []
  have hCatAlt : runOps [shaOpc "OP_CAT", shaOpc "OP_TOALTSTACK"]
      { stack := .vBytes (u32ToBE (UInt32.ofNat bits.toNat)) ::
                 .vBytes (u32ToBE (UInt32.ofNat (bits.toNat / 2 ^ 32))) :: .vBytes rem :: .vBytes state :: rest,
        altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes rem :: .vBytes state :: rest,
            altstack := .vBytes (u64ToBE bits.toNat) :: alt,
            outputs := o, props := p, preimage := pre } := by
    simp [shaOpc, runOps, stepNonIf, runOpcode, liftBytesBin, popN, StackState.pop?, StackState.push,
      asBytesNum?, asBytes?, u64ToBE]
  rw [hCatAlt]; simp only []
  -- Check state.size == 32
  have hStCheck : runOps [.swap, shaOpc "OP_SIZE", shaPushI 32, shaOpc "OP_EQUALVERIFY", .swap]
      { stack := .vBytes rem :: .vBytes state :: rest,
        altstack := .vBytes (u64ToBE bits.toNat) :: alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes rem :: .vBytes state :: rest,
            altstack := .vBytes (u64ToBE bits.toNat) :: alt, outputs := o, props := p, preimage := pre } := by
    simp [shaOpc, shaPushI, runOps, stepNonIf, runOpcode, applySwap, popN, StackState.pop?, StackState.push,
      asBytesNum?, asBytes?, asInt?, hSt]
  rw [hStCheck]; simp only []
  -- Pad with 0x80, OP_SIZE, dup, push 57, OP_LESSTHAN
  simp [shaOpc, shaPushI, runOps, stepNonIf, runOpcode, applyDup, liftBytesBin, liftIntBinNum, popN,
    StackState.pop?, StackState.push, asBytesNum?, asBytes?, asNum?, asInt?]

theorem runOps_shaEmitFinalizeStructured_valid (s : StackState)
    (state rem : ByteArray) (bits : Int) (rest : List Value)
    (hSt : state.size = 32) (hRem : rem.size ≤ 119) (hBitsLo : 0 ≤ bits) (hBitsHi : bits < 2 ^ 64)
    (hAlign : Int.ofNat (8 * rem.size) ≤ bits ∧ (bits - Int.ofNat (8 * rem.size)) % 512 = 0)
    (hStk : s.stack = .vBigint bits :: .vBytes rem :: .vBytes state :: rest) :
    runOps shaEmitFinalizeStructured s =
      .ok { s with stack := .vBytes (ANF.Eval.Crypto.sha256Finalize state rem bits) :: rest } := by
  unfold shaEmitFinalizeStructured
  rw [runOps_append]
  rw [runOps_shaFinPrefix_valid s state rem bits rest hSt hBitsLo hBitsHi hAlign hStk]
  simp only []
  let withMarker := rem ++ ByteArray.mk #[0x80]
  have hWmSize : withMarker.size = rem.size + 1 := by
    simp [withMarker, ByteArray.size_append, ba_size_mk]
  have hBitLenSize : (u64ToBE bits.toNat).size = 8 := by
    simp [u64ToBE, ByteArray.size_append, u32ToBE_size]
  -- Evaluate .ifOp shaFinThen (some shaFinElse)
  by_cases hLt57 : withMarker.size < 57
  · have hCond : decide (Int.ofNat withMarker.size < 57) = true := by simp; omega
    rw [hCond]
    rw [runOps_ifOp_true shaFinThen shaFinElse _ _ rfl]
    unfold shaFinThen
    rw [runOps_append]
    let padZeros := ByteArray.mk (Array.replicate (56 - withMarker.size) (0 : UInt8))
    have hPadStep :
        runOps [ shaPushI 56, .swap, shaOpc "OP_SUB"
               , shaPushI 0, .swap, shaOpc "OP_NUM2BIN"
               , shaOpc "OP_CAT"
               , shaOpc "OP_FROMALTSTACK", shaOpc "OP_CAT" ]
          { s with
            stack := .vBigint (Int.ofNat withMarker.size) :: .vBytes withMarker :: .vBytes state :: rest
            altstack := .vBytes (u64ToBE bits.toNat) :: s.altstack } =
        .ok { s with
              stack := .vBytes (withMarker ++ padZeros ++ u64ToBE bits.toNat) :: .vBytes state :: rest } := by
      simp only [shaPushI, shaOpc, runOps, stepNonIf, runOpcode, applySwap, liftIntBinNum, liftBytesBin, popN,
        StackState.pop?, StackState.push, asNum?, asInt?, asBytes?, asBytesNum?]
      have hSub : (56 : Int) - Int.ofNat withMarker.size = Int.ofNat (56 - withMarker.size) := by
        rw [Int.ofNat_eq_natCast, Int.ofNat_eq_natCast]; omega
      rw [hSub]
      have hNotNeg : ¬ (Int.ofNat (56 - withMarker.size) < 0) := Int.not_lt.mpr (Int.natCast_nonneg _)
      have hToNatSub : (Int.ofNat (56 - withMarker.size)).toNat = 56 - withMarker.size := rfl
      simp only [hNotNeg, ↓reduceIte, hToNatSub, num2binEncode?_zero_eq]
      rfl
    rw [hPadStep]; simp only []
    have hBlkSize : (withMarker ++ padZeros ++ u64ToBE bits.toNat).size = 64 := by
      have hPadSz : padZeros.size = 56 - withMarker.size := Array.size_replicate
      simp only [ByteArray.size_append, hPadSz, hBitLenSize]
      omega
    unfold shaCompressOps
    rw [runOps_shaCompressOpsGen_valid false _ state (withMarker ++ padZeros ++ u64ToBE bits.toNat) rest hSt hBlkSize rfl]
    change Except.ok _ = Except.ok { s with stack := .vBytes (Crypto.HashBackend.Sha256.sha256Finalize state rem bits) :: rest }
    unfold Crypto.HashBackend.Sha256.sha256Finalize
    have hLt57' : (rem ++ ByteArray.mk #[0x80]).size < 57 := hLt57
    simp only [hLt57', ↓reduceIte, withMarker, padZeros]
  · have hCond : decide (Int.ofNat withMarker.size < 57) = false := by simp; omega
    rw [hCond]
    rw [runOps_ifOp_false shaFinThen shaFinElse _ _ rfl]
    unfold shaFinElse
    rw [runOps_append, runOps_append, runOps_append]
    let padZeros := ByteArray.mk (Array.replicate (120 - withMarker.size) (0 : UInt8))
    let twoBlocks := withMarker ++ padZeros ++ u64ToBE bits.toNat
    have hTwoSize : twoBlocks.size = 128 := by
      have hPadSz : padZeros.size = 120 - withMarker.size := Array.size_replicate
      simp only [twoBlocks, ByteArray.size_append, hPadSz, hBitLenSize, hWmSize]
      omega
    have hPadStep :
        runOps [ shaPushI 120, .swap, shaOpc "OP_SUB"
               , shaPushI 0, .swap, shaOpc "OP_NUM2BIN"
               , shaOpc "OP_CAT"
               , shaOpc "OP_FROMALTSTACK", shaOpc "OP_CAT"
               , shaPushI 64, shaOpc "OP_SPLIT", shaOpc "OP_TOALTSTACK" ]
          { s with
            stack := .vBigint (Int.ofNat withMarker.size) :: .vBytes withMarker :: .vBytes state :: rest
            altstack := .vBytes (u64ToBE bits.toNat) :: s.altstack } =
        .ok { s with
              stack := .vBytes (twoBlocks.extract 0 64) :: .vBytes state :: rest
              altstack := .vBytes (twoBlocks.extract 64 twoBlocks.size) :: s.altstack } := by
      simp only [shaPushI, shaOpc, runOps, stepNonIf, runOpcode, applySwap, liftIntBinNum, liftBytesBin, popN,
        StackState.pop?, StackState.push, asNum?, asInt?, asBytes?, asBytesNum?, asNonNegativeNatNum?]
      have hSub : (120 : Int) - Int.ofNat withMarker.size = Int.ofNat (120 - withMarker.size) := by
        rw [Int.ofNat_eq_natCast, Int.ofNat_eq_natCast]; omega
      rw [hSub]
      have hNotNeg : ¬ (Int.ofNat (120 - withMarker.size) < 0) := Int.not_lt.mpr (Int.natCast_nonneg _)
      have hToNatSub : (Int.ofNat (120 - withMarker.size)).toNat = 120 - withMarker.size := rfl
      have h64NN : ¬ ((64 : Int) < 0) := by decide
      have h64TN : (64 : Int).toNat = 64 := rfl
      have hTwoSize' : (withMarker ++ { data := Array.replicate (120 - withMarker.size) 0 } ++ u64ToBE bits.toNat).size = 128 := hTwoSize
      simp only [hNotNeg, ↓reduceIte, hToNatSub, num2binEncode?_zero_eq, h64NN, h64TN,
        hTwoSize', show ¬ (64 > 128) by omega, twoBlocks, padZeros]
    rw [hPadStep]; simp only []
    have hB1Size : (twoBlocks.extract 0 64).size = 64 := by
      rw [ba_size_extract _ _ _ (by omega) (by omega)]
    have hB2Size : (twoBlocks.extract 64 twoBlocks.size).size = 64 := by
      rw [ba_size_extract _ _ _ (Nat.le_refl _) (by omega), hTwoSize]
    unfold shaCompressOps
    rw [runOps_shaCompressOpsGen_valid false _ state (twoBlocks.extract 0 64) rest hSt hB1Size rfl]
    simp only []
    rw [runOps_fromAlt_1 _ _ _ rfl]; simp only []
    have hMidStSize : (Crypto.HashBackend.Sha256.sha256Compress state (twoBlocks.extract 0 64)).size = 32 := by
      unfold Crypto.HashBackend.Sha256.sha256Compress
      simp [ByteArray.size_append, u32ToBE_size]
    rw [runOps_shaCompressOpsGen_valid false _ _ (twoBlocks.extract 64 twoBlocks.size) rest hMidStSize hB2Size rfl]
    change Except.ok _ = Except.ok { s with stack := .vBytes (Crypto.HashBackend.Sha256.sha256Finalize state rem bits) :: rest }
    unfold Crypto.HashBackend.Sha256.sha256Finalize
    have hLt57' : ¬ ((rem ++ ByteArray.mk #[0x80]).size < 57) := hLt57
    simp only [hLt57', ↓reduceIte, withMarker, padZeros, twoBlocks]

theorem runOps_shaEmitFinalizeStructured_abort (s : StackState)
    (state rem : ByteArray) (bits : Int) (rest : List Value)
    (hBad : ¬ (state.size = 32 ∧ rem.size ≤ 119 ∧ 0 ≤ bits ∧ bits < 2 ^ 64 ∧
               Int.ofNat (8 * rem.size) ≤ bits ∧ (bits - Int.ofNat (8 * rem.size)) % 512 = 0))
    (hStk : s.stack = .vBigint bits :: .vBytes rem :: .vBytes state :: rest) :
    ∃ e, runOps shaEmitFinalizeStructured s = .error e := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  unfold shaEmitFinalizeStructured
  by_cases hBits : 0 ≤ bits ∧ bits < 2 ^ 64
  · by_cases hAlign : Int.ofNat (8 * rem.size) ≤ bits ∧ (bits - Int.ofNat (8 * rem.size)) % 512 = 0
    · by_cases hSt : state.size = 32
      · -- Must have rem.size > 119 → takes 2-block else branch → 120 - (rem.size + 1) < 0 → OP_NUM2BIN errors!
        have hRemGt : rem.size > 119 := by omega
        rw [runOps_append]
        rw [runOps_shaFinPrefix_valid _ state rem bits rest hSt hBits.1 hBits.2 hAlign rfl]
        simp only []
        let withMarker := rem ++ ByteArray.mk #[0x80]
        have hWmSize : withMarker.size = rem.size + 1 := by simp [withMarker, ByteArray.size_append, ba_size_mk]
        have hCond : decide (Int.ofNat withMarker.size < 57) = false := by simp; omega
        rw [hCond]
        rw [runOps_ifOp_false shaFinThen shaFinElse _ _ rfl]
        unfold shaFinElse
        rw [runOps_append, runOps_append, runOps_append]
        have hFail :
            runOps [ shaPushI 120, .swap, shaOpc "OP_SUB"
                   , shaPushI 0, .swap, shaOpc "OP_NUM2BIN"
                   , shaOpc "OP_CAT"
                   , shaOpc "OP_FROMALTSTACK", shaOpc "OP_CAT"
                   , shaPushI 64, shaOpc "OP_SPLIT", shaOpc "OP_TOALTSTACK" ]
              { stack := .vBigint (Int.ofNat withMarker.size) :: .vBytes withMarker :: .vBytes state :: rest,
                altstack := .vBytes (u64ToBE bits.toNat) :: alt, outputs := o, props := p, preimage := pre } =
            .error (.typeError "OP_NUM2BIN expects non-negative size") := by
          simp only [shaPushI, shaOpc, runOps, stepNonIf, runOpcode, applySwap, liftIntBinNum, popN,
            StackState.pop?, StackState.push, asNum?, asInt?]
          have hNeg : (120 : Int) - (withMarker.size : Int) < 0 := by omega
          simp [hNeg]
        rw [hFail]
        exact ⟨_, rfl⟩
      · -- state.size ≠ 32: fails OP_EQUALVERIFY in shaFinPrefix
        rw [runOps_append]
        have hBitsEq : bits = Int.ofNat bits.toNat := by rw [Int.ofNat_eq_natCast]; omega
        have hBitsNatLt : bits.toNat < 2 ^ 64 := by omega
        have hFail : runOps shaFinPrefix
            { stack := .vBigint bits :: .vBytes rem :: .vBytes state :: rest,
              altstack := alt, outputs := o, props := p, preimage := pre } = .error .assertFailed := by
          unfold shaFinPrefix
          repeat rw [runOps_append]
          have hS1a :
              runOps [ shaPushI 9, shaOpc "OP_NUM2BIN", shaPushI 8, shaOpc "OP_SPLIT"
                     , .push (.bytes (ByteArray.mk #[0x00])), shaOpc "OP_EQUALVERIFY" ]
                { stack := .vBigint bits :: .vBytes rem :: .vBytes state :: rest,
                  altstack := alt, outputs := o, props := p, preimage := pre } =
              .ok { stack := .vBytes (u32ToLE (UInt32.ofNat bits.toNat) ++
                                      u32ToLE (UInt32.ofNat (bits.toNat / 2 ^ 32))) ::
                             .vBytes rem :: .vBytes state :: rest,
                    altstack := alt, outputs := o, props := p, preimage := pre } := by
            rw [hBitsEq]
            have h9NotNeg : ¬ ((9 : Int) < 0) := by decide
            have h9ToNat : (9 : Int).toNat = 9 := rfl
            have h8NotNeg : ¬ ((8 : Int) < 0) := by decide
            have h8ToNat : (8 : Int).toNat = 8 := rfl
            have hEnc9 := num2binEncode?_9_u64 bits.toNat hBitsNatLt
            let lo := u32ToLE (UInt32.ofNat bits.toNat)
            let hi := u32ToLE (UInt32.ofNat (bits.toNat / 2 ^ 32))
            have hSz9 : (lo ++ hi ++ ByteArray.mk #[0x00]).size = 9 := by
              simp [ByteArray.size_append, lo, hi, u32ToLE_size, ba_size_mk]
            have hSz8 : (lo ++ hi).size = 8 := by simp [ByteArray.size_append, lo, hi, u32ToLE_size]
            have hExt8L : (lo ++ hi ++ ByteArray.mk #[0x00]).extract 0 8 = lo ++ hi := by
              simpa [hSz8] using byteArray_append_extract_left (lo ++ hi) (ByteArray.mk #[0x00])
            have hExt8R : (lo ++ hi ++ ByteArray.mk #[0x00]).extract 8 9 = ByteArray.mk #[0x00] := by
              simpa [hSz8, hSz9] using byteArray_append_extract_right (lo ++ hi) (ByteArray.mk #[0x00])
            dsimp only [lo, hi] at hSz9 hSz8 hExt8L hExt8R
            simp only [shaPushI, shaOpc, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
              asNum?, asInt?, asBytesNum?, asBytes?, asNonNegativeNatNum?,
              h9NotNeg, h8NotNeg, ↓reduceIte, h9ToNat, h8ToNat, hEnc9,
              hSz9, show ¬ (8 > 9) by omega, hExt8L, hExt8R, decide_true]
            rfl
          rw [hS1a]; simp only []
          rw [runOps_shaFinAlignGuard_valid _ rem bits (.vBytes state :: rest) hBits.1 hBits.2 hAlign rfl]
          simp only []
          have hS1c :
              runOps [ shaPushI 4, shaOpc "OP_SPLIT" ]
                { stack := .vBytes (u32ToLE (UInt32.ofNat bits.toNat) ++
                                    u32ToLE (UInt32.ofNat (bits.toNat / 2 ^ 32))) ::
                           .vBytes rem :: .vBytes state :: rest,
                  altstack := alt, outputs := o, props := p, preimage := pre } =
              .ok { stack := .vBytes (u32ToLE (UInt32.ofNat (bits.toNat / 2 ^ 32))) ::
                             .vBytes (u32ToLE (UInt32.ofNat bits.toNat)) ::
                             .vBytes rem :: .vBytes state :: rest,
                    altstack := alt, outputs := o, props := p, preimage := pre } := by
            have h4NotNeg : ¬ ((4 : Int) < 0) := by decide
            have h4ToNat : (4 : Int).toNat = 4 := rfl
            let lo := u32ToLE (UInt32.ofNat bits.toNat)
            let hi := u32ToLE (UInt32.ofNat (bits.toNat / 2 ^ 32))
            have hSz8 : (lo ++ hi).size = 8 := by simp [ByteArray.size_append, lo, hi, u32ToLE_size]
            have hExt4L : (lo ++ hi).extract 0 4 = lo := by
              simpa [u32ToLE_size] using byteArray_append_extract_left lo hi
            have hExt4R : (lo ++ hi).extract 4 8 = hi := by
              simpa [u32ToLE_size, hSz8] using byteArray_append_extract_right lo hi
            dsimp only [lo, hi] at hSz8 hExt4L hExt4R
            simp only [shaPushI, shaOpc, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
              asNum?, asInt?, asBytesNum?, asBytes?, asNonNegativeNatNum?,
              h4NotNeg, ↓reduceIte, h4ToNat, hSz8, show ¬ (4 > 8) by omega, hExt4L, hExt4R]
          rw [hS1c]; simp only []
          rw [shaReverseBytes4_eq_b3, runOps_reverseBytes4_le2be _ (UInt32.ofNat (bits.toNat / 2 ^ 32)) _ rfl]
          simp only []
          rw [runOps_swap_1 _ _ _ (.vBytes rem :: .vBytes state :: rest) rfl]; simp only []
          rw [runOps_reverseBytes4_le2be _ (UInt32.ofNat bits.toNat) _ rfl]
          simp only []
          have hCatAlt : runOps [shaOpc "OP_CAT", shaOpc "OP_TOALTSTACK"]
              { stack := .vBytes (u32ToBE (UInt32.ofNat bits.toNat)) ::
                         .vBytes (u32ToBE (UInt32.ofNat (bits.toNat / 2 ^ 32))) :: .vBytes rem :: .vBytes state :: rest,
                altstack := alt, outputs := o, props := p, preimage := pre } =
              .ok { stack := .vBytes rem :: .vBytes state :: rest,
                    altstack := .vBytes (u64ToBE bits.toNat) :: alt,
                    outputs := o, props := p, preimage := pre } := by
            simp [shaOpc, runOps, stepNonIf, runOpcode, liftBytesBin, popN, StackState.pop?, StackState.push,
              asBytesNum?, asBytes?, u64ToBE]
          rw [hCatAlt]; simp only []
          have hStFail : runOps [.swap, shaOpc "OP_SIZE", shaPushI 32, shaOpc "OP_EQUALVERIFY", .swap]
              { stack := .vBytes rem :: .vBytes state :: rest,
                altstack := .vBytes (u64ToBE bits.toNat) :: alt, outputs := o, props := p, preimage := pre } =
              .error .assertFailed := by
            simp only [shaOpc, shaPushI, runOps, stepNonIf, runOpcode, applySwap, popN, StackState.pop?, StackState.push,
              asBytesNum?, asBytes?, asInt?]
            have hNe : ¬ ((state.size : Int) = 32) := by omega
            simp [hNe]
          rw [hStFail]
        rw [hFail]; exact ⟨.assertFailed, rfl⟩
    · -- F-0389: alignment fails inside shaFinAlignGuard
      rw [runOps_append]
      have hBitsEq : bits = Int.ofNat bits.toNat := by rw [Int.ofNat_eq_natCast]; omega
      have hBitsNatLt : bits.toNat < 2 ^ 64 := by omega
      have hFail : runOps shaFinPrefix
          { stack := .vBigint bits :: .vBytes rem :: .vBytes state :: rest,
            altstack := alt, outputs := o, props := p, preimage := pre } = .error .assertFailed := by
        unfold shaFinPrefix
        repeat rw [runOps_append]
        have hS1a :
            runOps [ shaPushI 9, shaOpc "OP_NUM2BIN", shaPushI 8, shaOpc "OP_SPLIT"
                   , .push (.bytes (ByteArray.mk #[0x00])), shaOpc "OP_EQUALVERIFY" ]
              { stack := .vBigint bits :: .vBytes rem :: .vBytes state :: rest,
                altstack := alt, outputs := o, props := p, preimage := pre } =
            .ok { stack := .vBytes (u32ToLE (UInt32.ofNat bits.toNat) ++
                                    u32ToLE (UInt32.ofNat (bits.toNat / 2 ^ 32))) ::
                           .vBytes rem :: .vBytes state :: rest,
                  altstack := alt, outputs := o, props := p, preimage := pre } := by
          rw [hBitsEq]
          have h9NotNeg : ¬ ((9 : Int) < 0) := by decide
          have h9ToNat : (9 : Int).toNat = 9 := rfl
          have h8NotNeg : ¬ ((8 : Int) < 0) := by decide
          have h8ToNat : (8 : Int).toNat = 8 := rfl
          have hEnc9 := num2binEncode?_9_u64 bits.toNat hBitsNatLt
          let lo := u32ToLE (UInt32.ofNat bits.toNat)
          let hi := u32ToLE (UInt32.ofNat (bits.toNat / 2 ^ 32))
          have hSz9 : (lo ++ hi ++ ByteArray.mk #[0x00]).size = 9 := by
            simp [ByteArray.size_append, lo, hi, u32ToLE_size, ba_size_mk]
          have hSz8 : (lo ++ hi).size = 8 := by simp [ByteArray.size_append, lo, hi, u32ToLE_size]
          have hExt8L : (lo ++ hi ++ ByteArray.mk #[0x00]).extract 0 8 = lo ++ hi := by
            simpa [hSz8] using byteArray_append_extract_left (lo ++ hi) (ByteArray.mk #[0x00])
          have hExt8R : (lo ++ hi ++ ByteArray.mk #[0x00]).extract 8 9 = ByteArray.mk #[0x00] := by
            simpa [hSz8, hSz9] using byteArray_append_extract_right (lo ++ hi) (ByteArray.mk #[0x00])
          dsimp only [lo, hi] at hSz9 hSz8 hExt8L hExt8R
          simp only [shaPushI, shaOpc, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
            asNum?, asInt?, asBytesNum?, asBytes?, asNonNegativeNatNum?,
            h9NotNeg, h8NotNeg, ↓reduceIte, h9ToNat, h8ToNat, hEnc9,
            hSz9, show ¬ (8 > 9) by omega, hExt8L, hExt8R, decide_true]
          rfl
        rw [hS1a]; simp only []
        rw [runOps_shaFinAlignGuard_abort _ rem bits (.vBytes state :: rest) hBits.1 hBits.2 hAlign rfl]
      rw [hFail]; exact ⟨.assertFailed, rfl⟩
  · -- ¬(0 ≤ bits ∧ bits < 2^64): fails in Step 1 of shaFinPrefix
    rw [runOps_append]
    have hFail : ∃ e, runOps shaFinPrefix
        { stack := .vBigint bits :: .vBytes rem :: .vBytes state :: rest,
          altstack := alt, outputs := o, props := p, preimage := pre } = .error e := by
      unfold shaFinPrefix
      repeat rw [runOps_append]
      have hStep1Fail : ∃ e,
          runOps [ shaPushI 9, shaOpc "OP_NUM2BIN", shaPushI 8, shaOpc "OP_SPLIT"
                 , .push (.bytes (ByteArray.mk #[0x00])), shaOpc "OP_EQUALVERIFY" ]
            { stack := .vBigint bits :: .vBytes rem :: .vBytes state :: rest,
              altstack := alt, outputs := o, props := p, preimage := pre } = .error e := by
        have h9NotNeg : ¬ ((9 : Int) < 0) := by decide
        have h9ToNat : (9 : Int).toNat = 9 := rfl
        have h8NotNeg : ¬ ((8 : Int) < 0) := by decide
        have h8ToNat : (8 : Int).toNat = 8 := rfl
        simp only [shaPushI, shaOpc, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
          asNum?, asInt?, asBytesNum?, asBytes?, asNonNegativeNatNum?,
          h9NotNeg, ↓reduceIte, h9ToNat]
        cases hEnc : num2binEncode? bits 9 with
        | none => exact ⟨_, rfl⟩
        | some bs =>
            simp only [h8NotNeg, ↓reduceIte, h8ToNat]
            by_cases hGt : 8 > bs.size
            · simp only [hGt, ↓reduceIte]; exact ⟨_, rfl⟩
            · simp only [hGt, ↓reduceIte]
              have hNe := num2binEncode?_9_outOfRange bits hBits bs hEnc
              have hListNe : ¬ ((bs.extract 8 bs.size).toList = (ByteArray.mk #[0x00]).toList) :=
                fun h => hNe (byteArray_eq_of_toList_eq h)
              simp [hListNe]
      obtain ⟨e, hE⟩ := hStep1Fail
      rw [hE]; exact ⟨e, rfl⟩
    obtain ⟨e, hE⟩ := hFail
    rw [hE]; exact ⟨e, rfl⟩

theorem runOps_shaEmitFinalizeStructured_sim (s : StackState)
    (state rem : ByteArray) (bits : Int) (rest : List Value)
    (hStk : s.stack = .vBigint bits :: .vBytes rem :: .vBytes state :: rest) :
    (∃ v, ANF.Eval.callBuiltin? "sha256Finalize" [.vBytes state, .vBytes rem, .vBigint bits] = .ok (some v) ∧
      runOps shaEmitFinalizeStructured s = .ok { s with stack := v :: rest } ∧
      (match v with | .vBytes _ => True | _ => False)) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "sha256Finalize" [.vBytes state, .vBytes rem, .vBigint bits] = .error e1 ∧
      runOps shaEmitFinalizeStructured s = .error e2) := by
  by_cases hOk : state.size = 32 ∧ rem.size ≤ 119 ∧ 0 ≤ bits ∧ bits < 2 ^ 64 ∧
                 Int.ofNat (8 * rem.size) ≤ bits ∧ (bits - Int.ofNat (8 * rem.size)) % 512 = 0
  · left
    refine ⟨.vBytes (ANF.Eval.Crypto.sha256Finalize state rem bits), ?_,
            runOps_shaEmitFinalizeStructured_valid s state rem bits rest
              hOk.1 hOk.2.1 hOk.2.2.1 hOk.2.2.2.1 ⟨hOk.2.2.2.2.1, hOk.2.2.2.2.2⟩ hStk,
            trivial⟩
    have hLt18 : bits < 18446744073709551616 := hOk.2.2.2.1
    have h8 : Int.ofNat (8 * rem.size) = 8 * (rem.size : Int) := by
      rw [Int.ofNat_eq_natCast, Int.natCast_mul]; rfl
    have hA1 : 8 * (rem.size : Int) ≤ bits := h8 ▸ hOk.2.2.2.2.1
    have hA2 : (bits - 8 * (rem.size : Int)) % 512 = 0 := h8 ▸ hOk.2.2.2.2.2
    simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, hOk.1, hOk.2.1, hOk.2.2.1, hLt18, hA1, hA2]
    rfl
  · right
    obtain ⟨e2, hErr⟩ := runOps_shaEmitFinalizeStructured_abort s state rem bits rest hOk hStk
    refine ⟨.assertFailed, e2, ?_, hErr⟩
    have h8 : Int.ofNat (8 * rem.size) = 8 * (rem.size : Int) := by
      rw [Int.ofNat_eq_natCast, Int.natCast_mul]; rfl
    have hBad' : ¬ (state.size = 32 ∧ rem.size ≤ 119 ∧ 0 ≤ bits ∧ bits < 18446744073709551616 ∧
                    8 * (rem.size : Int) ≤ bits ∧ (bits - 8 * (rem.size : Int)) % 512 = 0) := by
      rw [← h8]; exact hOk
    simp only [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?]
    by_cases h1 : state.size = 32
    · by_cases h2 : rem.size ≤ 119
      · by_cases h3 : 0 ≤ bits
        · by_cases h4 : bits < 18446744073709551616
          · by_cases h5 : 8 * (rem.size : Int) ≤ bits
            · have h6 : ¬ ((bits - 8 * (rem.size : Int)) % 512 = 0) :=
                fun h => hBad' ⟨h1, h2, h3, h4, h5, h⟩
              simp [h1, h2, h3, h4, h5, h6]
            · simp [h1, h2, h3, h4, h5]
          · simp [h1, h2, h3, h4]
        · simp [h1, h2, h3]
      · simp [h1, h2]
    · simp [h1]

theorem runOps_shaEmitFinalize_sim (s : StackState)
    (state rem : ByteArray) (bits : Int) (rest : List Value)
    (hStk : s.stack = .vBigint bits :: .vBytes rem :: .vBytes state :: rest) :
    (∃ v, ANF.Eval.callBuiltin? "sha256Finalize" [.vBytes state, .vBytes rem, .vBigint bits] = .ok (some v) ∧
      runOps shaEmitFinalize s = .ok { s with stack := v :: rest } ∧
      (match v with | .vBytes _ => True | _ => False)) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "sha256Finalize" [.vBytes state, .vBytes rem, .vBigint bits] = .error e1 ∧
      runOps shaEmitFinalize s = .error e2) := by
  rw [shaEmitFinalize_eq_structured]
  exact runOps_shaEmitFinalizeStructured_sim s state rem bits rest hStk

end Sha256Proof
end CompSim
end RunarVerification.Stack
