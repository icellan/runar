import RunarVerification.Stack.Wots
import RunarVerification.Stack.Lower
import RunarVerification.Stack.CompSim.TrackerSim
import RunarVerification.Crypto.WotsPlusSpec

/-!
# Compositional Simulation — Legacy WOTS+ Verifier (`WotsProof`)

Zero-axiom, zero-`sorry`, zero-`native_decide` proof that
`RunarVerification.Stack.Wots.wotsBodyOps` simulates the concrete
`ANF.Eval.Crypto.verifyWOTS` definition (including all R-135 length checks
on both valid and aborting paths, preserving arbitrary `tail`, `altstack`,
`outputs`, `props`, and `preimage`) and agrees with `Crypto.Spec.verifyWOTS`
on all well-formed inputs (`pk.size = 64`, `sig.size = 2144`,
`(sha256 msg).size = 32`).

Retires two axioms from the TCB:
* `ANF.Eval.Crypto.verifyWOTS` (replaced by concrete `def` in `ANF/Eval/Defs.lean`)
* `Stack.Wots.runOps_wotsBodyOps_eq` (replaced by the kernel-checked theorem
  `CompSim.WotsProof.runOps_wotsBodyOps_eq` below).
-/

namespace RunarVerification.Stack
namespace CompSim
namespace WotsProof

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError)
open RunarVerification.ANF.Eval.Crypto
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.Wots
open RunarVerification.Stack.CompSim.TrackerSim

/-! ## 1. `ByteArray` & `extract` Helpers -/

private theorem ba_toList_length (b : ByteArray) : b.toList.length = b.size :=
  RunarVerification.Crypto.WotsPlusSpec.toList_length b

private theorem ba_toList_append (a b : ByteArray) : (a ++ b).toList = a.toList ++ b.toList :=
  RunarVerification.Crypto.WotsPlusSpec.toList_append a b

private theorem ba_ext_toList {a b : ByteArray} (h : a.toList = b.toList) : a = b := by
  rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList,
      RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList] at h
  cases a; cases b
  exact ByteArray.ext (Array.ext' h)

private theorem ba_toList_extract (b : ByteArray) (lo hi : Nat) :
    (b.extract lo hi).toList = (b.toList.drop lo).take (hi - lo) := by
  rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList,
      RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
  have hdata : (b.extract lo hi).data = b.data.extract lo (lo + (hi - lo)) := by
    unfold ByteArray.extract ByteArray.copySlice
    change #[].extract 0 0 ++ b.data.extract lo (lo + (hi - lo)) ++ #[].extract _ = _
    simp
  rw [hdata, Array.toList_extract]
  unfold List.extract
  rw [Nat.add_sub_cancel_left]

private theorem ba_size_extract_tail (b : ByteArray) (k : Nat) (hk : k ≤ b.size) :
    (b.extract k b.size).size = b.size - k := by
  rw [← ba_toList_length, ba_toList_extract, List.length_take, List.length_drop, ba_toList_length]
  omega

private theorem ba_extract_extract_tail (b : ByteArray) (k lo hi : Nat) (hHi : k + hi ≤ b.size) :
    (b.extract k b.size).extract lo hi = b.extract (k + lo) (k + hi) := by
  apply ba_ext_toList
  rw [ba_toList_extract, ba_toList_extract, ba_toList_extract]
  rw [List.drop_take, List.take_take, List.drop_drop]
  have hMin : min (hi - lo) (b.size - k - lo) = hi - lo := by omega
  have hSub : k + hi - (k + lo) = hi - lo := by omega
  rw [hMin, hSub]

private theorem ba_extract_tail_tail (b : ByteArray) (k m : Nat) (hkm : k + m ≤ b.size) :
    (b.extract k b.size).extract m (b.extract k b.size).size = b.extract (k + m) b.size := by
  have hSz : (b.extract k b.size).size = b.size - k := ba_size_extract_tail b k (by omega)
  rw [hSz]
  have hEq : k + (b.size - k) = b.size := by omega
  simpa [hEq] using ba_extract_extract_tail b k m (b.size - k) (by omega)

private theorem ba_extract_1_eq_singleton (b : ByteArray) (i : Nat) (hi : i < b.size) :
    b.extract i (i + 1) = ByteArray.mk #[b.get! i] := by
  apply ba_ext_toList
  rw [ba_toList_extract]
  have hRhs : (ByteArray.mk #[b.get! i]).toList = [b.get! i] := by
    rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
  rw [hRhs]
  have hLen : i < b.toList.length := by rw [ba_toList_length]; exact hi
  have hGet : b.get! i = b.toList[i]'hLen := by
    have hi' : i < b.data.size := hi
    have h1 : b.get! i = b.data.toList[i]'hi' := by
      show b.data[i]! = _
      rw [getElem!_pos b.data i hi', Array.getElem_toList hi']
    rw [h1]
    simp [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
  rw [hGet]
  have hDrop : b.toList.drop i = b.toList[i]'hLen :: b.toList.drop (i + 1) :=
    List.drop_eq_getElem_cons hLen
  rw [show i + 1 - i = 1 by omega, hDrop]
  rfl

private theorem ba_extract_31_32 (b : ByteArray) (h32 : b.size = 32) :
    b.extract 31 b.size = ByteArray.mk #[b.get! 31] := by
  have h : b.size = 31 + 1 := by omega
  rw [h]
  exact ba_extract_1_eq_singleton b 31 (by omega)

/-! ## 2. `noFlatIfTokens` Preservation -/

private theorem noFlatIfTokens_wOneChainStep (chainIndex j : Nat) :
    noFlatIfTokens (wOneChainStep chainIndex j) = true := by
  simp [wOneChainStep, wOneChainSkipBranch, wOneChainHashBranch, wOpc, wPushI, wPushAdrs, noFlatIfTokens]

private theorem noFlatIfTokens_wOneChainSteps_go (chainIndex : Nat) :
    ∀ (j : Nat) (acc : List StackOp),
      noFlatIfTokens acc = true →
      noFlatIfTokens (wOneChainSteps.go chainIndex j acc) = true
  | j, acc, hAcc => by
      unfold wOneChainSteps.go
      split
      · exact hAcc
      · apply noFlatIfTokens_wOneChainSteps_go chainIndex (j + 1) (acc ++ wOneChainStep chainIndex j)
        rw [noFlatIfTokens_append, hAcc, noFlatIfTokens_wOneChainStep]
        rfl
termination_by j _ _ => 15 - j

private theorem noFlatIfTokens_wOneChain (chainIndex : Nat) :
    noFlatIfTokens (wOneChain chainIndex) = true := by
  unfold wOneChain
  simp only [noFlatIfTokens_append]
  have hSteps : noFlatIfTokens (wOneChainSteps chainIndex) = true :=
    noFlatIfTokens_wOneChainSteps_go chainIndex 0 [] (by simp [noFlatIfTokens])
  rw [hSteps]
  simp [wOpc, wPushI, noFlatIfTokens]

private theorem noFlatIfTokens_wOneByte (byteIdx : Nat) :
    noFlatIfTokens (wOneByte byteIdx) = true := by
  unfold wOneByte wByteSplit wByteToNibbles wSaveLowAndRest wRetrieveLow wPopHashRest
  simp only [noFlatIfTokens_append, noFlatIfTokens_wOneChain]
  by_cases h : byteIdx < 31 <;> simp [h, wOpc, wPushI, noFlatIfTokens]

private theorem noFlatIfTokens_wAllMessageBytes_go :
    ∀ (byteIdx : Nat) (acc : List StackOp),
      noFlatIfTokens acc = true →
      noFlatIfTokens (wAllMessageBytes.go byteIdx acc) = true
  | byteIdx, acc, hAcc => by
      unfold wAllMessageBytes.go
      split
      · exact hAcc
      · apply noFlatIfTokens_wAllMessageBytes_go (byteIdx + 1) (acc ++ wOneByte byteIdx)
        rw [noFlatIfTokens_append, hAcc, noFlatIfTokens_wOneByte]
        rfl
termination_by byteIdx _ _ => 32 - byteIdx

private theorem noFlatIfTokens_wChecksumChain (ci : Nat) :
    noFlatIfTokens (wChecksumChain ci) = true := by
  unfold wChecksumChain
  simp only [noFlatIfTokens_append, noFlatIfTokens_wOneChain]
  simp [wOpc, wPushI, noFlatIfTokens]

theorem noFlatIfTokens_wotsBodyOps :
    noFlatIfTokens wotsBodyOps = true := by
  unfold wotsBodyOps wAllChecksumChains
  simp only [noFlatIfTokens_append, noFlatIfTokens_wChecksumChain]
  have hMsg : noFlatIfTokens wAllMessageBytes = true :=
    noFlatIfTokens_wAllMessageBytes_go 0 [] (by simp [noFlatIfTokens])
  rw [hMsg]
  simp [wOpc, wPushI, noFlatIfTokens]

/-! ## 3. Core Opcode Micro-Lemmas (Polymorphic in `StackState` metadata) -/

private theorem num2bin_zero_one :
    Stack.num2binEncode? 0 1 = some (ByteArray.mk #[0x00]) := by
  simp only [Stack.num2binEncode?, ↓reduceIte, Stack.padToSize, ByteArray.size, ByteArray.empty]
  rfl

private theorem getElem!_3 (a b c d : Value) (r : List Value) :
    (a :: b :: c :: d :: r)[3]! = d := rfl

private theorem asNonNegativeNatNum?_1 : asNonNegativeNatNum? (.vBigint 1) = some 1 := by decide
private theorem asNonNegativeNatNum?_32 : asNonNegativeNatNum? (.vBigint 32) = some 32 := by decide
private theorem asNonNegativeNat?_2 : asNonNegativeNat? (.vBigint 2) = some 2 := by decide
private theorem asNonNegativeNat?_3 : asNonNegativeNat? (.vBigint 3) = some 3 := by decide

private theorem runOps_wOneChainStep (s0 : StackState) (chainIndex j : Nat)
    (d : Int) (x pubSeed : ByteArray) (tail alt : List Value)
    (hS : s0.stack = .vBigint d :: .vBytes x :: .vBytes pubSeed :: tail)
    (hA : s0.altstack = alt) :
    runOps (wOneChainStep chainIndex j) s0 =
    if d ≠ 0 then
      .ok { s0 with stack := .vBigint (d - 1) :: .vBytes x :: .vBytes pubSeed :: tail, altstack := alt }
    else
      .ok { s0 with stack := .vBigint 0 :: .vBytes (wotsChainStep pubSeed chainIndex j x) :: .vBytes pubSeed :: tail,
                    altstack := alt } := by
  cases s0 with | mk stk alts outs props pre =>
  simp only at hS hA; subst hS; subst alts
  by_cases hd : d ≠ 0
  · rw [if_pos hd]
    unfold wOneChainStep wOneChainSkipBranch wOpc
    simp only [runOps, stepNonIf, runOpcode, StackState.pop?, StackState.push, applyDup,
      asInt?, decide_eq_true hd, asBool?, liftIntUnary]
  · rw [if_neg hd]
    have hd0 : d = 0 := Classical.byContradiction hd
    subst hd0
    unfold wOneChainStep wOneChainHashBranch wOpc wPushI wPushAdrs wotsChainStep
    simp only [runOps, stepNonIf, runOpcode, StackState.pop?, StackState.push, applyDup,
      applySwap, applyPick, popN, asInt?, asBytes?, asBytesNum?, asNonNegativeNat?_2,
      ne_eq, not_true_eq_false, decide_false, asBool?,
      liftBytesBin, liftBytesNumUnary, List.getElem?_cons_zero, List.getElem?_cons_succ]
    rfl

private theorem wOneChainSteps_go_acc (chainIndex : Nat) :
    ∀ (j : Nat) (acc : List StackOp),
      wOneChainSteps.go chainIndex j acc = acc ++ wOneChainSteps.go chainIndex j []
  | j, acc => by
      unfold wOneChainSteps.go
      split
      · simp
      · rw [wOneChainSteps_go_acc chainIndex (j + 1) (acc ++ wOneChainStep chainIndex j)]
        rw [wOneChainSteps_go_acc chainIndex (j + 1) ([] ++ wOneChainStep chainIndex j)]
        simp [List.append_assoc]
termination_by j _ => 15 - j

private theorem runOps_wOneChainSteps_go (chainIndex : Nat) :
    ∀ (j : Nat) (s0 : StackState) (d : Int) (x pubSeed : ByteArray) (tail alt : List Value),
      s0.stack = .vBigint d :: .vBytes x :: .vBytes pubSeed :: tail →
      s0.altstack = alt →
      ∃ d' : Int,
        runOps (wOneChainSteps.go chainIndex j []) s0 =
        .ok { s0 with
              stack := .vBigint d' :: .vBytes (wotsRunChainSteps pubSeed chainIndex j d x) ::
                       .vBytes pubSeed :: tail
              altstack := alt }
  | j, s0, d, x, pubSeed, tail, alt, hS, hA => by
      unfold wOneChainSteps.go wotsRunChainSteps
      split
      · refine ⟨d, ?_⟩
        cases s0; simp only at hS hA; subst hS; subst hA; simp [runOps]
      · rw [wOneChainSteps_go_acc chainIndex (j + 1) ([] ++ wOneChainStep chainIndex j)]
        simp only [List.nil_append]
        rw [Stack.Eval.runOps_append, runOps_wOneChainStep s0 chainIndex j d x pubSeed tail alt hS hA]
        by_cases hd : d ≠ 0
        · rw [if_pos hd, if_pos hd]; dsimp only
          exact runOps_wOneChainSteps_go chainIndex (j + 1)
            { s0 with stack := .vBigint (d - 1) :: .vBytes x :: .vBytes pubSeed :: tail, altstack := alt }
            (d - 1) x pubSeed tail alt rfl rfl
        · rw [if_neg hd, if_neg hd]; dsimp only
          exact runOps_wOneChainSteps_go chainIndex (j + 1)
            { s0 with stack := .vBigint 0 :: .vBytes (wotsChainStep pubSeed chainIndex j x) :: .vBytes pubSeed :: tail, altstack := alt }
            0 (wotsChainStep pubSeed chainIndex j x) pubSeed tail alt rfl rfl
termination_by j _ _ _ _ _ _ _ _ => 15 - j

private theorem runOps_wOneChain (s0 : StackState) (chainIndex : Nat)
    (d csum : Int) (endptVal : Value) (endptAcc sigRest pubSeed : ByteArray)
    (tail alt : List Value)
    (hS : s0.stack = .vBigint d :: endptVal :: .vBigint csum :: .vBytes sigRest :: .vBytes pubSeed :: tail)
    (hA : s0.altstack = alt)
    (hEndpt : asBytes? endptVal = some endptAcc)
    (hSig : sigRest.size ≥ 32) :
    runOps (wOneChain chainIndex) s0 =
    let r := wotsOneChainState pubSeed chainIndex sigRest csum endptAcc d
    .ok { s0 with
          stack := .vBytes r.2.2 :: .vBigint r.2.1 :: .vBytes r.1 :: .vBytes pubSeed :: tail
          altstack := alt } := by
  cases s0 with | mk stk alts outs props pre =>
  simp only at hS hA; subst hS; subst alts
  unfold wOneChain wotsOneChainState wOpc wPushI
  simp only [Stack.Eval.runOps_append]
  have hPre :
      runOps
        [ .opcode "OP_DUP"
        , .push (.bigint 15), .swap, .opcode "OP_SUB"
        , .opcode "OP_TOALTSTACK"
        , .swap, .opcode "OP_TOALTSTACK"
        , .swap, .opcode "OP_TOALTSTACK"
        , .swap
        , .push (.bigint 32), .opcode "OP_SPLIT"
        , .opcode "OP_TOALTSTACK"
        , .swap
        ]
        { stack := .vBigint d :: endptVal :: .vBigint csum :: .vBytes sigRest :: .vBytes pubSeed :: tail
          altstack := alt, outputs := outs, props := props, preimage := pre } =
      .ok { stack := .vBigint d :: .vBytes (sigRest.extract 0 32) :: .vBytes pubSeed :: tail
            altstack := .vBytes (sigRest.extract 32 sigRest.size) ::
                        .vBigint csum :: endptVal :: .vBigint (15 - d) :: alt
            outputs := outs, props := props, preimage := pre } := by
    have hGt : ¬ (32 > sigRest.size) := by omega
    simp only [runOps, stepNonIf, runOpcode, StackState.pop?, StackState.push, applyDup, applySwap,
      popN, liftIntBinNum, asNum?, asInt?, asBytesNum?, asBytes?, asNonNegativeNatNum?_32,
      hGt, ↓reduceIte]
  rw [hPre]; dsimp only
  obtain ⟨d', hLoop⟩ := runOps_wOneChainSteps_go chainIndex 0
    { stack := .vBigint d :: .vBytes (sigRest.extract 0 32) :: .vBytes pubSeed :: tail
      altstack := .vBytes (sigRest.extract 32 sigRest.size) ::
                  .vBigint csum :: endptVal :: .vBigint (15 - d) :: alt
      outputs := outs, props := props, preimage := pre }
    d (sigRest.extract 0 32) pubSeed tail _ rfl rfl
  have hStepsEq : wOneChainSteps chainIndex = wOneChainSteps.go chainIndex 0 [] := rfl
  rw [hStepsEq, hLoop]; dsimp only
  have hEndptNum : asBytesNum? endptVal = some endptAcc := by
    unfold asBytesNum?; rw [hEndpt]
  simp only [runOps, stepNonIf, runOpcode, StackState.pop?, StackState.push, applyDrop,
    applySwap, applyRot, applyRoll, popN, liftIntBinNum, liftBytesBin, asNum?, asInt?,
    asNonNegativeNat?_3, List.length_cons,
    show ¬ (3 ≥ (List.length tail + 1 + 1 + 1 + 1 + 1)) by omega, ↓reduceIte,
    getElem!_3, List.eraseIdx_cons_succ, List.eraseIdx_cons_zero,
    hEndptNum, asBytesNum?_vBytes]
  have hComm : (15 - d) + csum = csum + (15 - d) := Int.add_comm (15 - d) csum
  rw [hComm]

/-! ## 4. Byte-to-Nibbles & Message Bytes Loop -/

private theorem decodeMinimalLE_append_zero_nonneg (b : ByteArray) :
    0 ≤ decodeMinimalLE (b ++ ByteArray.mk #[0]) := by
  unfold decodeMinimalLE
  have hZero : (ByteArray.mk #[0]).toList = [0] := by
    rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
  rw [RunarVerification.Crypto.WotsPlusSpec.toList_append, hZero]
  dsimp only
  rw [List.reverse_append]
  simp only [List.reverse_cons, List.reverse_nil, List.nil_append, List.cons_append]
  have hSign : decide ((0 : UInt8) &&& 128 ≠ 0) = false := by decide
  simp only [hSign, Bool.false_eq_true, ↓reduceIte]
  exact Int.natCast_nonneg _

private theorem runOps_wByteToNibbles (s0 : StackState) (b : ByteArray) (tail alt : List Value)
    (hS : s0.stack = .vBytes b :: tail) (hA : s0.altstack = alt) :
    runOps wByteToNibbles s0 =
    let (hi, lo) := wotsByteNibbles b
    .ok { s0 with stack := .vBigint lo :: .vBigint hi :: tail, altstack := alt } := by
  cases s0 with | mk stk alts outs props pre =>
  simp only at hS hA; subst hS; subst alts
  unfold wByteToNibbles wotsByteNibbles wOpc wPushI
  have hNN := decodeMinimalLE_append_zero_nonneg b
  simp only [runOps, stepNonIf, runOpcode, StackState.pop?, StackState.push, applyDup, applySwap,
    popN, asNum?, asInt?, asBytes?, asBytesNum?, liftBytesBin,
    show ¬ ((1 : Int) < 0) by decide, ↓reduceIte,
    show Int.toNat 1 = 1 from rfl, num2bin_zero_one,
    show ((16 : Int) == 0) = false by decide, Bool.false_eq_true,
    Int.tdiv_eq_ediv_of_nonneg hNN, Int.tmod_eq_emod_of_nonneg hNN]

private theorem runOps_wOneByte_lt (s0 : StackState) (byteIdx : Nat) (hLt : byteIdx < 31)
    (hashRem : ByteArray) (endptVal : Value) (endptAcc sigRest pubSeed : ByteArray)
    (csum : Int) (tail alt : List Value)
    (hS : s0.stack = .vBytes hashRem :: endptVal :: .vBigint csum :: .vBytes sigRest :: .vBytes pubSeed :: tail)
    (hA : s0.altstack = alt)
    (hEndpt : asBytes? endptVal = some endptAcc)
    (hHash : hashRem.size ≥ 1)
    (hSig : sigRest.size ≥ 64) :
    runOps (wOneByte byteIdx) s0 =
    let b := hashRem.extract 0 1
    let hashNext := hashRem.extract 1 hashRem.size
    let (hi, lo) := wotsByteNibbles b
    let r1 := wotsOneChainState pubSeed (byteIdx * 2) sigRest csum endptAcc hi
    let r2 := wotsOneChainState pubSeed (byteIdx * 2 + 1) r1.1 r1.2.1 r1.2.2 lo
    .ok { s0 with
          stack := .vBytes hashNext :: .vBytes r2.2.2 :: .vBigint r2.2.1 ::
                   .vBytes r2.1 :: .vBytes pubSeed :: tail
          altstack := alt } := by
  cases s0 with | mk stk alts outs props pre =>
  simp only at hS hA; subst hS; subst alts
  unfold wOneByte wByteSplit wSaveLowAndRest wRetrieveLow wPopHashRest wOpc wPushI
  simp only [hLt, ↓reduceIte, Stack.Eval.runOps_append]
  have hGt1 : ¬ (1 > hashRem.size) := by omega
  have hSplit :
      runOps [.push (.bigint 1), .opcode "OP_SPLIT", .swap]
        { stack := .vBytes hashRem :: endptVal :: .vBigint csum :: .vBytes sigRest :: .vBytes pubSeed :: tail
          altstack := alt, outputs := outs, props := props, preimage := pre } =
      .ok { stack := .vBytes (hashRem.extract 0 1) :: .vBytes (hashRem.extract 1 hashRem.size) ::
                     endptVal :: .vBigint csum :: .vBytes sigRest :: .vBytes pubSeed :: tail
            altstack := alt, outputs := outs, props := props, preimage := pre } := by
    simp only [runOps, stepNonIf, runOpcode, StackState.pop?, StackState.push, applySwap,
      popN, asBytesNum?, asBytes?, asNonNegativeNatNum?_1, hGt1, ↓reduceIte]
  rw [hSplit]; dsimp only
  rw [runOps_wByteToNibbles _ (hashRem.extract 0 1) _ alt rfl rfl]
  dsimp only
  have hSave :
      runOps [.opcode "OP_TOALTSTACK", .swap, .opcode "OP_TOALTSTACK"]
        { stack := .vBigint (wotsByteNibbles (hashRem.extract 0 1)).2 ::
                   .vBigint (wotsByteNibbles (hashRem.extract 0 1)).1 ::
                   .vBytes (hashRem.extract 1 hashRem.size) ::
                   endptVal :: .vBigint csum :: .vBytes sigRest :: .vBytes pubSeed :: tail
          altstack := alt, outputs := outs, props := props, preimage := pre } =
      .ok { stack := .vBigint (wotsByteNibbles (hashRem.extract 0 1)).1 ::
                     endptVal :: .vBigint csum :: .vBytes sigRest :: .vBytes pubSeed :: tail
            altstack := .vBytes (hashRem.extract 1 hashRem.size) ::
                        .vBigint (wotsByteNibbles (hashRem.extract 0 1)).2 :: alt
            outputs := outs, props := props, preimage := pre } := by
    simp [runOps, stepNonIf, runOpcode, StackState.pop?, StackState.push, applySwap]
  rw [hSave]; dsimp only
  rw [runOps_wOneChain _ (byteIdx * 2) _ csum endptVal endptAcc sigRest pubSeed tail _ rfl rfl hEndpt (by omega)]
  dsimp only
  have hRet :
      runOps [.opcode "OP_FROMALTSTACK", .opcode "OP_FROMALTSTACK", .swap, .opcode "OP_TOALTSTACK"]
        { stack := .vBytes (wotsOneChainState pubSeed (byteIdx * 2) sigRest csum endptAcc
                              (wotsByteNibbles (hashRem.extract 0 1)).1).2.2 ::
                   .vBigint (wotsOneChainState pubSeed (byteIdx * 2) sigRest csum endptAcc
                              (wotsByteNibbles (hashRem.extract 0 1)).1).2.1 ::
                   .vBytes (wotsOneChainState pubSeed (byteIdx * 2) sigRest csum endptAcc
                              (wotsByteNibbles (hashRem.extract 0 1)).1).1 ::
                   .vBytes pubSeed :: tail
          altstack := .vBytes (hashRem.extract 1 hashRem.size) ::
                      .vBigint (wotsByteNibbles (hashRem.extract 0 1)).2 :: alt
          outputs := outs, props := props, preimage := pre } =
      .ok { stack := .vBigint (wotsByteNibbles (hashRem.extract 0 1)).2 ::
                     .vBytes (wotsOneChainState pubSeed (byteIdx * 2) sigRest csum endptAcc
                                (wotsByteNibbles (hashRem.extract 0 1)).1).2.2 ::
                     .vBigint (wotsOneChainState pubSeed (byteIdx * 2) sigRest csum endptAcc
                                (wotsByteNibbles (hashRem.extract 0 1)).1).2.1 ::
                     .vBytes (wotsOneChainState pubSeed (byteIdx * 2) sigRest csum endptAcc
                                (wotsByteNibbles (hashRem.extract 0 1)).1).1 ::
                     .vBytes pubSeed :: tail
            altstack := .vBytes (hashRem.extract 1 hashRem.size) :: alt
            outputs := outs, props := props, preimage := pre } := by
    simp [runOps, stepNonIf, runOpcode, StackState.pop?, StackState.push, applySwap]
  rw [hRet]; dsimp only
  have hSig1 : (wotsOneChainState pubSeed (byteIdx * 2) sigRest csum endptAcc
                  (wotsByteNibbles (hashRem.extract 0 1)).1).1.size ≥ 32 := by
    unfold wotsOneChainState; dsimp only
    rw [ba_size_extract_tail sigRest 32 (by omega)]; omega
  rw [runOps_wOneChain _ (byteIdx * 2 + 1) _ _ _ _ _ pubSeed tail _ rfl rfl rfl hSig1]
  dsimp only
  simp [runOps, stepNonIf, runOpcode, StackState.push]

private theorem runOps_wOneByte_last (s0 : StackState)
    (hashRem : ByteArray) (endptVal : Value) (endptAcc sigRest pubSeed : ByteArray)
    (csum : Int) (tail alt : List Value)
    (hS : s0.stack = .vBytes hashRem :: endptVal :: .vBigint csum :: .vBytes sigRest :: .vBytes pubSeed :: tail)
    (hA : s0.altstack = alt)
    (hEndpt : asBytes? endptVal = some endptAcc)
    (hSig : sigRest.size ≥ 64) :
    runOps (wOneByte 31) s0 =
    let (hi, lo) := wotsByteNibbles hashRem
    let r1 := wotsOneChainState pubSeed 62 sigRest csum endptAcc hi
    let r2 := wotsOneChainState pubSeed 63 r1.1 r1.2.1 r1.2.2 lo
    .ok { s0 with
          stack := .vBytes r2.2.2 :: .vBigint r2.2.1 :: .vBytes r2.1 :: .vBytes pubSeed :: tail
          altstack := alt } := by
  cases s0 with | mk stk alts outs props pre =>
  simp only at hS hA; subst hS; subst alts
  unfold wOneByte wByteSplit wSaveLowAndRest wRetrieveLow wPopHashRest wOpc wPushI
  simp only [Nat.lt_irrefl, ↓reduceIte, List.nil_append, List.append_nil, Stack.Eval.runOps_append]
  rw [runOps_wByteToNibbles _ hashRem _ alt rfl rfl]
  dsimp only
  have hSave :
      runOps [.opcode "OP_TOALTSTACK"]
        { stack := .vBigint (wotsByteNibbles hashRem).2 :: .vBigint (wotsByteNibbles hashRem).1 ::
                   endptVal :: .vBigint csum :: .vBytes sigRest :: .vBytes pubSeed :: tail
          altstack := alt, outputs := outs, props := props, preimage := pre } =
      .ok { stack := .vBigint (wotsByteNibbles hashRem).1 ::
                     endptVal :: .vBigint csum :: .vBytes sigRest :: .vBytes pubSeed :: tail
            altstack := .vBigint (wotsByteNibbles hashRem).2 :: alt
            outputs := outs, props := props, preimage := pre } := by
    simp [runOps, stepNonIf, runOpcode, StackState.pop?, StackState.push]
  rw [hSave]; dsimp only
  rw [runOps_wOneChain _ 62 _ csum endptVal endptAcc sigRest pubSeed tail _ rfl rfl hEndpt (by omega)]
  dsimp only
  have hRet :
      runOps [.opcode "OP_FROMALTSTACK"]
        { stack := .vBytes (wotsOneChainState pubSeed 62 sigRest csum endptAcc (wotsByteNibbles hashRem).1).2.2 ::
                   .vBigint (wotsOneChainState pubSeed 62 sigRest csum endptAcc (wotsByteNibbles hashRem).1).2.1 ::
                   .vBytes (wotsOneChainState pubSeed 62 sigRest csum endptAcc (wotsByteNibbles hashRem).1).1 ::
                   .vBytes pubSeed :: tail
          altstack := .vBigint (wotsByteNibbles hashRem).2 :: alt
          outputs := outs, props := props, preimage := pre } =
      .ok { stack := .vBigint (wotsByteNibbles hashRem).2 ::
                     .vBytes (wotsOneChainState pubSeed 62 sigRest csum endptAcc (wotsByteNibbles hashRem).1).2.2 ::
                     .vBigint (wotsOneChainState pubSeed 62 sigRest csum endptAcc (wotsByteNibbles hashRem).1).2.1 ::
                     .vBytes (wotsOneChainState pubSeed 62 sigRest csum endptAcc (wotsByteNibbles hashRem).1).1 ::
                     .vBytes pubSeed :: tail
            altstack := alt, outputs := outs, props := props, preimage := pre } := by
    simp [runOps, stepNonIf, runOpcode, StackState.push]
  rw [hRet]; dsimp only
  have hSig1 : (wotsOneChainState pubSeed 62 sigRest csum endptAcc (wotsByteNibbles hashRem).1).1.size ≥ 32 := by
    unfold wotsOneChainState; dsimp only
    rw [ba_size_extract_tail sigRest 32 (by omega)]; omega
  rw [runOps_wOneChain _ 63 _ _ _ _ _ pubSeed tail _ rfl rfl rfl hSig1]

private theorem wAllMessageBytes_go_acc :
    ∀ (byteIdx : Nat) (acc : List StackOp),
      wAllMessageBytes.go byteIdx acc = acc ++ wAllMessageBytes.go byteIdx []
  | byteIdx, acc => by
      unfold wAllMessageBytes.go
      split
      · simp
      · rw [wAllMessageBytes_go_acc (byteIdx + 1) (acc ++ wOneByte byteIdx)]
        rw [wAllMessageBytes_go_acc (byteIdx + 1) ([] ++ wOneByte byteIdx)]
        simp [List.append_assoc]
termination_by byteIdx _ => 32 - byteIdx

private theorem wotsMsgBytesGo_sig_size (pubSeed : ByteArray) :
    ∀ (byteIdx : Nat) (sigRest : ByteArray) (csum : Int) (endptAcc hashRem : ByteArray),
      byteIdx ≤ 32 →
      sigRest.size ≥ (32 - byteIdx) * 64 →
      (wotsMsgBytesGo pubSeed byteIdx sigRest csum endptAcc hashRem).1.size =
        sigRest.size - (32 - byteIdx) * 64
  | byteIdx, sigRest, csum, endptAcc, hashRem, hLe, hSig => by
      unfold wotsMsgBytesGo
      split
      · have hEq : byteIdx = 32 := by omega
        subst hEq; simp
      · dsimp only
        have hSig1 : (sigRest.extract 32 sigRest.size).size = sigRest.size - 32 :=
          ba_size_extract_tail sigRest 32 (by omega)
        have hSig2 : ((sigRest.extract 32 sigRest.size).extract 32
                        (sigRest.extract 32 sigRest.size).size).size = sigRest.size - 64 := by
          rw [ba_size_extract_tail _ 32 (by omega), hSig1]; omega
        let pair := if byteIdx < 31 then (hashRem.extract 0 1, hashRem.extract 1 hashRem.size)
                    else (hashRem, ByteArray.empty)
        let nib := wotsByteNibbles pair.1
        let r1 := wotsOneChainState pubSeed (byteIdx * 2) sigRest csum endptAcc nib.1
        let r2 := wotsOneChainState pubSeed (byteIdx * 2 + 1) r1.1 r1.2.1 r1.2.2 nib.2
        have hr2Sz : r2.1.size = sigRest.size - 64 := by
          change ((sigRest.extract 32 sigRest.size).extract 32
                    (sigRest.extract 32 sigRest.size).size).size = sigRest.size - 64
          exact hSig2
        have hIH := wotsMsgBytesGo_sig_size pubSeed (byteIdx + 1) r2.1 r2.2.1 r2.2.2 pair.2
          (by omega) (by rw [hr2Sz]; omega)
        change (wotsMsgBytesGo pubSeed (byteIdx + 1) r2.1 r2.2.1 r2.2.2 pair.2).1.size = _
        rw [hIH, hr2Sz]; omega
termination_by byteIdx _ _ _ _ _ _ => 32 - byteIdx

private theorem runOps_wAllMessageBytes_go_valid :
    ∀ (byteIdx : Nat) (s0 : StackState) (hashRem : ByteArray) (endptVal : Value)
      (endptAcc sigRest pubSeed : ByteArray) (csum : Int) (tail alt : List Value),
      byteIdx < 32 →
      s0.stack = .vBytes hashRem :: endptVal :: .vBigint csum :: .vBytes sigRest :: .vBytes pubSeed :: tail →
      s0.altstack = alt →
      asBytes? endptVal = some endptAcc →
      hashRem.size ≥ 31 - byteIdx →
      sigRest.size ≥ (32 - byteIdx) * 64 →
      runOps (wAllMessageBytes.go byteIdx []) s0 =
      let r := wotsMsgBytesGo pubSeed byteIdx sigRest csum endptAcc hashRem
      .ok { s0 with
            stack := .vBytes r.2.2 :: .vBigint r.2.1 :: .vBytes r.1 :: .vBytes pubSeed :: tail
            altstack := alt }
  | byteIdx, s0, hashRem, endptVal, endptAcc, sigRest, pubSeed, csum, tail, alt,
    hLt32, hS, hA, hEndpt, hHash, hSig => by
      have hNotGe : ¬ (byteIdx ≥ 32) := by omega
      unfold wAllMessageBytes.go wotsMsgBytesGo
      simp only [hNotGe, ↓reduceIte]
      rw [wAllMessageBytes_go_acc (byteIdx + 1) ([] ++ wOneByte byteIdx)]
      simp only [List.nil_append, Stack.Eval.runOps_append]
      by_cases hLt31 : byteIdx < 31
      · simp only [hLt31, ↓reduceIte]
        rw [runOps_wOneByte_lt s0 byteIdx hLt31 hashRem endptVal endptAcc sigRest pubSeed csum tail alt
              hS hA hEndpt (by omega) (by omega)]
        dsimp only
        have hHashNext : (hashRem.extract 1 hashRem.size).size ≥ 31 - (byteIdx + 1) := by
          rw [ba_size_extract_tail hashRem 1 (by omega)]; omega
        have hSigNext :
            (wotsOneChainState pubSeed (byteIdx * 2 + 1)
              (wotsOneChainState pubSeed (byteIdx * 2) sigRest csum endptAcc
                (wotsByteNibbles (hashRem.extract 0 1)).1).1
              (wotsOneChainState pubSeed (byteIdx * 2) sigRest csum endptAcc
                (wotsByteNibbles (hashRem.extract 0 1)).1).2.1
              (wotsOneChainState pubSeed (byteIdx * 2) sigRest csum endptAcc
                (wotsByteNibbles (hashRem.extract 0 1)).1).2.2
              (wotsByteNibbles (hashRem.extract 0 1)).2).1.size ≥ (32 - (byteIdx + 1)) * 64 := by
          unfold wotsOneChainState; dsimp only
          have h1 := ba_size_extract_tail sigRest 32 (by omega)
          have h2 := ba_size_extract_tail (sigRest.extract 32 sigRest.size) 32 (by omega)
          omega
        exact runOps_wAllMessageBytes_go_valid (byteIdx + 1) _
          (hashRem.extract 1 hashRem.size) _ _ _ pubSeed _ tail alt
          (by omega) rfl rfl rfl hHashNext hSigNext
      · have hEq31 : byteIdx = 31 := by omega
        subst hEq31
        simp only [Nat.lt_irrefl, ↓reduceIte]
        rw [runOps_wOneByte_last s0 hashRem endptVal endptAcc sigRest pubSeed csum tail alt
              hS hA hEndpt (by omega)]
        dsimp only
        have hDone : wAllMessageBytes.go 32 [] = [] := by unfold wAllMessageBytes.go; simp
        have hMsgDone : ∀ s c e h, wotsMsgBytesGo pubSeed 32 s c e h = (s, c, e) := by
          intro s c e h; unfold wotsMsgBytesGo; simp
        rw [hDone, hMsgDone]
        simp [runOps]
termination_by byteIdx _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ => 32 - byteIdx

private theorem runOps_wAllMessageBytes_go_abort :
    ∀ (byteIdx : Nat) (s0 : StackState) (hashRem : ByteArray) (endptVal : Value)
      (endptAcc sigRest pubSeed : ByteArray) (csum : Int) (tail alt : List Value),
      byteIdx < 31 →
      s0.stack = .vBytes hashRem :: endptVal :: .vBigint csum :: .vBytes sigRest :: .vBytes pubSeed :: tail →
      s0.altstack = alt →
      asBytes? endptVal = some endptAcc →
      hashRem.size < 31 - byteIdx →
      sigRest.size ≥ (32 - byteIdx) * 64 →
      ∃ err, runOps (wAllMessageBytes.go byteIdx []) s0 = .error err
  | byteIdx, s0, hashRem, endptVal, endptAcc, sigRest, pubSeed, csum, tail, alt,
    hLt31, hS, hA, hEndpt, hHashLt, hSig => by
      have hNotGe : ¬ (byteIdx ≥ 32) := by omega
      unfold wAllMessageBytes.go
      simp only [hNotGe, ↓reduceIte]
      rw [wAllMessageBytes_go_acc (byteIdx + 1) ([] ++ wOneByte byteIdx)]
      simp only [List.nil_append, Stack.Eval.runOps_append]
      by_cases hZero : hashRem.size = 0
      · have hGt1 : 1 > hashRem.size := by omega
        unfold wOneByte wByteSplit wOpc wPushI
        simp only [hLt31, ↓reduceIte, Stack.Eval.runOps_append]
        have hErr :
            runOps [.push (.bigint 1), .opcode "OP_SPLIT", .swap] s0 =
            .error (.unsupported "OP_SPLIT: index past end") := by
          cases s0; simp only at hS hA; subst hS; subst hA
          simp only [runOps, stepNonIf, runOpcode, StackState.pop?, StackState.push, popN,
            asBytesNum?, asBytes?, asNonNegativeNatNum?_1, hGt1, ↓reduceIte]
        rw [hErr]
        exact ⟨.unsupported "OP_SPLIT: index past end", rfl⟩
      · have hGe1 : hashRem.size ≥ 1 := by omega
        rw [runOps_wOneByte_lt s0 byteIdx hLt31 hashRem endptVal endptAcc sigRest pubSeed csum tail alt
              hS hA hEndpt hGe1 (by omega)]
        dsimp only
        have hHashNext : (hashRem.extract 1 hashRem.size).size < 31 - (byteIdx + 1) := by
          rw [ba_size_extract_tail hashRem 1 hGe1]; omega
        have hSigNext :
            (wotsOneChainState pubSeed (byteIdx * 2 + 1)
              (wotsOneChainState pubSeed (byteIdx * 2) sigRest csum endptAcc
                (wotsByteNibbles (hashRem.extract 0 1)).1).1
              (wotsOneChainState pubSeed (byteIdx * 2) sigRest csum endptAcc
                (wotsByteNibbles (hashRem.extract 0 1)).1).2.1
              (wotsOneChainState pubSeed (byteIdx * 2) sigRest csum endptAcc
                (wotsByteNibbles (hashRem.extract 0 1)).1).2.2
              (wotsByteNibbles (hashRem.extract 0 1)).2).1.size ≥ (32 - (byteIdx + 1)) * 64 := by
          unfold wotsOneChainState; dsimp only
          have h1 := ba_size_extract_tail sigRest 32 (by omega)
          have h2 := ba_size_extract_tail (sigRest.extract 32 sigRest.size) 32 (by omega)
          omega
        exact runOps_wAllMessageBytes_go_abort (byteIdx + 1) _
          (hashRem.extract 1 hashRem.size) _ _ _ pubSeed _ tail alt
          (by omega) rfl rfl rfl hHashNext hSigNext
termination_by byteIdx _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ => 32 - byteIdx

/-! ## 5. Checksum Chains & Full `wotsBodyOps` Simulation -/

private theorem runOps_wChecksumChain (s0 : StackState) (ci : Nat)
    (endptAcc sigRest pubSeed : ByteArray) (d : Int) (tail alt : List Value)
    (hS : s0.stack = .vBytes endptAcc :: .vBytes sigRest :: .vBytes pubSeed :: tail)
    (hA : s0.altstack = .vBigint d :: alt)
    (hSig : sigRest.size ≥ 32) :
    runOps (wChecksumChain ci) s0 =
    let r := wotsOneChainState pubSeed (64 + ci) sigRest 0 endptAcc d
    .ok { s0 with stack := .vBytes r.2.2 :: .vBytes r.1 :: .vBytes pubSeed :: tail,
                  altstack := alt } := by
  cases s0 with | mk stk alts outs props pre =>
  simp only at hS hA; subst hS; subst hA
  unfold wChecksumChain wOpc wPushI
  simp only [Stack.Eval.runOps_append]
  have hPre :
      runOps [.opcode "OP_TOALTSTACK", .push (.bigint 0), .opcode "OP_FROMALTSTACK", .opcode "OP_FROMALTSTACK"]
        { stack := .vBytes endptAcc :: .vBytes sigRest :: .vBytes pubSeed :: tail
          altstack := .vBigint d :: alt, outputs := outs, props := props, preimage := pre } =
      .ok { stack := .vBigint d :: .vBytes endptAcc :: .vBigint 0 :: .vBytes sigRest :: .vBytes pubSeed :: tail
            altstack := alt, outputs := outs, props := props, preimage := pre } := by
    simp [runOps, stepNonIf, runOpcode, StackState.pop?, StackState.push]
  rw [hPre]; dsimp only
  rw [runOps_wOneChain _ (64 + ci) d 0 (.vBytes endptAcc) endptAcc sigRest pubSeed tail alt rfl rfl rfl hSig]
  dsimp only
  simp [runOps, stepNonIf, runOpcode, StackState.pop?, applySwap, applyDrop]

private theorem runOps_wotsPreamble_valid (s0 : StackState) (msg sig pk : ByteArray) (tail alt : List Value)
    (hS : s0.stack = .vBytes pk :: .vBytes sig :: .vBytes msg :: tail)
    (hA : s0.altstack = alt)
    (hPk : pk.size ≥ 32) (hSig : sig.size = 2144) :
    runOps
      [ wPushI 32, wOpc "OP_SPLIT"
      , wOpc "OP_TOALTSTACK"
      , wOpc "OP_ROT"
      , wOpc "OP_ROT"
      , .swap
      , wOpc "OP_SHA256"
      , .swap
      , wOpc "OP_SIZE"
      , wPushI (Int.ofNat WOTS_SIG_LEN)
      , wOpc "OP_EQUALVERIFY"
      , wPushI 0
      , wOpc "OP_0"
      , wPushI 3, wOpc "OP_ROLL"
      ] s0 =
    .ok { s0 with
          stack := .vBytes (sha256 msg) :: .vBigint 0 :: .vBigint 0 ::
                   .vBytes sig :: .vBytes (pk.extract 0 32) :: tail
          altstack := .vBytes (pk.extract 32 pk.size) :: alt } := by
  cases s0 with | mk stk alts outs props pre =>
  simp only at hS hA; subst hS; subst alts
  have hGt32 : ¬ (32 > pk.size) := by omega
  have hSigEq : ((sig.size : Int)) = Int.ofNat WOTS_SIG_LEN := by
    rw [hSig]; rfl
  have hAsBytesSig : asBytes? (.vBigint (sig.size : Int)) = none := by
    rw [hSig]; exact asBytes?_vBigint_ne_zero (by decide)
  have hAsBytesLen : asBytes? (.vBigint (Int.ofNat WOTS_SIG_LEN)) = none :=
    asBytes?_vBigint_ne_zero (by decide)
  have hAsBytesV : ∀ b, asBytes? (.vBytes b) = some b := fun _ => rfl
  unfold wOpc wPushI
  simp only [runOps, stepNonIf, runOpcode, StackState.pop?, StackState.push, applySwap,
    applyRot, applyRoll, popN, asBytesNum?_vBytes, hAsBytesSig, hAsBytesLen, hAsBytesV,
    asNonNegativeNatNum?_32, asNonNegativeNat?_3, asInt?, liftBytesNumUnary, hGt32,
    ↓reduceIte, hSigEq, decide_true, List.length_cons,
    show ¬ (3 ≥ (List.length tail + 1 + 1 + 1 + 1 + 1)) by omega,
    getElem!_3, List.eraseIdx_cons_succ, List.eraseIdx_cons_zero]

theorem runOps_wotsBodyOps_valid (s0 : StackState) (msg sig pk : ByteArray) (tail alt : List Value)
    (hS : s0.stack = .vBytes pk :: .vBytes sig :: .vBytes msg :: tail)
    (hA : s0.altstack = alt)
    (hPk : pk.size ≥ 32) (hSig : sig.size = 2144) (hHash : (sha256 msg).size ≥ 31) :
    runOps wotsBodyOps s0 =
    .ok { s0 with stack := .vBool (ANF.Eval.Crypto.verifyWOTS msg sig pk) :: tail, altstack := alt } := by
  cases s0 with | mk stk alts outs props pre =>
  simp only at hS hA; subst hS; subst alts
  unfold wotsBodyOps wAllChecksumChains ANF.Eval.Crypto.verifyWOTS
  simp only [Stack.Eval.runOps_append]
  rw [runOps_wotsPreamble_valid _ msg sig pk tail alt rfl rfl hPk hSig]; dsimp only
  have hAllEq : wAllMessageBytes = wAllMessageBytes.go 0 [] := rfl
  rw [hAllEq]
  rw [runOps_wAllMessageBytes_go_valid 0 _ (sha256 msg) (.vBigint 0) ByteArray.empty
        sig (pk.extract 0 32) 0 tail (.vBytes (pk.extract 32 pk.size) :: alt)
        (by decide) rfl rfl rfl (by omega) (by omega)]
  dsimp only
  have hSig1Size : (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).1.size = 96 := by
    have hSz := wotsMsgBytesGo_sig_size (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)
      (by decide) (by omega)
    omega
  have hSwap :
      runOps [.swap]
        { stack := .vBytes (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).2.2 ::
                   .vBigint (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).2.1 ::
                   .vBytes (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).1 ::
                   .vBytes (pk.extract 0 32) :: tail
          altstack := .vBytes (pk.extract 32 pk.size) :: alt
          outputs := outs, props := props, preimage := pre } =
      .ok { stack := .vBigint (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).2.1 ::
                     .vBytes (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).2.2 ::
                     .vBytes (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).1 ::
                     .vBytes (pk.extract 0 32) :: tail
            altstack := .vBytes (pk.extract 32 pk.size) :: alt
            outputs := outs, props := props, preimage := pre } := by
    simp [runOps, stepNonIf, applySwap]
  rw [hSwap]; dsimp only
  have hCsumOps :
      runOps
        [ wOpc "OP_DUP", wPushI 16, wOpc "OP_MOD", wOpc "OP_TOALTSTACK"
        , wOpc "OP_DUP", wPushI 16, wOpc "OP_DIV", wPushI 16, wOpc "OP_MOD", wOpc "OP_TOALTSTACK"
        , wPushI 256, wOpc "OP_DIV", wPushI 16, wOpc "OP_MOD", wOpc "OP_TOALTSTACK"
        ]
        { stack := .vBigint (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).2.1 ::
                   .vBytes (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).2.2 ::
                   .vBytes (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).1 ::
                   .vBytes (pk.extract 0 32) :: tail
          altstack := .vBytes (pk.extract 32 pk.size) :: alt
          outputs := outs, props := props, preimage := pre } =
      .ok { stack := .vBytes (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).2.2 ::
                     .vBytes (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).1 ::
                     .vBytes (pk.extract 0 32) :: tail
            altstack := .vBigint (Int.tmod (Int.tdiv (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).2.1 256) 16) ::
                        .vBigint (Int.tmod (Int.tdiv (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).2.1 16) 16) ::
                        .vBigint (Int.tmod (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).2.1 16) ::
                        .vBytes (pk.extract 32 pk.size) :: alt
            outputs := outs, props := props, preimage := pre } := by
    unfold wOpc wPushI
    simp only [runOps, stepNonIf, runOpcode, StackState.pop?, StackState.push, applyDup, applySwap,
      popN, asNum?, asInt?, show ((16 : Int) == 0) = false by decide,
      show ((256 : Int) == 0) = false by decide, Bool.false_eq_true, ↓reduceIte]
  rw [hCsumOps]; dsimp only
  rw [runOps_wChecksumChain _ 0 _ _ (pk.extract 0 32) _ tail _ rfl rfl (by omega)]
  dsimp only
  have hSig2Size :
      (wotsOneChainState (pk.extract 0 32) (64 + 0)
        (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).1 0
        (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).2.2
        (Int.tmod (Int.tdiv (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).2.1 256) 16)).1.size = 64 := by
    unfold wotsOneChainState; dsimp only
    rw [ba_size_extract_tail _ 32 (by omega)]; omega
  rw [runOps_wChecksumChain _ 1 _ _ (pk.extract 0 32) _ tail _ rfl rfl (by omega)]
  dsimp only
  have hSig3Size :
      (wotsOneChainState (pk.extract 0 32) (64 + 1)
        (wotsOneChainState (pk.extract 0 32) (64 + 0)
          (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).1 0
          (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).2.2
          (Int.tmod (Int.tdiv (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).2.1 256) 16)).1
        0
        (wotsOneChainState (pk.extract 0 32) (64 + 0)
          (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).1 0
          (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).2.2
          (Int.tmod (Int.tdiv (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).2.1 256) 16)).2.2
        (Int.tmod (Int.tdiv (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).2.1 16) 16)).1.size = 32 := by
    let s2 := (wotsOneChainState (pk.extract 0 32) (64 + 0)
      (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).1 0
      (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).2.2
      (Int.tmod (Int.tdiv (wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg)).2.1 256) 16)).1
    have hS2 : s2.size = 64 := hSig2Size
    change (s2.extract 32 s2.size).size = 32
    rw [ba_size_extract_tail s2 32 (by omega), hS2]
  rw [runOps_wChecksumChain _ 2 _ _ (pk.extract 0 32) _ tail _ rfl rfl (by omega)]
  dsimp only
  unfold wOpc
  simp only [runOps, stepNonIf, runOpcode, StackState.pop?, StackState.push, applySwap, applyDrop,
    popN, liftBytesNumUnary, asBytesNum?, asBytes?]

theorem runOps_wotsBodyOps_abort (s0 : StackState) (msg sig pk : ByteArray) (tail alt : List Value)
    (hS : s0.stack = .vBytes pk :: .vBytes sig :: .vBytes msg :: tail)
    (hA : s0.altstack = alt)
    (hBad : ¬ (pk.size ≥ 32 ∧ sig.size = 2144 ∧ (sha256 msg).size ≥ 31)) :
    ∃ err, runOps wotsBodyOps s0 = .error err := by
  cases s0 with | mk stk alts outs props pre =>
  simp only at hS hA; subst hS; subst alts
  unfold wotsBodyOps
  simp only [Stack.Eval.runOps_append]
  by_cases hPk : pk.size ≥ 32
  · by_cases hSig : sig.size = 2144
    · have hHashLt : (sha256 msg).size < 31 := by omega
      rw [runOps_wotsPreamble_valid _ msg sig pk tail alt rfl rfl hPk hSig]; dsimp only
      have hAllEq : wAllMessageBytes = wAllMessageBytes.go 0 [] := rfl
      rw [hAllEq]
      obtain ⟨err, hErr⟩ := runOps_wAllMessageBytes_go_abort 0
        { stack := .vBytes (sha256 msg) :: .vBigint 0 :: .vBigint 0 :: .vBytes sig :: .vBytes (pk.extract 0 32) :: tail
          altstack := .vBytes (pk.extract 32 pk.size) :: alt
          outputs := outs, props := props, preimage := pre }
        (sha256 msg) (.vBigint 0) ByteArray.empty
        sig (pk.extract 0 32) 0 tail (.vBytes (pk.extract 32 pk.size) :: alt)
        (by decide) rfl rfl rfl (by omega) (by omega)
      rw [hErr]
      exact ⟨err, rfl⟩
    · have hGt32 : ¬ (32 > pk.size) := by omega
      have hSigNe : ((sig.size : Int)) ≠ Int.ofNat WOTS_SIG_LEN := by
        intro hEq
        have hN : sig.size = WOTS_SIG_LEN := by
          have : (sig.size : Int) = (WOTS_SIG_LEN : Int) := hEq
          omega
        unfold WOTS_SIG_LEN at hN; omega
      have hAsBytesLen : asBytes? (.vBigint (Int.ofNat WOTS_SIG_LEN)) = none :=
        asBytes?_vBigint_ne_zero (by decide)
      have hPreErr :
          runOps
            [ wPushI 32, wOpc "OP_SPLIT"
            , wOpc "OP_TOALTSTACK"
            , wOpc "OP_ROT"
            , wOpc "OP_ROT"
            , .swap
            , wOpc "OP_SHA256"
            , .swap
            , wOpc "OP_SIZE"
            , wPushI (Int.ofNat WOTS_SIG_LEN)
            , wOpc "OP_EQUALVERIFY"
            , wPushI 0
            , wOpc "OP_0"
            , wPushI 3, wOpc "OP_ROLL"
            ]
            { stack := .vBytes pk :: .vBytes sig :: .vBytes msg :: tail
              altstack := alt, outputs := outs, props := props, preimage := pre } =
          .error .assertFailed := by
        unfold wOpc wPushI
        have hAsBytesV : ∀ b, asBytes? (.vBytes b) = some b := fun _ => rfl
        by_cases hSz0 : sig.size = 0
        · have hBytes0 : asBytes? (.vBigint (sig.size : Int)) = some ByteArray.empty := by
            rw [hSz0]; rfl
          simp only [runOps, stepNonIf, runOpcode, StackState.pop?, StackState.push, applySwap,
            applyRot, popN, asBytesNum?_vBytes, hBytes0, hAsBytesLen, hAsBytesV,
            asNonNegativeNatNum?_32, asInt?, liftBytesNumUnary, hGt32, ↓reduceIte,
            decide_eq_false hSigNe, Bool.false_eq_true]
        · have hAsBytesSig : asBytes? (.vBigint (sig.size : Int)) = none :=
            asBytes?_vBigint_ne_zero (by omega)
          simp only [runOps, stepNonIf, runOpcode, StackState.pop?, StackState.push, applySwap,
            applyRot, popN, asBytesNum?_vBytes, hAsBytesSig, hAsBytesLen, hAsBytesV,
            asNonNegativeNatNum?_32, asInt?, liftBytesNumUnary, hGt32, ↓reduceIte,
            decide_eq_false hSigNe, Bool.false_eq_true]
      rw [hPreErr]
      exact ⟨.assertFailed, rfl⟩
  · have hGt32 : 32 > pk.size := by omega
    have hPreErr :
        runOps
          [ wPushI 32, wOpc "OP_SPLIT"
          , wOpc "OP_TOALTSTACK"
          , wOpc "OP_ROT"
          , wOpc "OP_ROT"
          , .swap
          , wOpc "OP_SHA256"
          , .swap
          , wOpc "OP_SIZE"
          , wPushI (Int.ofNat WOTS_SIG_LEN)
          , wOpc "OP_EQUALVERIFY"
          , wPushI 0
          , wOpc "OP_0"
          , wPushI 3, wOpc "OP_ROLL"
          ]
          { stack := .vBytes pk :: .vBytes sig :: .vBytes msg :: tail
            altstack := alt, outputs := outs, props := props, preimage := pre } =
        .error (.unsupported "OP_SPLIT: index past end") := by
      unfold wOpc wPushI
      simp only [runOps, stepNonIf, runOpcode, StackState.pop?, StackState.push, popN,
        asBytesNum?, asBytes?, asNonNegativeNatNum?_32, hGt32, ↓reduceIte]
    rw [hPreErr]
    exact ⟨.unsupported "OP_SPLIT: index past end", rfl⟩

/-! ## 6. Equivalence with `Crypto.Spec.verifyWOTS` & Retired Axiom Replacement -/

private theorem decodeMinimalLE_byte_zero (u : UInt8) :
    Stack.decodeMinimalLE (ByteArray.mk #[u] ++ ByteArray.mk #[0x00]) = Int.ofNat u.toNat := by
  have hCat : ByteArray.mk #[u] ++ ByteArray.mk #[0x00] = ByteArray.mk #[u, 0x00] := by
    apply ba_ext_toList
    rw [ba_toList_append]
    simp [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
  rw [hCat]
  unfold Stack.decodeMinimalLE
  rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
  simp [Stack.decodeMagnitudeLE]

private theorem wotsByteNibbles_singleton (u : UInt8) :
    wotsByteNibbles (ByteArray.mk #[u]) = (Int.ofNat (u.toNat / 16), Int.ofNat (u.toNat % 16)) := by
  unfold wotsByteNibbles
  rw [decodeMinimalLE_byte_zero u]
  rfl

private theorem wotsRunChainSteps_eq_runChainFrom (pubSeed : ByteArray) (chainIdx : Nat) :
    ∀ (j d : Nat) (x : ByteArray),
      j + d ≤ 15 →
      wotsRunChainSteps pubSeed chainIdx j (Int.ofNat d) x =
        Crypto.Spec.WotsImpl.runChainFrom pubSeed chainIdx (j + d) x
  | j, 0, x, hLe => by
      unfold wotsRunChainSteps Crypto.Spec.WotsImpl.runChainFrom
      simp only [Nat.add_zero]
      by_cases hGe : j ≥ 15
      · simp [hGe]
      · simp only [hGe, ↓reduceIte, Int.ofNat_zero, ne_eq, not_true_eq_false]
        have hStep : wotsChainStep pubSeed chainIdx j x =
            Crypto.Spec.WotsImpl.chainStep pubSeed chainIdx j x := rfl
        rw [hStep]
        have hIH := wotsRunChainSteps_eq_runChainFrom pubSeed chainIdx (j + 1) 0
          (Crypto.Spec.WotsImpl.chainStep pubSeed chainIdx j x) (by omega)
        simpa using hIH
  | j, d + 1, x, hLe => by
      have hNotGe : ¬ (j ≥ 15) := by omega
      have hNe : (Int.ofNat (d + 1)) ≠ 0 := by
        intro h; exact Nat.succ_ne_zero d (Int.ofNat.inj h)
      unfold wotsRunChainSteps
      simp only [hNotGe, hNe, ↓reduceIte]
      have hSub : Int.ofNat (d + 1) - 1 = Int.ofNat d := by
        change ((d + 1 : Nat) : Int) - 1 = (d : Int); omega
      rw [hSub]
      have hIH := wotsRunChainSteps_eq_runChainFrom pubSeed chainIdx (j + 1) d x (by omega)
      simpa [show j + 1 + d = j + (d + 1) by omega] using hIH
termination_by j _ _ _ => 15 - j

/-- Helper loop concatenating message-chain endpoints `i .. 63`. -/
private def concatMsgEndpoints (pubSeed sig msgHash : ByteArray) : Nat → ByteArray → ByteArray
  | i, acc =>
      if i ≥ 64 then acc
      else concatMsgEndpoints pubSeed sig msgHash (i + 1)
             (acc ++ Crypto.Spec.WotsImpl.endpointAt pubSeed sig msgHash i)
termination_by i _ => 64 - i

private theorem concatMsgEndpoints_acc (pubSeed sig msgHash : ByteArray) :
    ∀ (i : Nat) (acc : ByteArray),
      concatMsgEndpoints pubSeed sig msgHash i acc =
        acc ++ concatMsgEndpoints pubSeed sig msgHash i ByteArray.empty
  | i, acc => by
      unfold concatMsgEndpoints
      split
      · apply ba_ext_toList; rw [ba_toList_append]
        have h0 : ByteArray.empty.toList = [] := by
          rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]; rfl
        rw [h0, List.append_nil]
      · rw [concatMsgEndpoints_acc pubSeed sig msgHash (i + 1)
              (acc ++ Crypto.Spec.WotsImpl.endpointAt pubSeed sig msgHash i)]
        rw [concatMsgEndpoints_acc pubSeed sig msgHash (i + 1)
              (ByteArray.empty ++ Crypto.Spec.WotsImpl.endpointAt pubSeed sig msgHash i)]
        apply ba_ext_toList
        have h0 : ByteArray.empty.toList = [] := by
          rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]; rfl
        simp [ba_toList_append, h0, List.append_assoc]
termination_by i _ => 64 - i

private theorem wotsMsgBytesGo_eq_spec (pubSeed sig msgHash : ByteArray)
    (hSig : sig.size = 2144) (hHash : msgHash.size = 32) :
    ∀ (byteIdx : Nat) (csumAcc : Nat) (endptAcc : ByteArray),
      byteIdx ≤ 32 →
      wotsMsgBytesGo pubSeed byteIdx
        (sig.extract (byteIdx * 64) sig.size)
        (Int.ofNat csumAcc)
        endptAcc
        (msgHash.extract byteIdx msgHash.size) =
      ( sig.extract 2048 sig.size
      , Int.ofNat (Crypto.Spec.WotsImpl.csumOfMsg.go msgHash (byteIdx * 2) csumAcc)
      , endptAcc ++ concatMsgEndpoints pubSeed sig msgHash (byteIdx * 2) ByteArray.empty )
  | byteIdx, csumAcc, endptAcc, hLe => by
      by_cases hGe : byteIdx ≥ 32
      · have hEq : byteIdx = 32 := by omega
        subst hEq
        unfold wotsMsgBytesGo Crypto.Spec.WotsImpl.csumOfMsg.go concatMsgEndpoints
        simp only [ge_iff_le, Nat.le_refl, ↓reduceIte]
        have hE : endptAcc ++ ByteArray.empty = endptAcc := by
          apply ba_ext_toList; rw [ba_toList_append]
          have h0 : ByteArray.empty.toList = [] := by
            rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]; rfl
          rw [h0, List.append_nil]
        rw [hE]
      · have hLt32 : byteIdx < 32 := by omega
        unfold wotsMsgBytesGo
        simp only [hGe, ↓reduceIte]
        have hByte :
            (if byteIdx < 31 then (msgHash.extract byteIdx msgHash.size).extract 0 1
             else msgHash.extract byteIdx msgHash.size) =
            ByteArray.mk #[msgHash.get! byteIdx] := by
          by_cases hLt31 : byteIdx < 31
          · simp only [hLt31, ↓reduceIte]
            rw [ba_extract_extract_tail msgHash byteIdx 0 1 (by omega), Nat.add_zero]
            exact ba_extract_1_eq_singleton msgHash byteIdx (by omega)
          · have hEq31 : byteIdx = 31 := by omega
            subst hEq31
            simp only [Nat.lt_irrefl, ↓reduceIte]
            exact ba_extract_31_32 msgHash hHash
        have hNextHash :
            (if byteIdx < 31 then
                (msgHash.extract byteIdx msgHash.size).extract 1 (msgHash.extract byteIdx msgHash.size).size
             else ByteArray.empty) =
            msgHash.extract (byteIdx + 1) msgHash.size := by
          by_cases hLt31 : byteIdx < 31
          · simp only [hLt31, ↓reduceIte]
            exact ba_extract_tail_tail msgHash byteIdx 1 (by omega)
          · have hEq31 : byteIdx = 31 := by omega
            subst hEq31
            simp only [Nat.lt_irrefl, ↓reduceIte]
            apply ba_ext_toList
            rw [ba_toList_extract, hHash]
            have h0 : ByteArray.empty.toList = [] := by
              rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]; rfl
            rw [h0]; simp
        have hPair :
            (if byteIdx < 31 then
              ((msgHash.extract byteIdx msgHash.size).extract 0 1,
               (msgHash.extract byteIdx msgHash.size).extract 1 (msgHash.extract byteIdx msgHash.size).size)
             else (msgHash.extract byteIdx msgHash.size, ByteArray.empty)) =
            (ByteArray.mk #[msgHash.get! byteIdx], msgHash.extract (byteIdx + 1) msgHash.size) := by
          by_cases hLt31 : byteIdx < 31
          · simp only [hLt31, ↓reduceIte] at hByte hNextHash ⊢
            exact Prod.ext hByte hNextHash
          · simp only [hLt31, ↓reduceIte] at hByte hNextHash ⊢
            exact Prod.ext hByte hNextHash
        rw [hPair]
        dsimp only
        rw [wotsByteNibbles_singleton]
        dsimp only
        let u := (msgHash.get! byteIdx).toNat
        have huLt : u < 256 := (msgHash.get! byteIdx).toNat_lt
        have hHiEq : u / 16 = Crypto.Spec.WotsImpl.digitAt msgHash (byteIdx * 2) := by
          unfold Crypto.Spec.WotsImpl.digitAt Crypto.Spec.WotsImpl.msgNibble Crypto.Spec.WotsImpl.byteAt
          simp only [show byteIdx * 2 < 64 by omega, show byteIdx * 2 / 2 = byteIdx by omega,
            show byteIdx * 2 % 2 = 0 by omega, show byteIdx < msgHash.size by omega, ↓reduceIte]
          rfl
        have hLoEq : u % 16 = Crypto.Spec.WotsImpl.digitAt msgHash (byteIdx * 2 + 1) := by
          unfold Crypto.Spec.WotsImpl.digitAt Crypto.Spec.WotsImpl.msgNibble Crypto.Spec.WotsImpl.byteAt
          simp only [show byteIdx * 2 + 1 < 64 by omega, show (byteIdx * 2 + 1) / 2 = byteIdx by omega,
            show ¬ ((byteIdx * 2 + 1) % 2 = 0) by omega, show byteIdx < msgHash.size by omega, ↓reduceIte]
          rfl
        have hSigChunk1 : (sig.extract (byteIdx * 64) sig.size).extract 0 32 =
            Crypto.Spec.WotsImpl.chunk32 sig ((byteIdx * 2) * 32) := by
          unfold Crypto.Spec.WotsImpl.chunk32
          rw [ba_extract_extract_tail sig (byteIdx * 64) 0 32 (by omega), Nat.add_zero]
          have h1 : byteIdx * 64 = byteIdx * 2 * 32 := by omega
          rw [h1]
        have hSigTail1 : (sig.extract (byteIdx * 64) sig.size).extract 32
            (sig.extract (byteIdx * 64) sig.size).size =
            sig.extract (byteIdx * 64 + 32) sig.size :=
          ba_extract_tail_tail sig (byteIdx * 64) 32 (by omega)
        have hSigChunk2 : (sig.extract (byteIdx * 64 + 32) sig.size).extract 0 32 =
            Crypto.Spec.WotsImpl.chunk32 sig ((byteIdx * 2 + 1) * 32) := by
          unfold Crypto.Spec.WotsImpl.chunk32
          rw [ba_extract_extract_tail sig (byteIdx * 64 + 32) 0 32 (by omega), Nat.add_zero]
          have h1 : byteIdx * 64 + 32 = (byteIdx * 2 + 1) * 32 := by omega
          rw [h1]
        have hSigTail2 : (sig.extract (byteIdx * 64 + 32) sig.size).extract 32
            (sig.extract (byteIdx * 64 + 32) sig.size).size =
            sig.extract ((byteIdx + 1) * 64) sig.size := by
          rw [ba_extract_tail_tail sig (byteIdx * 64 + 32) 32 (by omega)]
          have h1 : byteIdx * 64 + 32 + 32 = (byteIdx + 1) * 64 := by omega
          rw [h1]
        have hEp1 : wotsRunChainSteps pubSeed (byteIdx * 2) 0 (Int.ofNat (u / 16))
            (Crypto.Spec.WotsImpl.chunk32 sig ((byteIdx * 2) * 32)) =
            Crypto.Spec.WotsImpl.endpointAt pubSeed sig msgHash (byteIdx * 2) := by
          rw [wotsRunChainSteps_eq_runChainFrom pubSeed (byteIdx * 2) 0 (u / 16) _ (by omega),
              Nat.zero_add, hHiEq]
          rfl
        have hEp2 : wotsRunChainSteps pubSeed (byteIdx * 2 + 1) 0 (Int.ofNat (u % 16))
            (Crypto.Spec.WotsImpl.chunk32 sig ((byteIdx * 2 + 1) * 32)) =
            Crypto.Spec.WotsImpl.endpointAt pubSeed sig msgHash (byteIdx * 2 + 1) := by
          rw [wotsRunChainSteps_eq_runChainFrom pubSeed (byteIdx * 2 + 1) 0 (u % 16) _ (by omega),
              Nat.zero_add, hLoEq]
          rfl
        have hCsum1 : Int.ofNat csumAcc + (15 - Int.ofNat (u / 16)) =
            Int.ofNat (csumAcc + (15 - Crypto.Spec.WotsImpl.msgNibble msgHash (byteIdx * 2))) := by
          have hNib : Crypto.Spec.WotsImpl.msgNibble msgHash (byteIdx * 2) = u / 16 := by
            unfold Crypto.Spec.WotsImpl.msgNibble Crypto.Spec.WotsImpl.byteAt
            simp only [show byteIdx * 2 / 2 = byteIdx by omega, show byteIdx * 2 % 2 = 0 by omega,
              show byteIdx < msgHash.size by omega, ↓reduceIte]
            rfl
          rw [hNib]
          change (csumAcc : Int) + (15 - ((u / 16 : Nat) : Int)) = ((csumAcc + (15 - u / 16) : Nat) : Int)
          omega
        have hCsum2 :
            Int.ofNat (csumAcc + (15 - Crypto.Spec.WotsImpl.msgNibble msgHash (byteIdx * 2))) +
              (15 - Int.ofNat (u % 16)) =
            Int.ofNat (csumAcc + (15 - Crypto.Spec.WotsImpl.msgNibble msgHash (byteIdx * 2)) +
              (15 - Crypto.Spec.WotsImpl.msgNibble msgHash (byteIdx * 2 + 1))) := by
          have hNib : Crypto.Spec.WotsImpl.msgNibble msgHash (byteIdx * 2 + 1) = u % 16 := by
            unfold Crypto.Spec.WotsImpl.msgNibble Crypto.Spec.WotsImpl.byteAt
            simp only [show (byteIdx * 2 + 1) / 2 = byteIdx by omega,
              show ¬ ((byteIdx * 2 + 1) % 2 = 0) by omega,
              show byteIdx < msgHash.size by omega, ↓reduceIte]
            rfl
          rw [hNib]
          change ((csumAcc + (15 - Crypto.Spec.WotsImpl.msgNibble msgHash (byteIdx * 2)) : Nat) : Int) +
              (15 - ((u % 16 : Nat) : Int)) =
            ((csumAcc + (15 - Crypto.Spec.WotsImpl.msgNibble msgHash (byteIdx * 2)) + (15 - u % 16) : Nat) : Int)
          omega
        unfold wotsOneChainState
        dsimp only
        rw [hSigChunk1, hSigTail1, hEp1, hCsum1, hSigChunk2, hSigTail2, hEp2, hCsum2]
        have hIH := wotsMsgBytesGo_eq_spec pubSeed sig msgHash hSig hHash
          (byteIdx + 1)
          (csumAcc + (15 - Crypto.Spec.WotsImpl.msgNibble msgHash (byteIdx * 2)) +
            (15 - Crypto.Spec.WotsImpl.msgNibble msgHash (byteIdx * 2 + 1)))
          (endptAcc ++ Crypto.Spec.WotsImpl.endpointAt pubSeed sig msgHash (byteIdx * 2) ++
            Crypto.Spec.WotsImpl.endpointAt pubSeed sig msgHash (byteIdx * 2 + 1))
          (by omega)
        rw [hIH]
        have hCsumStep :
            Crypto.Spec.WotsImpl.csumOfMsg.go msgHash (byteIdx * 2) csumAcc =
            Crypto.Spec.WotsImpl.csumOfMsg.go msgHash ((byteIdx + 1) * 2)
              (csumAcc + (15 - Crypto.Spec.WotsImpl.msgNibble msgHash (byteIdx * 2)) +
                (15 - Crypto.Spec.WotsImpl.msgNibble msgHash (byteIdx * 2 + 1))) := by
          rw [Crypto.Spec.WotsImpl.csumOfMsg.go.eq_1]
          simp only [show ¬ (byteIdx * 2 ≥ 64) by omega, ↓reduceIte]
          rw [Crypto.Spec.WotsImpl.csumOfMsg.go.eq_1]
          simp only [show ¬ (byteIdx * 2 + 1 ≥ 64) by omega, ↓reduceIte,
            show byteIdx * 2 + 1 + 1 = (byteIdx + 1) * 2 by omega]
        have hGo64Step :
            concatMsgEndpoints pubSeed sig msgHash (byteIdx * 2) ByteArray.empty =
            Crypto.Spec.WotsImpl.endpointAt pubSeed sig msgHash (byteIdx * 2) ++
            Crypto.Spec.WotsImpl.endpointAt pubSeed sig msgHash (byteIdx * 2 + 1) ++
            concatMsgEndpoints pubSeed sig msgHash ((byteIdx + 1) * 2) ByteArray.empty := by
          rw [concatMsgEndpoints.eq_1]
          simp only [show ¬ (byteIdx * 2 ≥ 64) by omega, ↓reduceIte]
          rw [concatMsgEndpoints.eq_1]
          simp only [show ¬ (byteIdx * 2 + 1 ≥ 64) by omega, ↓reduceIte,
            show byteIdx * 2 + 1 + 1 = (byteIdx + 1) * 2 by omega]
          rw [concatMsgEndpoints_acc]
          apply ba_ext_toList
          have h0 : ByteArray.empty.toList = [] := by
            rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]; rfl
          simp [ba_toList_append, h0, List.append_assoc]
        rw [hCsumStep, hGo64Step]
        refine Prod.ext rfl (Prod.ext rfl ?_)
        apply ba_ext_toList
        simp [ba_toList_append, List.append_assoc]
termination_by byteIdx _ _ _ => 32 - byteIdx

private theorem concatMsgEndpoints_eq_concatEndpoints (pubSeed sig msgHash : ByteArray) :
    concatMsgEndpoints pubSeed sig msgHash 0 ByteArray.empty ++
      Crypto.Spec.WotsImpl.endpointAt pubSeed sig msgHash 64 ++
      Crypto.Spec.WotsImpl.endpointAt pubSeed sig msgHash 65 ++
      Crypto.Spec.WotsImpl.endpointAt pubSeed sig msgHash 66 =
    Crypto.Spec.WotsImpl.concatEndpoints pubSeed sig msgHash := by
  have hAux : ∀ (i : Nat) (acc : ByteArray), i ≤ 64 →
      concatMsgEndpoints pubSeed sig msgHash i acc ++
        Crypto.Spec.WotsImpl.endpointAt pubSeed sig msgHash 64 ++
        Crypto.Spec.WotsImpl.endpointAt pubSeed sig msgHash 65 ++
        Crypto.Spec.WotsImpl.endpointAt pubSeed sig msgHash 66 =
      Crypto.Spec.WotsImpl.concatEndpoints.go pubSeed sig msgHash i acc := by
    intro i
    induction hRem : 64 - i generalizing i with
    | zero =>
        intro acc hLe
        have hEq : i = 64 := by omega
        subst hEq
        unfold concatMsgEndpoints
        simp only [ge_iff_le, Nat.le_refl, ↓reduceIte]
        unfold Crypto.Spec.WotsImpl.concatEndpoints.go
        simp only [show ¬ (64 ≥ 67) by decide, ↓reduceIte]
        unfold Crypto.Spec.WotsImpl.concatEndpoints.go
        simp only [show ¬ (65 ≥ 67) by decide, ↓reduceIte]
        unfold Crypto.Spec.WotsImpl.concatEndpoints.go
        simp only [show ¬ (66 ≥ 67) by decide, ↓reduceIte]
        unfold Crypto.Spec.WotsImpl.concatEndpoints.go
        simp only [show (67 ≥ 67) by decide, ↓reduceIte]
    | succ k ih =>
        intro acc hLe
        unfold concatMsgEndpoints Crypto.Spec.WotsImpl.concatEndpoints.go
        simp only [show ¬ (i ≥ 64) by omega, show ¬ (i ≥ 67) by omega, ↓reduceIte]
        exact ih (i + 1) (by omega) _ (by omega)
  exact hAux 0 ByteArray.empty (by decide)

private theorem decide_toList_eq_decide_eq (a b : ByteArray) :
    decide (a.toList = b.toList) = decide (a = b) := by
  by_cases h : a = b
  · subst h; simp
  · have hL : a.toList ≠ b.toList := fun heq => h (ba_ext_toList heq)
    simp [h, hL]

private theorem wotsOneChainState_chunk (pubSeed sig endptAcc : ByteArray)
    (k d : Nat) (hSig : (k + 1) * 32 ≤ sig.size) (hd : d ≤ 15) :
    wotsOneChainState pubSeed k (sig.extract (k * 32) sig.size) 0 endptAcc (Int.ofNat d) =
    ( sig.extract ((k + 1) * 32) sig.size
    , 0 + (15 - Int.ofNat d)
    , endptAcc ++ Crypto.Spec.WotsImpl.runChainFrom pubSeed k d (Crypto.Spec.WotsImpl.chunk32 sig (k * 32)) ) := by
  unfold wotsOneChainState Crypto.Spec.WotsImpl.chunk32
  dsimp only
  have hC : (sig.extract (k * 32) sig.size).extract 0 32 = sig.extract (k * 32) (k * 32 + 32) := by
    rw [ba_extract_extract_tail sig (k * 32) 0 32 (by omega), Nat.add_zero]
  have hT : (sig.extract (k * 32) sig.size).extract 32 (sig.extract (k * 32) sig.size).size =
      sig.extract ((k + 1) * 32) sig.size := by
    rw [ba_extract_tail_tail sig (k * 32) 32 (by omega)]
    have hK : k * 32 + 32 = (k + 1) * 32 := by omega
    rw [hK]
  rw [hC, hT, wotsRunChainSteps_eq_runChainFrom pubSeed k 0 d _ (by omega), Nat.zero_add]

theorem verifyWOTS_eq_spec (msg sig pk : ByteArray)
    (hPk : pk.size = 64) (hSig : sig.size = 2144) (hHash : (sha256 msg).size = 32) :
    ANF.Eval.Crypto.verifyWOTS msg sig pk = Crypto.Spec.verifyWOTS msg sig pk := by
  have hPkRoot : pk.extract 32 pk.size = Crypto.Spec.WotsImpl.chunk32 pk 32 := by
    unfold Crypto.Spec.WotsImpl.chunk32; rw [hPk]
  have hSig0 : sig = sig.extract 0 sig.size := by
    apply ba_ext_toList; rw [ba_toList_extract]
    simp only [List.drop_zero, Nat.sub_zero]
    exact (List.take_of_length_le (by rw [ba_toList_length]; exact Nat.le_refl _)).symm
  have hHash0 : sha256 msg = (sha256 msg).extract 0 (sha256 msg).size := by
    apply ba_ext_toList; rw [ba_toList_extract]
    simp only [List.drop_zero, Nat.sub_zero]
    exact (List.take_of_length_le (by rw [ba_toList_length]; exact Nat.le_refl _)).symm
  have hMsg :
      wotsMsgBytesGo (pk.extract 0 32) 0 sig 0 ByteArray.empty (sha256 msg) =
      ( sig.extract (64 * 32) sig.size
      , Int.ofNat (Crypto.Spec.WotsImpl.csumOfMsg.go (sha256 msg) 0 0)
      , concatMsgEndpoints (pk.extract 0 32) sig (sha256 msg) 0 ByteArray.empty ) := by
    have h0 := wotsMsgBytesGo_eq_spec (pk.extract 0 32) sig (sha256 msg) hSig hHash 0 0 ByteArray.empty (by decide)
    rw [Nat.zero_mul, ← hSig0, ← hHash0] at h0
    have hEmptyL : ByteArray.empty ++ concatMsgEndpoints (pk.extract 0 32) sig (sha256 msg) 0 ByteArray.empty =
        concatMsgEndpoints (pk.extract 0 32) sig (sha256 msg) 0 ByteArray.empty := by
      apply ba_ext_toList; rw [ba_toList_append]
      have he : ByteArray.empty.toList = [] := by
        rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]; rfl
      rw [he, List.nil_append]
    rw [hEmptyL] at h0
    exact h0
  have hDivMod : ∀ (n a b : Nat),
      Int.tmod (Int.tdiv (Int.ofNat n) (Int.ofNat a)) (Int.ofNat b) = Int.ofNat (n / a % b) := by
    intro n a b; rfl
  have hMod : ∀ (n b : Nat),
      Int.tmod (Int.ofNat n) (Int.ofNat b) = Int.ofNat (n % b) := by
    intro n b; rfl
  have hd64 : Int.tmod (Int.tdiv (Int.ofNat (Crypto.Spec.WotsImpl.csumOfMsg.go (sha256 msg) 0 0)) 256) 16 =
      Int.ofNat (Crypto.Spec.WotsImpl.digitAt (sha256 msg) 64) := by
    unfold Crypto.Spec.WotsImpl.digitAt Crypto.Spec.WotsImpl.csumOfMsg
    simp only [show ¬ (64 < 64) by decide, ↓reduceIte]
    exact hDivMod _ 256 16
  have hd65 : Int.tmod (Int.tdiv (Int.ofNat (Crypto.Spec.WotsImpl.csumOfMsg.go (sha256 msg) 0 0)) 16) 16 =
      Int.ofNat (Crypto.Spec.WotsImpl.digitAt (sha256 msg) 65) := by
    unfold Crypto.Spec.WotsImpl.digitAt Crypto.Spec.WotsImpl.csumOfMsg
    simp only [show ¬ (65 < 64) by decide, ↓reduceIte]
    exact hDivMod _ 16 16
  have hd66 : Int.tmod (Int.ofNat (Crypto.Spec.WotsImpl.csumOfMsg.go (sha256 msg) 0 0)) 16 =
      Int.ofNat (Crypto.Spec.WotsImpl.digitAt (sha256 msg) 66) := by
    unfold Crypto.Spec.WotsImpl.digitAt Crypto.Spec.WotsImpl.csumOfMsg
    simp only [show ¬ (66 < 64) by decide, ↓reduceIte]
    exact hMod _ 16
  have hd64Le : Crypto.Spec.WotsImpl.digitAt (sha256 msg) 64 ≤ 15 := by
    unfold Crypto.Spec.WotsImpl.digitAt
    simp only [show ¬ (64 < 64) by decide, ↓reduceIte]; omega
  have hd65Le : Crypto.Spec.WotsImpl.digitAt (sha256 msg) 65 ≤ 15 := by
    unfold Crypto.Spec.WotsImpl.digitAt
    simp only [show ¬ (65 < 64) by decide, ↓reduceIte]; omega
  have hd66Le : Crypto.Spec.WotsImpl.digitAt (sha256 msg) 66 ≤ 15 := by
    unfold Crypto.Spec.WotsImpl.digitAt
    simp only [show ¬ (66 < 64) by decide, ↓reduceIte]; omega
  unfold ANF.Eval.Crypto.verifyWOTS Crypto.Spec.verifyWOTS
  dsimp only
  rw [hMsg]
  dsimp only
  rw [hd64, hd65, hd66,
      wotsOneChainState_chunk (pk.extract 0 32) sig _ 64 _ (by omega) hd64Le]
  dsimp only
  rw [wotsOneChainState_chunk (pk.extract 0 32) sig _ 65 _ (by omega) hd65Le]
  dsimp only
  rw [wotsOneChainState_chunk (pk.extract 0 32) sig _ 66 _ (by omega) hd66Le]
  dsimp only
  have hEp64 : Crypto.Spec.WotsImpl.runChainFrom (pk.extract 0 32) 64
      (Crypto.Spec.WotsImpl.digitAt (sha256 msg) 64)
      (Crypto.Spec.WotsImpl.chunk32 sig (64 * 32)) =
      Crypto.Spec.WotsImpl.endpointAt (pk.extract 0 32) sig (sha256 msg) 64 := rfl
  have hEp65 : Crypto.Spec.WotsImpl.runChainFrom (pk.extract 0 32) 65
      (Crypto.Spec.WotsImpl.digitAt (sha256 msg) 65)
      (Crypto.Spec.WotsImpl.chunk32 sig (65 * 32)) =
      Crypto.Spec.WotsImpl.endpointAt (pk.extract 0 32) sig (sha256 msg) 65 := rfl
  have hEp66 : Crypto.Spec.WotsImpl.runChainFrom (pk.extract 0 32) 66
      (Crypto.Spec.WotsImpl.digitAt (sha256 msg) 66)
      (Crypto.Spec.WotsImpl.chunk32 sig (66 * 32)) =
      Crypto.Spec.WotsImpl.endpointAt (pk.extract 0 32) sig (sha256 msg) 66 := rfl
  rw [hEp64, hEp65, hEp66,
      concatMsgEndpoints_eq_concatEndpoints (pk.extract 0 32) sig (sha256 msg),
      hPkRoot]
  have hPubSeed : pk.extract 0 32 = Crypto.Spec.WotsImpl.chunk32 pk 0 := rfl
  rw [hPubSeed]
  exact decide_toList_eq_decide_eq _ _

/-- Zero-axiom, kernel-checked replacement for the retired `Stack.Wots.runOps_wotsBodyOps_eq`
axiom: on all well-formed inputs (`pk.size = 64`, `sig.size = 2144`, `(sha256 msg).size = 32`),
`wotsBodyOps` computes `Crypto.Spec.verifyWOTS msg sig pk` and preserves arbitrary `tail` and `alt`. -/
theorem runOps_wotsBodyOps_eq
    (msg sig pubkey : ByteArray) (tail alt : List Value)
    (hPk : pubkey.size = 64) (hSig : sig.size = 2144) (hHash : (sha256 msg).size = 32) :
    runOps wotsBodyOps
      { stack := .vBytes pubkey :: .vBytes sig :: .vBytes msg :: tail, altstack := alt } =
    .ok { stack := .vBool (Crypto.Spec.verifyWOTS msg sig pubkey) :: tail, altstack := alt } := by
  rw [runOps_wotsBodyOps_valid _ msg sig pubkey tail alt rfl rfl (by omega) hSig (by omega),
      verifyWOTS_eq_spec msg sig pubkey hPk hSig hHash]

/-! ## 7. Unified `callBuiltin?` Simulation & Lowering Helpers -/

theorem runOps_wotsBodyOps_sim {msgV sigV pkV : Value} {rest : List Value} {s0 : StackState}
    (hMsg : valMatchesType msgV .tBytes)
    (hSig : valMatchesType sigV .tBytes)
    (hPk : valMatchesType pkV .tBytes)
    (hStk : s0.stack = pkV :: sigV :: msgV :: rest) :
    (∃ vRes, ANF.Eval.callBuiltin? "verifyWOTS" [msgV, sigV, pkV] = .ok (some vRes) ∧
             runOps wotsBodyOps s0 = .ok { s0 with stack := vRes :: rest } ∧
             valMatchesType vRes .tBool) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "verifyWOTS" [msgV, sigV, pkV] = .error e1 ∧
              runOps wotsBodyOps s0 = .error e2) := by
  cases msgV <;> try (simp [valMatchesType] at hMsg)
  cases sigV <;> try (simp [valMatchesType] at hSig)
  cases pkV <;> try (simp [valMatchesType] at hPk)
  rename_i m s p
  by_cases hValid : p.size ≥ 32 ∧ s.size = 2144 ∧ (sha256 m).size ≥ 31
  · left
    refine ⟨.vBool (ANF.Eval.Crypto.verifyWOTS m s p), ?_, ?_, trivial⟩
    · simp [ANF.Eval.callBuiltin?, Value.asBytes?, Pure.pure, Except.pure, hValid]
    · exact runOps_wotsBodyOps_valid s0 m s p rest s0.altstack hStk rfl hValid.1 hValid.2.1 hValid.2.2
  · right
    obtain ⟨err, hErr⟩ := runOps_wotsBodyOps_abort s0 m s p rest s0.altstack hStk rfl hValid
    refine ⟨.assertFailed, err, ?_, hErr⟩
    simp [ANF.Eval.callBuiltin?, Value.asBytes?, hValid]

theorem isStatefulBuiltinOverride_false_verifyWOTS :
    ANF.Eval.isStatefulBuiltinOverride "verifyWOTS" = false := by
  decide +kernel

theorem lowerValueP_call_verifyWOTS (progMethods : List ANF.ANFMethod) (props : List ANF.ANFProperty)
    (budget idx : Nat) (lu : List (String × Nat)) (outerProt lb : List String)
    (constInts : List (String × Int)) (sm : Lower.StackMap) (bn msg sig pk : String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lu outerProt lb constInts sm bn
      (.call "verifyWOTS" [msg, sig, pk]) rawSlots insideBranch arrayElems =
      let (argOps, sm3) := Lower.lowerArgsLive idx lu outerProt [msg, sig, pk] sm [msg, sig, pk]
      (argOps ++ wotsBodyOps, (sm3.popN 3).push bn, lb) := by
  have hExt : ("verifyWOTS" : String).startsWith "extract" = false := by decide +kernel
  unfold Lower.lowerValueP Lower.isExtractor
  simp only [hExt, String.reduceEq, decide_false, Bool.or_false, Bool.false_eq_true, ↓reduceIte]
  simp only [Lower.lowerVerifyWotsOpsLive, Lower.lowerArgsLive, List.append_nil, List.append_assoc]

end WotsProof
end CompSim
end RunarVerification.Stack
