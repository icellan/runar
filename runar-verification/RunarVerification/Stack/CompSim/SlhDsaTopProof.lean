import RunarVerification.Stack.CompSim.SlhDsaProof
import RunarVerification.Stack.Lower
import RunarVerification.Stack.CompSim.TrackerSim

/-!
# Compositional Simulation — SLH-DSA Top-Level Verifier (`SlhDsaTopProof`)

Zero-axiom, zero-`sorry`, zero-`native_decide` top-level parametric simulation
of `Stack.SlhDsa.emitVerifySLHDSABody` across all 6 FIPS 205 SHA-2 parameter
sets (`SHA2_128s`, `SHA2_128f`, `SHA2_192s`, `SHA2_192f`, `SHA2_256s`,
`SHA2_256f`), discharging and replacing all 6 retired
`Stack.SlhDsa.runOps_emitVerifySLHDSABody_SHA2_*_eq` axioms.

Also proves:
* `noFlatIfTokens_emitVerifySLHDSABody` for all 6 parameter sets,
* `isStatefulBuiltinOverride_false_slhDsa`,
* `lowerValueP_call_slhDsa`,
* unified `callBuiltin?` simulation theorems for `CryptoDispatch`.
-/

namespace RunarVerification.Stack
namespace CompSim
namespace SlhDsaTopProof

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.ANF.Eval.Crypto (sha256 SlhDsaParams)
open RunarVerification.ANF.Eval.Crypto.SlhDsa
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.SlhDsa
open RunarVerification.Stack.CompSim.SlhDsaProof

private theorem toArray_toList {α : Type} (l : List α) : l.toArray.toList = l := rfl
private theorem arr_mk_toList {α : Type} (l : List α) : (Array.mk l).toList = l := rfl

private theorem int_shiftLeft_one_eq_nat (k : Nat) :
    ((1 : Int) <<< k) = ((1 <<< k : Nat) : Int) := by
  rw [Int.shiftLeft_eq, Nat.shiftLeft_eq]
  simp

/-! ## §8a. Basic Helpers (`reverseNBytes?`, power-of-two, string prefix disjointness) -/

private theorem num2binEncode?_zero_one_top :
    num2binEncode? 0 1 = some (ByteArray.mk #[0]) := by
  unfold num2binEncode? padToSize
  simp only [↓reduceIte]
  apply congrArg some
  apply ba_eq_of_toList_eq
  rw [ba_toList_append, ba_toList_mk, ba_toList_mk]
  have hE : ByteArray.empty.1.toList = [] := rfl
  have hS : ByteArray.empty.size = 0 := rfl
  rw [hE, hS]
  rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
  simp

private theorem pow2_int_ne_zero_top (k : Nat) : ((1 <<< k : Nat) : Int) ≠ 0 := by
  have h : 1 <<< k = 2 ^ k := by simp [Nat.shiftLeft_eq]
  rw [h]
  have hPos : 0 < 2 ^ k := Nat.two_pow_pos k
  omega

private theorem pow2_int_ne_zero_int (k : Nat) : ((1 : Int) <<< k) ≠ 0 := by
  rw [int_shiftLeft_one_eq_nat]
  exact pow2_int_ne_zero_top k

private theorem reverseBytes_singleton (b : ByteArray) (hSz : b.size = 1) :
    reverseBytes b = b := by
  unfold reverseBytes
  apply ba_eq_of_toList_eq
  rw [ba_toList_mk]
  have hLen : b.toList.length = 1 := by rw [ba_length_toList]; exact hSz
  cases hL : b.toList with
  | nil => simp [hL] at hLen
  | cons x xs =>
      cases xs with
      | nil => simp
      | cons _ _ => simp [hL] at hLen

private theorem runOps_emitReverseN_le2 (n : Nat) (hLe2 : n ≤ 2)
    (b : ByteArray) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes b :: rest) :
    RunOptMatch (runOps (if n > 1 then emitReverseN n else []) s)
      (reverseNBytes? n b)
      (fun rev => { s with stack := .vBytes rev :: rest }) := by
  unfold reverseNBytes?
  by_cases hGt : n > 1
  · have hn2 : n = 2 := by omega
    subst hn2
    simp only [show (2 : Nat) > 1 by decide, show ¬((2 : Nat) ≤ 1) by decide, ↓reduceIte]
    have hRev2 : emitReverseN 2 = [.push (.bigint 1), .opcode "OP_SPLIT", .swap, .opcode "OP_CAT"] := rfl
    rw [hRev2]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 1 s)]
    by_cases h1 : 1 ≤ b.size
    · simp only [h1, ↓reduceIte]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_split_ok b 1 rest _ (by simp [hStk]) h1)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
      rw [Stack.Eval.runOps_nil]
      dsimp only
      have hSz1 : (b.extract 0 1).size = 1 := extract_size_le b 0 1 h1 (Nat.zero_le _)
      rw [show (2 - 1 : Nat) = 1 from rfl, reverseBytes_singleton (b.extract 0 1) hSz1]
      rfl
    · simp only [h1, ↓reduceIte]
      obtain ⟨e, he⟩ := step_split_err b 1 rest
        { s with stack := .vBigint 1 :: .vBytes b :: rest } rfl (by omega)
      have hSt : ({ s with stack := .vBigint 1 :: s.stack } : StackState) =
          { s with stack := .vBigint 1 :: .vBytes b :: rest } := by rw [hStk]
      rw [hSt, Stack.Eval.runOps_cons_nonIf_eq _ _ _ (fun _ _ h => by cases h), he]
      exact ⟨e, rfl⟩
  · have hLe1 : n ≤ 1 := by omega
    simp only [hGt, hLe1, ↓reduceIte, Stack.Eval.runOps_nil, RunOptMatch]
    cases s; simp only at hStk; subst hStk; rfl

private theorem str_append_ne_of_prefix {p s t : String}
    (h : p.toList ≠ t.toList.take p.toList.length) :
    p ++ s ≠ t := by
  intro hEq
  apply h
  have hL := congrArg String.toList hEq
  simp only [String.toList_append] at hL
  rw [← hL, List.take_left]

private theorem str_append_ne_of_prefix2 {p1 s1 p2 s2 : String}
    (hLen : p1.toList.length = p2.toList.length)
    (hNe : p1.toList ≠ p2.toList) :
    p1 ++ s1 ≠ p2 ++ s2 := by
  intro hEq
  apply hNe
  have hL := congrArg String.toList hEq
  simp only [String.toList_append] at hL
  have hT := congrArg (List.take p1.toList.length) hL
  rw [List.take_left, hLen, List.take_left] at hT
  exact hT

private theorem str_append_ne_of_head {p1 s1 p2 s2 : String}
    (hNe : p1.toList.head? ≠ p2.toList.head?) (hP1 : p1.toList ≠ []) (hP2 : p2.toList ≠ []) :
    p1 ++ s1 ≠ p2 ++ s2 := by
  intro hEq
  apply hNe
  have hL := congrArg (fun x => x.toList.head?) hEq
  simp only [String.toList_append] at hL
  cases h1 : p1.toList with
  | nil => exact absurd h1 hP1
  | cons c1 cs1 =>
      cases h2 : p2.toList with
      | nil => exact absurd h2 hP2
      | cons c2 cs2 =>
          simp only [h1, h2, List.cons_append, List.head?_cons] at hL ⊢
          exact hL

private theorem s_prefix_ne (p : String) (k : Nat) (t : String)
    (h : p.toList ≠ t.toList.take p.toList.length) :
    p ++ toString k ≠ t :=
  str_append_ne_of_prefix h

private theorem s_prefix_ne_head (p1 p2 : String) (k1 k2 : Nat)
    (hNe : p1.toList.head? ≠ p2.toList.head?)
    (hP1 : p1.toList ≠ []) (hP2 : p2.toList ≠ []) :
    p1 ++ toString k1 ≠ p2 ++ toString k2 :=
  str_append_ne_of_head hNe hP1 hP2

private theorem root_ne_fixed (k : Nat) :
    (s!"root{k}" ≠ "msg") ∧ (s!"root{k}" ≠ "pkSeed") ∧ (s!"root{k}" ≠ "pkRoot") ∧
    (s!"root{k}" ≠ "_pkSeedPad") ∧ (s!"root{k}" ≠ "R") ∧ (s!"root{k}" ≠ "treeIdx") ∧
    (s!"root{k}" ≠ "leafIdx") ∧ (s!"root{k}" ≠ "treeAddr8") ∧ (s!"root{k}" ≠ "keypair4") ∧
    (s!"root{k}" ≠ "htSigRest") ∧ (s!"root{k}" ≠ "_psp") ∧ (s!"root{k}" ≠ "_ta") ∧
    (s!"root{k}" ≠ "_kp") := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
    exact s_prefix_ne "root" k _ (by decide)

/-! ## §8b. Tracker Structural Decomposition of `emitVerifySLHDSABody` -/

private def nmLayer0List : List (Option String) :=
  [some "msg", some "pkSeed", some "pkRoot", some "_pkSeedPad", some "R",
   some "treeIdx", some "leafIdx", some "treeAddr8", some "keypair4",
   some "htSigRest", some "forsPk"]

private def nmAfterList (rootName : String) : List (Option String) :=
  [some "msg", some "pkSeed", some "pkRoot", some "_pkSeedPad", some "R",
   some "treeIdx", some "treeAddr8", some "keypair4", some "htSigRest", some rootName]

private def nmLayerSuccList (curName : String) : List (Option String) :=
  [some "msg", some "pkSeed", some "pkRoot", some "_pkSeedPad", some "R",
   some "htSigRest", some curName, some "leafIdx", some "treeIdx",
   some "treeAddr8", some "keypair4"]

private def nmLayer0 : Array (Option String) := nmLayer0List.toArray
private def nmAfter (rootName : String) : Array (Option String) := (nmAfterList rootName).toArray
private def nmLayerSucc (curName : String) : Array (Option String) := (nmLayerSuccList curName).toArray

private theorem arr_push_toArray (l : List (Option String)) (x : Option String) :
    l.toArray.push x = (l ++ [x]).toArray := by simp
private theorem arr_pop_toArray (l : List (Option String)) :
    l.toArray.pop = l.dropLast.toArray := by simp
private theorem arr_size_toArray (l : List (Option String)) :
    l.toArray.size = l.length := by simp
private theorem arr_eraseIdx_toArray (l : List (Option String)) (i : Nat) :
    l.toArray.eraseIdxIfInBounds i = (l.eraseIdx i).toArray := by
  apply Array.toList_inj.mp
  by_cases hi : i < l.length
  · simp [Array.eraseIdxIfInBounds, hi]
  · have hGe : l.length ≤ i := Nat.not_lt.mp hi
    simp [Array.eraseIdxIfInBounds, hi, List.eraseIdx_of_length_le hGe]
private theorem list_set_of_length_le {α : Type} :
    ∀ (l : List α) (i : Nat) (x : α), l.length ≤ i → l.set i x = l
  | [], _, _, _ => rfl
  | _ :: _, 0, _, h => by simp at h
  | a :: l, i + 1, x, h => by
      simp only [List.set_cons_succ]
      rw [list_set_of_length_le l i x (by simp at h; omega)]
private theorem arr_set!_toArray (l : List (Option String)) (i : Nat) (x : Option String) :
    l.toArray.set! i x = (l.set i x).toArray := by
  apply Array.toList_inj.mp
  by_cases hi : i < l.length
  · simp [Array.set!, Array.setIfInBounds, hi]
  · have hGe : l.length ≤ i := Nat.not_lt.mp hi
    simp [Array.set!, Array.setIfInBounds, hi, list_set_of_length_le l i x hGe]
private theorem arr_get!_toArray (l : List (Option String)) (i : Nat) :
    l.toArray[i]! = l[i]! := by
  by_cases hi : i < l.length
  · simp [getElem!_pos, hi]
  · simp [getElem!_neg, hi]
private theorem popMany_toArray (l : List (Option String)) :
    ∀ k, Tracker.popMany l.toArray k = (l.take (l.length - k)).toArray
  | 0 => by simp [Tracker.popMany]
  | k + 1 => by
      simp only [Tracker.popMany, arr_pop_toArray, popMany_toArray]
      congr 1
      rw [List.dropLast_eq_take, List.take_take]
      simp [List.length_take]; omega

private theorem list_getElem!_zero (a : Option String) (l : List (Option String)) :
    (a :: l)[0]! = a := rfl
private theorem list_getElem!_succ (a : Option String) (l : List (Option String)) (n : Nat) :
    (a :: l)[n + 1]! = l[n]! := rfl
private theorem list_dropLast_nil : ([] : List (Option String)).dropLast = [] := rfl
private theorem list_dropLast_one (a : Option String) : [a].dropLast = [] := rfl
private theorem list_dropLast_cons2 (a b : Option String) (l : List (Option String)) :
    (a :: b :: l).dropLast = a :: (b :: l).dropLast := rfl
private theorem list_eraseIdx_zero (a : Option String) (l : List (Option String)) :
    (a :: l).eraseIdx 0 = l := rfl
private theorem list_eraseIdx_succ (a : Option String) (l : List (Option String)) (n : Nat) :
    (a :: l).eraseIdx (n + 1) = a :: l.eraseIdx n := rfl
private theorem list_set_zero (a x : Option String) (l : List (Option String)) :
    (a :: l).set 0 x = x :: l := rfl
private theorem list_set_succ (a x : Option String) (l : List (Option String)) (n : Nat) :
    (a :: l).set (n + 1) x = a :: l.set n x := rfl
private theorem list_take_zero (l : List (Option String)) : l.take 0 = [] := rfl
private theorem list_take_succ (a : Option String) (l : List (Option String)) (n : Nat) :
    (a :: l).take (n + 1) = a :: l.take n := rfl
private theorem array_empty_toList : (#[] : Array StackOp).toList = [] := rfl
private theorem arr_toList_toArray (l : List (Option String)) : l.toArray.toList = l := rfl
private theorem arr_toList_toArray_ops (l : List StackOp) : l.toArray.toList = l := rfl
private theorem nat_ge_iff_not_lt (a b : Nat) : (a ≥ b) ↔ ¬(a < b) := Nat.not_lt.symm
private theorem opt_beq_some (a b : String) : (some a == some b) = decide (a = b) := by
  show (a == b) = decide (a = b)
  cases h : a == b
  · simp [beq_eq_false_iff_ne.mp h]
  · simp [beq_iff_eq.mp h]
private theorem opt_beq_none_some (b : String) : (none == some b) = false := rfl

private def phase0to6Ops (p : Stack.SlhDsa.Params) : List StackOp :=
  let { n, h, hp, k, a, d, len, .. } := p
  let forsSigLen := k * (1 + a) * n
  let xmssSigLen := (len + hp) * n
  let mdLen      := (k * a + 7) / 8
  let treeIdxLen := (h - hp + 7) / 8
  let leafIdxLen := (hp + 7) / 8
  let digestLen  := mdLen + treeIdxLen + leafIdxLen
  let expectedSigLen := n + forsSigLen + d * xmssSigLen
  -- §0. check sig len
  [ .swap
  , .opcode "OP_SIZE", .push (.bigint (Int.ofNat expectedSigLen)), .opcode "OP_EQUALVERIFY"
  -- §1. split pubkey -> pkSeed, pkRoot; build _pkSeedPad
  , .swap, .push (.bigint (Int.ofNat n)), .opcode "OP_SPLIT"
  , .over, .push (.bytes (zerosN (64 - n))), .opcode "OP_CAT"
  -- §2. split sig -> R, sigRest
  , .roll 3, .push (.bigint (Int.ofNat n)), .opcode "OP_SPLIT"
  -- §3. Hmsg
  , .over, .pickStruct 5, .pickStruct 3, .pickStruct 7, .pickStruct 7, .pickStruct 10 ]
  ++ emitSLHHmsg digestLen
  -- §4. split digest -> md, _treeBytes, _leafBytes
  ++ [ .push (.bigint (Int.ofNat mdLen)), .opcode "OP_SPLIT"
     , .push (.bigint (Int.ofNat treeIdxLen)), .opcode "OP_SPLIT"
     -- parseTreeIdx
     , .swap ]
  ++ (if treeIdxLen > 1 then emitReverseN treeIdxLen else [])
  ++ [ .push (.bigint 0), .push (.bigint 1), .opcode "OP_NUM2BIN", .opcode "OP_CAT",
       .opcode "OP_BIN2NUM", .push (.bigint (1 <<< (h - hp))), .opcode "OP_MOD"
     -- parseLeafIdx
     , .swap ]
  ++ (if leafIdxLen > 1 then emitReverseN leafIdxLen else [])
  ++ [ .push (.bigint 0), .push (.bigint 1), .opcode "OP_NUM2BIN", .opcode "OP_CAT",
       .opcode "OP_BIN2NUM", .push (.bigint (1 <<< hp)), .opcode "OP_MOD"
     -- §4b. treeAddr8, keypair4
     , .over ]
  ++ (if decide (h - hp ≥ 64) then
        [.push (.bigint 9), .opcode "OP_NUM2BIN", .push (.bigint 8), .opcode "OP_SPLIT", .drop]
      else [.push (.bigint 8), .opcode "OP_NUM2BIN"])
  ++ emitReverseN 8
  ++ [ .over, .push (.bigint 4), .opcode "OP_NUM2BIN" ]
  ++ emitReverseN 4
  -- §5. split sigRest -> forsSig, htSigRest
  ++ [ .roll 5, .push (.bigint (Int.ofNat forsSigLen)), .opcode "OP_SPLIT"
     -- §6. FORS
     , .pickStruct 8, .pickStruct 4, .pickStruct 4, .roll 4, .roll 9 ]
  ++ emitSLHFors p
  ++ [ .opcode "OP_TOALTSTACK", .drop, .drop, .drop, .opcode "OP_FROMALTSTACK" ]

private def hypertreeLayer0Ops (p : Stack.SlhDsa.Params) : List StackOp :=
  let { n, len, hp, .. } := p
  let xmssSigLen := (len + hp) * n
  let wotsBytes := len * n
  [ .swap, .push (.bigint (Int.ofNat xmssSigLen)), .opcode "OP_SPLIT"
  , .swap, .push (.bigint (Int.ofNat wotsBytes)), .opcode "OP_SPLIT"
  , .pickStruct 9, .pickStruct 6, .pickStruct 6, .roll 4, .roll 6 ]
  ++ emitSLHWotsAll p 0
  ++ [ .opcode "OP_TOALTSTACK", .drop, .drop, .drop, .opcode "OP_FROMALTSTACK"
     , .pickStruct 8, .pickStruct 5, .pickStruct 5, .roll 8, .roll 5, .roll 5 ]
  ++ emitSLHMerkle p 0
  ++ [ .opcode "OP_TOALTSTACK", .drop, .drop, .drop, .opcode "OP_FROMALTSTACK" ]

private def hypertreeLayerSuccOps (p : Stack.SlhDsa.Params) (layer : Nat) : List StackOp :=
  let { n, len, hp, .. } := p
  let xmssSigLen := (len + hp) * n
  let wotsBytes := len * n
  [ .roll 5, .push (.bigint (Int.ofNat xmssSigLen)), .opcode "OP_SPLIT"
  , .swap, .push (.bigint (Int.ofNat wotsBytes)), .opcode "OP_SPLIT"
  , .pickStruct 9, .pickStruct 5, .pickStruct 5, .roll 4, .roll 10 ]
  ++ emitSLHWotsAll p layer
  ++ [ .opcode "OP_TOALTSTACK", .drop, .drop, .drop, .opcode "OP_FROMALTSTACK"
     , .pickStruct 8, .pickStruct 5, .pickStruct 5, .roll 9, .roll 5, .roll 5 ]
  ++ emitSLHMerkle p layer
  ++ [ .opcode "OP_TOALTSTACK", .drop, .drop, .drop, .opcode "OP_FROMALTSTACK" ]

private def updateLayerOps (hp : Nat) : List StackOp :=
  [ .roll 4, .dup
  , .push (.bigint (1 <<< hp)), .opcode "OP_MOD"
  , .swap
  , .push (.bigint (1 <<< hp)), .opcode "OP_DIV"
  , .roll 5, .drop
  , .dup, .push (.bigint 8), .opcode "OP_NUM2BIN" ]
  ++ emitReverseN 8
  ++ [ .roll 5, .drop
     , .pickStruct 2, .push (.bigint 4), .opcode "OP_NUM2BIN" ]
  ++ emitReverseN 4

private def hyperLoopOps (p : Stack.SlhDsa.Params) (layer : Nat) : List StackOp :=
  if layer ≥ p.d then []
  else
    let layerOps := if layer = 0 then hypertreeLayer0Ops p else hypertreeLayerSuccOps p layer
    let updOps := if layer < p.d - 1 then updateLayerOps p.hp else []
    layerOps ++ updOps ++ hyperLoopOps p (layer + 1)
termination_by p.d - layer

private def epilogueOps : List StackOp :=
  [ .roll 7, .opcode "OP_EQUAL", .opcode "OP_TOALTSTACK"
  -- drop msg(7), R(4), pkSeed(5), htSigRest(0), treeIdx(2=rot), _pkSeedPad(2=rot), treeAddr8(1=swap), keypair4(0)
  , .roll 7, .drop
  , .roll 4, .drop
  , .roll 5, .drop
  , .drop
  , .rot, .drop
  , .rot, .drop
  , .swap, .drop
  , .drop
  , .opcode "OP_FROMALTSTACK" ]

private def nmAfterHmsgList : List (Option String) :=
  [some "msg", some "pkSeed", some "pkRoot", some "_pkSeedPad", some "R", some "sigRest", some "digest"]

private def phase0to3Ops (p : Stack.SlhDsa.Params) : List StackOp :=
  let { n, h, hp, k, a, d, len, .. } := p
  let forsSigLen := k * (1 + a) * n
  let xmssSigLen := (len + hp) * n
  let mdLen      := (k * a + 7) / 8
  let treeIdxLen := (h - hp + 7) / 8
  let leafIdxLen := (hp + 7) / 8
  let digestLen  := mdLen + treeIdxLen + leafIdxLen
  let expectedSigLen := n + forsSigLen + d * xmssSigLen
  [ .swap
  , .opcode "OP_SIZE", .push (.bigint (Int.ofNat expectedSigLen)), .opcode "OP_EQUALVERIFY"
  , .swap, .push (.bigint (Int.ofNat n)), .opcode "OP_SPLIT"
  , .over, .push (.bytes (zerosN (64 - n))), .opcode "OP_CAT"
  , .roll 3, .push (.bigint (Int.ofNat n)), .opcode "OP_SPLIT"
  , .over, .pickStruct 5, .pickStruct 3, .pickStruct 7, .pickStruct 7, .pickStruct 10 ]
  ++ emitSLHHmsg digestLen

private def phase4to6Ops (p : Stack.SlhDsa.Params) : List StackOp :=
  let { n, h, hp, k, a, .. } := p
  let forsSigLen := k * (1 + a) * n
  let mdLen      := (k * a + 7) / 8
  let treeIdxLen := (h - hp + 7) / 8
  let leafIdxLen := (hp + 7) / 8
  [ .push (.bigint (Int.ofNat mdLen)), .opcode "OP_SPLIT"
  , .push (.bigint (Int.ofNat treeIdxLen)), .opcode "OP_SPLIT"
  , .swap ]
  ++ (if treeIdxLen > 1 then emitReverseN treeIdxLen else [])
  ++ [ .push (.bigint 0), .push (.bigint 1), .opcode "OP_NUM2BIN", .opcode "OP_CAT",
       .opcode "OP_BIN2NUM", .push (.bigint (1 <<< (h - hp))), .opcode "OP_MOD"
     , .swap ]
  ++ (if leafIdxLen > 1 then emitReverseN leafIdxLen else [])
  ++ [ .push (.bigint 0), .push (.bigint 1), .opcode "OP_NUM2BIN", .opcode "OP_CAT",
       .opcode "OP_BIN2NUM", .push (.bigint (1 <<< hp)), .opcode "OP_MOD"
     , .over ]
  ++ (if decide (h - hp ≥ 64) then
        [.push (.bigint 9), .opcode "OP_NUM2BIN", .push (.bigint 8), .opcode "OP_SPLIT", .drop]
      else [.push (.bigint 8), .opcode "OP_NUM2BIN"])
  ++ emitReverseN 8
  ++ [ .over, .push (.bigint 4), .opcode "OP_NUM2BIN" ]
  ++ emitReverseN 4
  ++ [ .roll 5, .push (.bigint (Int.ofNat forsSigLen)), .opcode "OP_SPLIT"
     , .pickStruct 8, .pickStruct 4, .pickStruct 4, .roll 4, .roll 9 ]
  ++ emitSLHFors p
  ++ [ .opcode "OP_TOALTSTACK", .drop, .drop, .drop, .opcode "OP_FROMALTSTACK" ]

private theorem tracker_phase0to3 (p : Stack.SlhDsa.Params) (hnLt : p.n < 64) :
    let { n, h, hp, k, a, d, len, .. } := p
    let forsSigLen := k * (1 + a) * n
    let xmssSigLen := (len + hp) * n
    let mdLen      := (k * a + 7) / 8
    let treeIdxLen := (h - hp + 7) / 8
    let leafIdxLen := (hp + 7) / 8
    let digestLen  := mdLen + treeIdxLen + leafIdxLen
    let expectedSigLen := n + forsSigLen + d * xmssSigLen
    let t : Tracker := Tracker.init [some "msg", some "sig", some "pubkey"]
    let t := t.toTop "sig"
    let t := t.rawBlock 1 (some "sig")
      [.opcode "OP_SIZE", .push (.bigint (Int.ofNat expectedSigLen)), .opcode "OP_EQUALVERIFY"]
    let t := t.toTop "pubkey"
    let t := t.pushInt none (Int.ofNat n)
    let t := t.split (some "pkSeed") (some "pkRoot")
    let t := t.copyToTop "pkSeed" (some "_psp")
    let t :=
      if 64 - n > 0 then
        let t := t.pushBytes none (zerosN (64 - n))
        t.cat (some "_pkSeedPad")
      else
        t.rename (some "_pkSeedPad")
    let t := t.toTop "sig"
    let t := t.pushInt none (Int.ofNat n)
    let t := t.split (some "R") (some "sigRest")
    let t := applyHmsg t n digestLen
    t.nm = nmAfterHmsgList.toArray ∧ t.ops.toList = phase0to3Ops p := by
  have h64 : 64 - p.n > 0 := by omega
  dsimp only
  simp only [h64, ↓reduceIte, applyHmsg, phase0to3Ops, nmAfterHmsgList]
  generalize emitSLHHmsg ((p.k * p.a + 7) / 8 + (p.h - p.hp + 7) / 8 + (p.hp + 7) / 8) = bHmsg
  simp only [Tracker.init, Tracker.toTop, Tracker.copyToTop, Tracker.findDepth,
    Tracker.roll, Tracker.pick, Tracker.dup, Tracker.over, Tracker.swap, Tracker.rot,
    Tracker.pushInt, Tracker.pushBytes, Tracker.split, Tracker.cat, Tracker.rawBlock,
    Tracker.emit, Tracker.findDepthList,
    arr_push_toArray, arr_pop_toArray, arr_size_toArray, arr_eraseIdx_toArray,
    arr_set!_toArray, arr_get!_toArray, popMany_toArray, arr_toList_toArray, arr_toList_toArray_ops,
    list_getElem!_zero, list_getElem!_succ,
    list_dropLast_nil, list_dropLast_one, list_dropLast_cons2,
    list_eraseIdx_zero, list_eraseIdx_succ,
    list_set_zero, list_set_succ,
    list_take_zero, list_take_succ,
    List.reverse_cons, List.reverse_nil, List.length_cons, List.length_nil,
    Array.toList_push, Array.toList_append, array_empty_toList,
    List.append_assoc, List.cons_append, List.nil_append, List.append_nil,
    nat_ge_iff_not_lt, Nat.reduceAdd, Nat.reduceSub, Nat.reduceLT, not_false_eq_true, not_true_eq_false,
    opt_beq_some, opt_beq_none_some, eq_self, String.reduceEq, decide_false, decide_true,
    Bool.false_eq_true, ↓reduceIte]
  exact ⟨trivial, trivial⟩

private theorem tracker_phase4to6 (p : Stack.SlhDsa.Params) (ops : Array StackOp) :
    let { n, h, hp, k, a, .. } := p
    let forsSigLen := k * (1 + a) * n
    let mdLen      := (k * a + 7) / 8
    let treeIdxLen := (h - hp + 7) / 8
    let leafIdxLen := (hp + 7) / 8
    let t : Tracker := { nm := nmAfterHmsgList.toArray, ops := ops }
    let t := t.toTop "digest"
    let t := t.pushInt none (Int.ofNat mdLen)
    let t := t.split (some "md") (some "_drest")
    let t := t.toTop "_drest"
    let t := t.pushInt none (Int.ofNat treeIdxLen)
    let t := t.split (some "_treeBytes") (some "_leafBytes")
    let t := parseTreeIdx t treeIdxLen (h - hp)
    let t := parseLeafIdx t leafIdxLen hp
    let t := computeTreeAddr8 t (decide (h - hp ≥ 64))
    let t := computeKeypair4 t
    let t := t.toTop "sigRest"
    let t := t.pushInt none (Int.ofNat forsSigLen)
    let t := t.split (some "forsSig") (some "htSigRest")
    let t := applyForsBlock t p
    t.nm = nmLayer0 ∧ t.ops.toList = ops.toList ++ phase4to6Ops p := by
  dsimp only
  simp only [parseTreeIdx, parseLeafIdx, computeTreeAddr8, computeKeypair4, applyForsBlock,
    phase4to6Ops, nmAfterHmsgList, nmLayer0, nmLayer0List]
  generalize emitSLHFors p = bFors
  generalize emitReverseN ((p.h - p.hp + 7) / 8) = bRevT
  generalize emitReverseN ((p.hp + 7) / 8) = bRevL
  generalize emitReverseN 8 = bRev8
  generalize emitReverseN 4 = bRev4
  simp only [Tracker.toTop, Tracker.copyToTop, Tracker.findDepth,
    Tracker.roll, Tracker.pick, Tracker.dup, Tracker.over, Tracker.swap, Tracker.rot,
    Tracker.pushInt, Tracker.split, Tracker.rawBlock, Tracker.emit, Tracker.findDepthList,
    arr_push_toArray, arr_pop_toArray, arr_size_toArray, arr_eraseIdx_toArray,
    arr_set!_toArray, arr_get!_toArray, popMany_toArray, arr_toList_toArray, arr_toList_toArray_ops,
    list_getElem!_zero, list_getElem!_succ,
    list_dropLast_nil, list_dropLast_one, list_dropLast_cons2,
    list_eraseIdx_zero, list_eraseIdx_succ,
    list_set_zero, list_set_succ,
    list_take_zero, list_take_succ,
    List.reverse_cons, List.reverse_nil, List.length_cons, List.length_nil,
    Array.toList_push, Array.toList_append,
    List.append_assoc, List.cons_append, List.nil_append, List.append_nil,
    nat_ge_iff_not_lt, Nat.reduceAdd, Nat.reduceSub, Nat.reduceLT, not_false_eq_true, not_true_eq_false,
    opt_beq_some, opt_beq_none_some, eq_self, String.reduceEq, decide_false, decide_true,
    Bool.false_eq_true, ↓reduceIte]
  exact ⟨trivial, trivial⟩

private theorem tracker_phase0to6 (p : Stack.SlhDsa.Params) (hnLt : p.n < 64) :
    let { n, h, hp, k, a, d, len, .. } := p
    let forsSigLen := k * (1 + a) * n
    let xmssSigLen := (len + hp) * n
    let mdLen      := (k * a + 7) / 8
    let treeIdxLen := (h - hp + 7) / 8
    let leafIdxLen := (hp + 7) / 8
    let digestLen  := mdLen + treeIdxLen + leafIdxLen
    let expectedSigLen := n + forsSigLen + d * xmssSigLen
    let t : Tracker := Tracker.init [some "msg", some "sig", some "pubkey"]
    let t := t.toTop "sig"
    let t := t.rawBlock 1 (some "sig")
      [.opcode "OP_SIZE", .push (.bigint (Int.ofNat expectedSigLen)), .opcode "OP_EQUALVERIFY"]
    let t := t.toTop "pubkey"
    let t := t.pushInt none (Int.ofNat n)
    let t := t.split (some "pkSeed") (some "pkRoot")
    let t := t.copyToTop "pkSeed" (some "_psp")
    let t :=
      if 64 - n > 0 then
        let t := t.pushBytes none (zerosN (64 - n))
        t.cat (some "_pkSeedPad")
      else
        t.rename (some "_pkSeedPad")
    let t := t.toTop "sig"
    let t := t.pushInt none (Int.ofNat n)
    let t := t.split (some "R") (some "sigRest")
    let t := applyHmsg t n digestLen
    let t := t.toTop "digest"
    let t := t.pushInt none (Int.ofNat mdLen)
    let t := t.split (some "md") (some "_drest")
    let t := t.toTop "_drest"
    let t := t.pushInt none (Int.ofNat treeIdxLen)
    let t := t.split (some "_treeBytes") (some "_leafBytes")
    let t := parseTreeIdx t treeIdxLen (h - hp)
    let t := parseLeafIdx t leafIdxLen hp
    let t := computeTreeAddr8 t (decide (h - hp ≥ 64))
    let t := computeKeypair4 t
    let t := t.toTop "sigRest"
    let t := t.pushInt none (Int.ofNat forsSigLen)
    let t := t.split (some "forsSig") (some "htSigRest")
    let t := applyForsBlock t p
    t.nm = nmLayer0 ∧ t.ops.toList = phase0to6Ops p := by
  have h03 := tracker_phase0to3 p hnLt
  dsimp only at h03 ⊢
  generalize hT3 :
    (applyHmsg
      (Tracker.split
        (Tracker.pushInt
          (Tracker.toTop
            (if 64 - p.n > 0 then
              Tracker.cat
                (Tracker.pushBytes
                  (Tracker.copyToTop
                    (Tracker.split
                      (Tracker.pushInt
                        (Tracker.toTop
                          (Tracker.rawBlock
                            (Tracker.toTop (Tracker.init [some "msg", some "sig", some "pubkey"]) "sig") 1
                            (some "sig")
                            [StackOp.opcode "OP_SIZE",
                             StackOp.push (PushVal.bigint (Int.ofNat (p.n + p.k * (1 + p.a) * p.n + p.d * ((p.len + p.hp) * p.n)))),
                             StackOp.opcode "OP_EQUALVERIFY"])
                          "pubkey")
                        none (Int.ofNat p.n))
                      (some "pkSeed") (some "pkRoot"))
                    "pkSeed" (some "_psp"))
                  none (zerosN (64 - p.n)))
                (some "_pkSeedPad")
            else
              Tracker.rename
                (Tracker.copyToTop
                  (Tracker.split
                    (Tracker.pushInt
                      (Tracker.toTop
                        (Tracker.rawBlock
                          (Tracker.toTop (Tracker.init [some "msg", some "sig", some "pubkey"]) "sig") 1
                          (some "sig")
                          [StackOp.opcode "OP_SIZE",
                           StackOp.push (PushVal.bigint (Int.ofNat (p.n + p.k * (1 + p.a) * p.n + p.d * ((p.len + p.hp) * p.n)))),
                           StackOp.opcode "OP_EQUALVERIFY"])
                        "pubkey")
                      none (Int.ofNat p.n))
                    (some "pkSeed") (some "pkRoot"))
                  "pkSeed" (some "_psp"))
                (some "_pkSeedPad"))
            "sig")
          none (Int.ofNat p.n))
        (some "R") (some "sigRest"))
      p.n ((p.k * p.a + 7) / 8 + (p.h - p.hp + 7) / 8 + (p.hp + 7) / 8)) = t3
  rw [hT3] at h03
  cases t3 with
  | mk nm3 ops3 =>
      obtain ⟨rfl, hOps3⟩ := h03
      have h46 := tracker_phase4to6 p ops3
      dsimp only at h46
      refine ⟨h46.1, ?_⟩
      rw [h46.2, hOps3]
      unfold phase0to6Ops phase0to3Ops phase4to6Ops
      simp only [List.append_assoc]

private theorem tracker_hypertreeLayer0 (p : Stack.SlhDsa.Params) (ops : Array StackOp) :
    let t := applyHypertreeLayer { nm := nmLayer0, ops := ops } p 0 "forsPk"
    t.nm = nmAfter (s!"root{0}") ∧ t.ops.toList = ops.toList ++ hypertreeLayer0Ops p := by
  have hS0 : (s!"xsig{0}" = "xsig0") ∧ (s!"wsig{0}" = "wsig0") ∧ (s!"auth{0}" = "auth0") ∧
      (s!"wpk{0}" = "wpk0") ∧ (s!"root{0}" = "root0") := by decide
  dsimp only
  simp only [applyHypertreeLayer, nmLayer0, nmLayer0List, nmAfter, nmAfterList, hypertreeLayer0Ops,
    hS0.1, hS0.2.1, hS0.2.2.1, hS0.2.2.2.1, hS0.2.2.2.2]
  generalize emitSLHWotsAll p 0 = bWots
  generalize emitSLHMerkle p 0 = bMerk
  simp only [Tracker.toTop, Tracker.copyToTop, Tracker.findDepth,
    Tracker.roll, Tracker.pick, Tracker.dup, Tracker.over, Tracker.swap, Tracker.rot,
    Tracker.pushInt, Tracker.split, Tracker.rawBlock, Tracker.emit,
    Tracker.findDepthList,
    arr_push_toArray, arr_pop_toArray, arr_size_toArray, arr_eraseIdx_toArray,
    arr_set!_toArray, arr_get!_toArray, popMany_toArray, arr_toList_toArray, arr_toList_toArray_ops,
    list_getElem!_zero, list_getElem!_succ,
    list_dropLast_nil, list_dropLast_one, list_dropLast_cons2,
    list_eraseIdx_zero, list_eraseIdx_succ,
    list_set_zero, list_set_succ,
    list_take_zero, list_take_succ,
    List.reverse_cons, List.reverse_nil, List.length_cons, List.length_nil,
    Array.toList_push, Array.toList_append,
    List.append_assoc, List.cons_append, List.nil_append, List.append_nil,
    nat_ge_iff_not_lt, Nat.reduceAdd, Nat.reduceSub, Nat.reduceLT, not_false_eq_true, not_true_eq_false,
    opt_beq_some, opt_beq_none_some, eq_self, String.reduceEq, decide_false, decide_true,
    Bool.false_eq_true, ↓reduceIte]
  exact ⟨trivial, trivial⟩

private theorem tracker_hypertreeLayerSucc (p : Stack.SlhDsa.Params) (layer prev : Nat)
    (ops : Array StackOp) :
    let t := applyHypertreeLayer { nm := nmLayerSucc s!"root{prev}", ops := ops } p layer s!"root{prev}"
    t.nm = nmAfter s!"root{layer}" ∧ t.ops.toList = ops.toList ++ hypertreeLayerSuccOps p layer := by
  have hRN := root_ne_fixed prev
  have hX_ht : s!"xsig{layer}" ≠ "htSigRest" := s_prefix_ne "xsig" layer _ (by decide)
  have hA_psp : s!"auth{layer}" ≠ "_pkSeedPad" := s_prefix_ne "auth" layer _ (by decide)
  have hW_psp : s!"wsig{layer}" ≠ "_pkSeedPad" := s_prefix_ne "wsig" layer _ (by decide)
  have hA_ta : s!"auth{layer}" ≠ "treeAddr8" := s_prefix_ne "auth" layer _ (by decide)
  have hW_ta : s!"wsig{layer}" ≠ "treeAddr8" := s_prefix_ne "wsig" layer _ (by decide)
  have hA_kp : s!"auth{layer}" ≠ "keypair4" := s_prefix_ne "auth" layer _ (by decide)
  have hW_kp : s!"wsig{layer}" ≠ "keypair4" := s_prefix_ne "wsig" layer _ (by decide)
  have hA_w : s!"auth{layer}" ≠ s!"wsig{layer}" := s_prefix_ne_head "auth" "wsig" layer layer (by decide) (by decide) (by decide)
  have hW_r : s!"wsig{layer}" ≠ s!"root{prev}" := s_prefix_ne_head "wsig" "root" layer prev (by decide) (by decide) (by decide)
  have hA_r : s!"auth{layer}" ≠ s!"root{prev}" := s_prefix_ne_head "auth" "root" layer prev (by decide) (by decide) (by decide)
  have hP_psp : s!"wpk{layer}" ≠ "_pkSeedPad" := s_prefix_ne "wpk" layer _ (by decide)
  have hP_ta : s!"wpk{layer}" ≠ "treeAddr8" := s_prefix_ne "wpk" layer _ (by decide)
  have hP_kp : s!"wpk{layer}" ≠ "keypair4" := s_prefix_ne "wpk" layer _ (by decide)
  have hP_li : s!"wpk{layer}" ≠ "leafIdx" := s_prefix_ne "wpk" layer _ (by decide)
  have hA_li : s!"auth{layer}" ≠ "leafIdx" := s_prefix_ne "auth" layer _ (by decide)
  have hP_a : s!"wpk{layer}" ≠ s!"auth{layer}" := s_prefix_ne_head "wpk" "auth" layer layer (by decide) (by decide) (by decide)
  have hEqF : ∀ (a b : String), a ≠ b → ((some a == some b) = false) := fun _ _ h => by simp [h]
  dsimp only
  unfold applyHypertreeLayer nmLayerSucc nmLayerSuccList nmAfter nmAfterList hypertreeLayerSuccOps
  dsimp only
  generalize emitSLHWotsAll p layer = bWots
  generalize emitSLHMerkle p layer = bMerk
  simp only [Tracker.toTop, Tracker.copyToTop, Tracker.findDepth,
    Tracker.roll, Tracker.pick, Tracker.dup, Tracker.over, Tracker.swap, Tracker.rot,
    Tracker.pushInt, Tracker.split, Tracker.rawBlock, Tracker.emit,
    Tracker.findDepthList,
    arr_push_toArray, arr_pop_toArray, arr_size_toArray, arr_eraseIdx_toArray,
    arr_set!_toArray, arr_get!_toArray, popMany_toArray, arr_toList_toArray, arr_toList_toArray_ops,
    list_getElem!_zero, list_getElem!_succ,
    list_dropLast_nil, list_dropLast_one, list_dropLast_cons2,
    list_eraseIdx_zero, list_eraseIdx_succ,
    list_set_zero, list_set_succ,
    list_take_zero, list_take_succ,
    List.reverse_cons, List.reverse_nil, List.length_cons, List.length_nil,
    List.append_nil, List.cons_append, List.nil_append,
    nat_ge_iff_not_lt, Nat.reduceAdd, Nat.reduceSub, Nat.reduceLT, not_false_eq_true, not_true_eq_false,
    hEqF _ _ hRN.2.2.2.2.2.2.2.2.2.1,
    hEqF _ _ hRN.2.2.2.1,
    hEqF _ _ hRN.2.2.2.2.2.2.2.2.2.2.1,
    hEqF _ _ hRN.2.2.2.2.2.2.2.2.2.2.2.1,
    hEqF _ _ hRN.2.2.2.2.2.2.2.2.2.2.2.2,
    hEqF _ _ hX_ht, hEqF _ _ hA_psp, hEqF _ _ hW_psp,
    hEqF _ _ hA_ta, hEqF _ _ hW_ta, hEqF _ _ hA_kp, hEqF _ _ hW_kp,
    hEqF _ _ hA_w, hEqF _ _ hW_r, hEqF _ _ hA_r,
    hEqF _ _ hP_psp, hEqF _ _ hP_ta, hEqF _ _ hP_kp,
    hEqF _ _ hP_li, hEqF _ _ hA_li, hEqF _ _ hP_a,
    show ((some "htSigRest" == some s!"xsig{layer}") = false) from hEqF _ _ (Ne.symm hX_ht),
    show ((some "_kp" == some s!"wsig{layer}") = false) from hEqF _ _ (Ne.symm (s_prefix_ne "wsig" layer _ (by decide))),
    show ((some "_ta" == some s!"wsig{layer}") = false) from hEqF _ _ (Ne.symm (s_prefix_ne "wsig" layer _ (by decide))),
    show ((some "_psp" == some s!"wsig{layer}") = false) from hEqF _ _ (Ne.symm (s_prefix_ne "wsig" layer _ (by decide))),
    show ((some "_kp" == some s!"root{prev}") = false) from hEqF _ _ (Ne.symm hRN.2.2.2.2.2.2.2.2.2.2.2.2),
    show ((some "_ta" == some s!"root{prev}") = false) from hEqF _ _ (Ne.symm hRN.2.2.2.2.2.2.2.2.2.2.2.1),
    show ((some "_psp" == some s!"root{prev}") = false) from hEqF _ _ (Ne.symm hRN.2.2.2.2.2.2.2.2.2.2.1),
    show ((some "htSigRest" == some s!"root{prev}") = false) from hEqF _ _ (Ne.symm hRN.2.2.2.2.2.2.2.2.2.1),
    show ((some "keypair4" == some s!"root{prev}") = false) from hEqF _ _ (Ne.symm hRN.2.2.2.2.2.2.2.2.1),
    show ((some "treeAddr8" == some s!"root{prev}") = false) from hEqF _ _ (Ne.symm hRN.2.2.2.2.2.2.2.1),
    show ((some "treeIdx" == some s!"root{prev}") = false) from hEqF _ _ (Ne.symm hRN.2.2.2.2.2.1),
    show ((some "leafIdx" == some s!"root{prev}") = false) from hEqF _ _ (Ne.symm hRN.2.2.2.2.2.2.1),
    show ((some "_kp" == some s!"auth{layer}") = false) from hEqF _ _ (Ne.symm (s_prefix_ne "auth" layer _ (by decide))),
    show ((some "_ta" == some s!"auth{layer}") = false) from hEqF _ _ (Ne.symm (s_prefix_ne "auth" layer _ (by decide))),
    show ((some "_psp" == some s!"auth{layer}") = false) from hEqF _ _ (Ne.symm (s_prefix_ne "auth" layer _ (by decide))),
    show ((some "leafIdx" == some s!"auth{layer}") = false) from hEqF _ _ (Ne.symm hA_li),
    show ((some "_kp" == some s!"wpk{layer}") = false) from hEqF _ _ (Ne.symm (s_prefix_ne "wpk" layer _ (by decide))),
    show ((some "_ta" == some s!"wpk{layer}") = false) from hEqF _ _ (Ne.symm (s_prefix_ne "wpk" layer _ (by decide))),
    show ((some "_psp" == some s!"wpk{layer}") = false) from hEqF _ _ (Ne.symm (s_prefix_ne "wpk" layer _ (by decide))),
    show ((some "leafIdx" == some s!"wpk{layer}") = false) from hEqF _ _ (Ne.symm hP_li),
    show ((some s!"auth{layer}" == some s!"wpk{layer}") = false) from hEqF _ _ (Ne.symm hP_a),
    opt_beq_some, opt_beq_none_some, eq_self, String.reduceEq, decide_false, decide_true,
    Bool.false_eq_true, ↓reduceIte,
    Array.toList_push, Array.toList_append, List.append_assoc]
  exact ⟨trivial, trivial⟩

private theorem tracker_updateForNextLayer (hp layer : Nat) (ops : Array StackOp) :
    let t := updateForNextLayer { nm := nmAfter s!"root{layer}", ops := ops } hp
    t.nm = nmLayerSucc s!"root{layer}" ∧ t.ops.toList = ops.toList ++ updateLayerOps hp := by
  have hRN := root_ne_fixed layer
  have hEqF : ∀ (a b : String), a ≠ b → ((some a == some b) = false) := fun _ _ h => by simp [h]
  dsimp only
  unfold updateForNextLayer computeTreeAddr8 computeKeypair4 nmAfter nmAfterList nmLayerSucc nmLayerSuccList updateLayerOps
  dsimp only
  generalize emitReverseN 8 = bRev8
  generalize emitReverseN 4 = bRev4
  simp only [Tracker.toTop, Tracker.copyToTop, Tracker.findDepth,
    Tracker.roll, Tracker.pick, Tracker.dup, Tracker.over, Tracker.swap, Tracker.rot,
    Tracker.drop, Tracker.rawBlock, Tracker.emit,
    Tracker.findDepthList,
    arr_push_toArray, arr_pop_toArray, arr_size_toArray, arr_eraseIdx_toArray,
    arr_set!_toArray, arr_get!_toArray, popMany_toArray, arr_toList_toArray, arr_toList_toArray_ops,
    list_getElem!_zero, list_getElem!_succ,
    list_dropLast_nil, list_dropLast_one, list_dropLast_cons2,
    list_eraseIdx_zero, list_eraseIdx_succ,
    list_set_zero, list_set_succ,
    list_take_zero, list_take_succ,
    List.reverse_cons, List.reverse_nil, List.length_cons, List.length_nil,
    List.append_nil, List.cons_append, List.nil_append,
    nat_ge_iff_not_lt, Nat.reduceAdd, Nat.reduceSub, Nat.reduceLT, not_false_eq_true, not_true_eq_false,
    hEqF _ _ hRN.2.2.2.2.2.1,
    hEqF _ _ hRN.2.2.2.2.2.2.2.1,
    hEqF _ _ hRN.2.2.2.2.2.2.2.2.1,
    hEqF _ _ hRN.2.2.2.2.2.2.1,
    opt_beq_some, opt_beq_none_some, eq_self, String.reduceEq, decide_false, decide_true,
    Bool.false_eq_true, ↓reduceIte,
    Array.toList_push, Array.toList_append, List.append_assoc]
  exact ⟨trivial, trivial⟩

private theorem tracker_hyper_go (p : Stack.SlhDsa.Params) (hd : 0 < p.d) :
    ∀ (rem layer : Nat), p.d - layer = rem → 0 < rem →
    ∀ (ops : Array StackOp),
      let nmIn := if layer = 0 then nmLayer0 else nmLayerSucc s!"root{layer - 1}"
      let t := emitVerifySLHDSABody.hyper p p.d p.hp layer { nm := nmIn, ops := ops }
      t.nm = nmAfter s!"root{p.d - 1}" ∧ t.ops.toList = ops.toList ++ hyperLoopOps p layer
  | 0, _, _, hPos, _ => by omega
  | 1, layer, hRem, _, ops => by
      have hNotGe : ¬(layer ≥ p.d) := by omega
      have hNotLt : ¬(layer < p.d - 1) := by omega
      have hNextGe : layer + 1 ≥ p.d := by omega
      have hLayerEq : layer = p.d - 1 := by omega
      dsimp only
      unfold emitVerifySLHDSABody.hyper hyperLoopOps
      simp only [hNotGe, hNotLt, ↓reduceIte]
      by_cases h0 : layer = 0
      · subst h0
        simp only [↓reduceIte]
        have hStep := tracker_hypertreeLayer0 p ops
        dsimp only at hStep
        cases hT : applyHypertreeLayer { nm := nmLayer0, ops := ops } p 0 "forsPk" with
        | mk nm1 ops1 =>
            simp only [hT] at hStep
            obtain ⟨rfl, hOps1⟩ := hStep
            unfold emitVerifySLHDSABody.hyper hyperLoopOps
            simp only [hNextGe, ↓reduceIte, List.append_nil]
            exact ⟨by rw [hLayerEq], hOps1⟩
      · simp only [h0, ↓reduceIte]
        have hStep := tracker_hypertreeLayerSucc p layer (layer - 1) ops
        dsimp only at hStep
        cases hT : applyHypertreeLayer { nm := nmLayerSucc s!"root{layer - 1}", ops := ops } p layer s!"root{layer - 1}" with
        | mk nm1 ops1 =>
            simp only [hT] at hStep
            obtain ⟨rfl, hOps1⟩ := hStep
            unfold emitVerifySLHDSABody.hyper hyperLoopOps
            simp only [hNextGe, ↓reduceIte, List.append_nil]
            exact ⟨by rw [hLayerEq], hOps1⟩
  | k + 2, layer, hRem, _, ops => by
      have hNotGe : ¬(layer ≥ p.d) := by omega
      have hLt : layer < p.d - 1 := by omega
      dsimp only
      unfold emitVerifySLHDSABody.hyper hyperLoopOps
      simp only [hNotGe, hLt, ↓reduceIte]
      by_cases h0 : layer = 0
      · subst h0
        simp only [↓reduceIte]
        have hStep := tracker_hypertreeLayer0 p ops
        dsimp only at hStep
        cases hT1 : applyHypertreeLayer { nm := nmLayer0, ops := ops } p 0 "forsPk" with
        | mk nm1 ops1 =>
            simp only [hT1] at hStep
            obtain ⟨rfl, hOps1⟩ := hStep
            have hUpd := tracker_updateForNextLayer p.hp 0 ops1
            dsimp only at hUpd
            cases hT2 : updateForNextLayer { nm := nmAfter s!"root{0}", ops := ops1 } p.hp with
            | mk nm2 ops2 =>
                simp only [hT2] at hUpd
                obtain ⟨rfl, hOps2⟩ := hUpd
                have hRec := tracker_hyper_go p hd (k + 1) 1 (by omega) (by omega) ops2
                simp only [show (1 : Nat) ≠ 0 by decide, ↓reduceIte, show (1 - 1 : Nat) = 0 from rfl] at hRec
                refine ⟨hRec.1, ?_⟩
                rw [hRec.2, hOps2, hOps1]
                simp only [List.append_assoc]
      · simp only [h0, ↓reduceIte]
        have hStep := tracker_hypertreeLayerSucc p layer (layer - 1) ops
        dsimp only at hStep
        cases hT1 : applyHypertreeLayer { nm := nmLayerSucc s!"root{layer - 1}", ops := ops } p layer s!"root{layer - 1}" with
        | mk nm1 ops1 =>
            simp only [hT1] at hStep
            obtain ⟨rfl, hOps1⟩ := hStep
            have hUpd := tracker_updateForNextLayer p.hp layer ops1
            dsimp only at hUpd
            cases hT2 : updateForNextLayer { nm := nmAfter s!"root{layer}", ops := ops1 } p.hp with
            | mk nm2 ops2 =>
                simp only [hT2] at hUpd
                obtain ⟨rfl, hOps2⟩ := hUpd
                have hRec := tracker_hyper_go p hd (k + 1) (layer + 1) (by omega) (by omega) ops2
                have hSub : layer + 1 - 1 = layer := by omega
                simp only [show layer + 1 ≠ 0 by omega, ↓reduceIte, hSub] at hRec
                refine ⟨hRec.1, ?_⟩
                rw [hRec.2, hOps2, hOps1]
                simp only [List.append_assoc]

private theorem tracker_epilogue (k : Nat) (ops : Array StackOp) :
    let t : Tracker := { nm := nmAfter s!"root{k}", ops := ops }
    let t := t.toTop s!"root{k}"
    let t := t.toTop "pkRoot"
    let t := t.equal (some "_result")
    let t := t.toTop "_result"
    let t := t.toAlt
    let t := cleanupRemainingNames t
    let t := t.fromAlt (some "_result")
    t.ops.toList = ops.toList ++ epilogueOps := by
  have hRN := root_ne_fixed k
  have hEqF : ∀ (a b : String), a ≠ b → ((some a == some b) = false) := fun _ _ h => by simp [h]
  dsimp only
  unfold cleanupRemainingNames nmAfter nmAfterList epilogueOps
  simp only [dropLeftoverList, dropAllRemaining,
    Tracker.toTop, Tracker.findDepth, Tracker.has, Tracker.depth,
    Tracker.roll, Tracker.swap, Tracker.rot, Tracker.drop, Tracker.equal,
    Tracker.toAlt, Tracker.fromAlt, Tracker.emit, Tracker.findDepthList,
    arr_push_toArray, arr_pop_toArray, arr_size_toArray, arr_eraseIdx_toArray,
    arr_set!_toArray, arr_get!_toArray, arr_toList_toArray, arr_toList_toArray_ops,
    list_getElem!_zero, list_getElem!_succ,
    list_dropLast_nil, list_dropLast_one, list_dropLast_cons2,
    list_eraseIdx_zero, list_eraseIdx_succ,
    list_set_zero, list_set_succ,
    List.reverse_cons, List.reverse_nil, List.length_cons, List.length_nil,
    List.append_nil, List.cons_append, List.nil_append, List.any_cons, List.any_nil,
    nat_ge_iff_not_lt, Nat.reduceAdd, Nat.reduceSub, Nat.reduceLT, not_false_eq_true, not_true_eq_false,
    hEqF _ _ hRN.2.2.1,
    opt_beq_some, opt_beq_none_some, eq_self, String.reduceEq, decide_false, decide_true,
    Bool.false_eq_true, Bool.false_or, Bool.or_false, ↓reduceIte,
    Array.toList_push, List.append_assoc]

theorem emitVerifySLHDSABody_eq_decomp (paramKey : String) (p : Stack.SlhDsa.Params)
    (hKey : paramsByKey paramKey = some p) (hnLt : p.n < 64) (hd : 0 < p.d) :
    emitVerifySLHDSABody paramKey = phase0to6Ops p ++ hyperLoopOps p 0 ++ epilogueOps := by
  unfold emitVerifySLHDSABody
  rw [hKey]
  dsimp only
  have hP06 := tracker_phase0to6 p hnLt
  dsimp only at hP06
  -- Bind the tracker after phase 0..6
  generalize hT6 :
    (applyForsBlock
      (Tracker.split
        (Tracker.pushInt
          (Tracker.toTop
            (computeKeypair4
              (computeTreeAddr8
                (parseLeafIdx
                  (parseTreeIdx
                    (Tracker.split
                      (Tracker.pushInt
                        (Tracker.toTop
                          (Tracker.split
                            (Tracker.pushInt
                              (Tracker.toTop
                                (applyHmsg
                                  (Tracker.split
                                    (Tracker.pushInt
                                      (Tracker.toTop
                                        (if 64 - p.n > 0 then
                                          Tracker.cat
                                            (Tracker.pushBytes
                                              (Tracker.copyToTop
                                                (Tracker.split
                                                  (Tracker.pushInt
                                                    (Tracker.toTop
                                                      (Tracker.rawBlock
                                                        (Tracker.toTop
                                                          (Tracker.init [some "msg", some "sig", some "pubkey"])
                                                          "sig")
                                                        1 (some "sig")
                                                        [StackOp.opcode "OP_SIZE",
                                                          StackOp.push
                                                            (PushVal.bigint
                                                              (Int.ofNat
                                                                (p.n + p.k * (1 + p.a) * p.n +
                                                                  p.d * ((p.len + p.hp) * p.n)))),
                                                          StackOp.opcode "OP_EQUALVERIFY"])
                                                      "pubkey")
                                                    none (Int.ofNat p.n))
                                                  (some "pkSeed") (some "pkRoot"))
                                                "pkSeed" (some "_psp"))
                                              none (zerosN (64 - p.n)))
                                            (some "_pkSeedPad")
                                        else
                                          Tracker.rename
                                            (Tracker.copyToTop
                                              (Tracker.split
                                                (Tracker.pushInt
                                                  (Tracker.toTop
                                                    (Tracker.rawBlock
                                                      (Tracker.toTop
                                                        (Tracker.init [some "msg", some "sig", some "pubkey"])
                                                        "sig")
                                                      1 (some "sig")
                                                      [StackOp.opcode "OP_SIZE",
                                                        StackOp.push
                                                          (PushVal.bigint
                                                            (Int.ofNat
                                                              (p.n + p.k * (1 + p.a) * p.n +
                                                                p.d * ((p.len + p.hp) * p.n)))),
                                                        StackOp.opcode "OP_EQUALVERIFY"])
                                                    "pubkey")
                                                  none (Int.ofNat p.n))
                                                (some "pkSeed") (some "pkRoot"))
                                              "pkSeed" (some "_psp"))
                                            (some "_pkSeedPad"))
                                        "sig")
                                      none (Int.ofNat p.n))
                                    (some "R") (some "sigRest"))
                                  p.n ((p.k * p.a + 7) / 8 + (p.h - p.hp + 7) / 8 + (p.hp + 7) / 8))
                                "digest")
                              none (Int.ofNat ((p.k * p.a + 7) / 8)))
                            (some "md") (some "_drest"))
                          "_drest")
                        none (Int.ofNat ((p.h - p.hp + 7) / 8)))
                      (some "_treeBytes") (some "_leafBytes"))
                    ((p.h - p.hp + 7) / 8) (p.h - p.hp))
                  ((p.hp + 7) / 8) p.hp)
                (decide (p.h - p.hp ≥ 64))))
            "sigRest")
          none (Int.ofNat (p.k * (1 + p.a) * p.n)))
        (some "forsSig") (some "htSigRest"))
      p) = t6 at hP06 ⊢
  cases t6 with
  | mk nm6 ops6 =>
      simp only at hP06
      obtain ⟨rfl, hOps6⟩ := hP06
      have hHyp := tracker_hyper_go p hd p.d 0 (by omega) hd ops6
      simp only [↓reduceIte] at hHyp
      cases hTH : emitVerifySLHDSABody.hyper p p.d p.hp 0 { nm := nmLayer0, ops := ops6 } with
      | mk nmH opsH =>
          simp only [hTH] at hHyp
          obtain ⟨rfl, hOpsH⟩ := hHyp
          have hEpi := tracker_epilogue (p.d - 1) opsH
          dsimp only at hEpi
          rw [hEpi, hOpsH, hOps6]

/-! ## §8c. Operational Simulation of Each Phase -/

private theorem runOps_hypertreeLayer0 (p : Stack.SlhDsa.Params) (pA : SlhDsaParams)
    (hn : p.n = pA.n) (hl1 : p.len1 = pA.len1) (hl2 : p.len2 = pA.len2)
    (hlen : p.len = pA.len) (hhp : p.hp = pA.hp)
    (hnPos : 0 < p.n) (hl2Eq : p.len2 = 3)
    (msg pkSeed pkRoot psp R ta8 kp4 htSigRest curNode : ByteArray) (treeIdx leafIdx : Int)
    (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes curNode :: .vBytes htSigRest :: .vBytes kp4 :: .vBytes ta8 ::
              .vBigint leafIdx :: .vBigint treeIdx :: .vBytes R :: .vBytes psp ::
              .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest) :
    RunOptMatch (runOps (hypertreeLayer0Ops p) s)
      (let xmssSigLen := (pA.len + pA.hp) * pA.n
       let wotsBytes := pA.len * pA.n
       if xmssSigLen ≤ htSigRest.size then
         let xsig := htSigRest.extract 0 xmssSigLen
         let htNext := htSigRest.extract xmssSigLen htSigRest.size
         if wotsBytes ≤ xsig.size then
           let wsig := xsig.extract 0 wotsBytes
           let auth := xsig.extract wotsBytes xsig.size
           match evalWotsAll? pA 0 psp ta8 kp4 wsig curNode with
           | none => none
           | some wpk =>
               match evalMerkle? pA 0 psp ta8 leafIdx auth wpk with
               | none => none
               | some root => some (htNext, root)
         else none
       else none)
      (fun r => { s with stack := .vBytes r.2 :: .vBytes r.1 :: .vBytes kp4 :: .vBytes ta8 ::
                  .vBigint treeIdx :: .vBytes R :: .vBytes psp ::
                  .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest }) := by
  unfold hypertreeLayer0Ops
  simp only [List.append_assoc, List.cons_append, List.nil_append]
  rw [← hn, ← hlen, ← hhp]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ s hStk)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint (Int.ofNat ((p.len + p.hp) * p.n)) _)]
  dsimp only
  by_cases hX : (p.len + p.hp) * p.n ≤ htSigRest.size
  · simp only [hX, ↓reduceIte]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_split_ok htSigRest ((p.len + p.hp) * p.n) _ _ rfl hX)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint (Int.ofNat (p.len * p.n)) _)]
    dsimp only
    generalize htSigRest.extract 0 ((p.len + p.hp) * p.n) = xsig
    generalize htSigRest.extract ((p.len + p.hp) * p.n) htSigRest.size = htNext
    by_cases hW : p.len * p.n ≤ xsig.size
    · simp only [hW, ↓reduceIte]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_split_ok xsig (p.len * p.n) _ _ rfl hW)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_pickStruct 9 (.vBytes psp) _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_pickStruct 6 (.vBytes ta8) _ rfl)]
      dsimp only
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_pickStruct 6 (.vBytes kp4) _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_roll 4 (.vBytes (xsig.extract 0 (p.len * p.n))) _ rfl)]
      dsimp only [List.eraseIdx]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_roll 6 (.vBytes curNode) _ rfl)]
      dsimp only [List.eraseIdx]
      rw [Stack.Eval.runOps_append]
      have hWots := runOps_emitSLHWotsAll p pA 0 hn hl1 hl2 hnPos hl2Eq
        psp ta8 kp4 (xsig.extract 0 (p.len * p.n)) curNode
        (.vBytes (xsig.extract (p.len * p.n) xsig.size) :: .vBytes htNext :: .vBytes kp4 :: .vBytes ta8 ::
          .vBigint leafIdx :: .vBigint treeIdx :: .vBytes R :: .vBytes psp ::
          .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest)
        { s with stack := .vBytes curNode :: .vBytes (xsig.extract 0 (p.len * p.n)) ::
            .vBytes kp4 :: .vBytes ta8 :: .vBytes psp ::
            .vBytes (xsig.extract (p.len * p.n) xsig.size) :: .vBytes htNext :: .vBytes kp4 :: .vBytes ta8 ::
            .vBigint leafIdx :: .vBigint treeIdx :: .vBytes R :: .vBytes psp ::
            .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest }
        rfl
      cases hEvW : evalWotsAll? pA 0 psp ta8 kp4 (xsig.extract 0 (p.len * p.n)) curNode with
      | none =>
          simp only [hEvW, RunOptMatch] at hWots ⊢
          obtain ⟨e, he⟩ := hWots; rw [he]; exact ⟨e, rfl⟩
      | some wpk =>
          simp only [hEvW, RunOptMatch] at hWots ⊢
          rw [hWots]; dsimp only
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
          dsimp only
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ _ rfl)]
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_pickStruct 8 (.vBytes psp) _ rfl)]
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_pickStruct 5 (.vBytes ta8) _ rfl)]
          dsimp only
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_pickStruct 5 (.vBytes kp4) _ rfl)]
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_roll 8 (.vBigint leafIdx) _ rfl)]
          dsimp only [List.eraseIdx]
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_roll 5 (.vBytes (xsig.extract (p.len * p.n) xsig.size)) _ rfl)]
          dsimp only [List.eraseIdx]
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_roll 5 (.vBytes wpk) _ rfl)]
          dsimp only [List.eraseIdx]
          rw [Stack.Eval.runOps_append]
          have hMerk := runOps_emitSLHMerkle p pA 0 hn hhp psp ta8 kp4
            (xsig.extract (p.len * p.n) xsig.size) wpk leafIdx
            (.vBytes htNext :: .vBytes kp4 :: .vBytes ta8 :: .vBigint treeIdx ::
              .vBytes R :: .vBytes psp :: .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest)
            { s with stack := .vBytes wpk :: .vBytes (xsig.extract (p.len * p.n) xsig.size) ::
                .vBigint leafIdx :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp ::
                .vBytes htNext :: .vBytes kp4 :: .vBytes ta8 :: .vBigint treeIdx ::
                .vBytes R :: .vBytes psp :: .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest }
            rfl
          cases hEvM : evalMerkle? pA 0 psp ta8 leafIdx (xsig.extract (p.len * p.n) xsig.size) wpk with
          | none =>
              simp only [hEvM, RunOptMatch] at hMerk ⊢
              obtain ⟨e, he⟩ := hMerk; rw [he]; exact ⟨e, rfl⟩
          | some root =>
              simp only [hEvM, RunOptMatch] at hMerk ⊢
              rw [hMerk]; dsimp only
              rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
              rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
              rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
              rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
              dsimp only
              rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ _ rfl)]
              rw [Stack.Eval.runOps_nil]
    · simp only [hW, ↓reduceIte]
      obtain ⟨e, he⟩ := step_split_err xsig (p.len * p.n) _
        { s with stack := .vBigint (Int.ofNat (p.len * p.n)) :: .vBytes xsig ::
            .vBytes htNext :: .vBytes curNode :: .vBytes kp4 :: .vBytes ta8 ::
            .vBigint leafIdx :: .vBigint treeIdx :: .vBytes R :: .vBytes psp ::
            .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest }
        rfl (by omega)
      rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (fun _ _ h => by cases h), he]
      exact ⟨e, rfl⟩
  · simp only [hX, ↓reduceIte]
    obtain ⟨e, he⟩ := step_split_err htSigRest ((p.len + p.hp) * p.n) _
      { s with stack := .vBigint (Int.ofNat ((p.len + p.hp) * p.n)) :: .vBytes htSigRest ::
          .vBytes curNode :: .vBytes kp4 :: .vBytes ta8 :: .vBigint leafIdx :: .vBigint treeIdx ::
          .vBytes R :: .vBytes psp :: .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest }
      rfl (by omega)
    rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (fun _ _ h => by cases h), he]
    exact ⟨e, rfl⟩

private theorem runOps_hypertreeLayerSucc (p : Stack.SlhDsa.Params) (pA : SlhDsaParams) (layer : Nat)
    (hn : p.n = pA.n) (hl1 : p.len1 = pA.len1) (hl2 : p.len2 = pA.len2)
    (hlen : p.len = pA.len) (hhp : p.hp = pA.hp)
    (hnPos : 0 < p.n) (hl2Eq : p.len2 = 3)
    (msg pkSeed pkRoot psp R ta8 kp4 htSigRest curNode : ByteArray) (treeIdx leafIdx : Int)
    (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes kp4 :: .vBytes ta8 :: .vBigint treeIdx :: .vBigint leafIdx ::
              .vBytes curNode :: .vBytes htSigRest :: .vBytes R :: .vBytes psp ::
              .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest) :
    RunOptMatch (runOps (hypertreeLayerSuccOps p layer) s)
      (let xmssSigLen := (pA.len + pA.hp) * pA.n
       let wotsBytes := pA.len * pA.n
       if xmssSigLen ≤ htSigRest.size then
         let xsig := htSigRest.extract 0 xmssSigLen
         let htNext := htSigRest.extract xmssSigLen htSigRest.size
         if wotsBytes ≤ xsig.size then
           let wsig := xsig.extract 0 wotsBytes
           let auth := xsig.extract wotsBytes xsig.size
           match evalWotsAll? pA layer psp ta8 kp4 wsig curNode with
           | none => none
           | some wpk =>
               match evalMerkle? pA layer psp ta8 leafIdx auth wpk with
               | none => none
               | some root => some (htNext, root)
         else none
       else none)
      (fun r => { s with stack := .vBytes r.2 :: .vBytes r.1 :: .vBytes kp4 :: .vBytes ta8 ::
                  .vBigint treeIdx :: .vBytes R :: .vBytes psp ::
                  .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest }) := by
  unfold hypertreeLayerSuccOps
  simp only [List.append_assoc, List.cons_append, List.nil_append]
  rw [← hn, ← hlen, ← hhp]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_roll 5 (.vBytes htSigRest) s (by simp [hStk]))]
  simp only [hStk, List.eraseIdx]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint (Int.ofNat ((p.len + p.hp) * p.n)) _)]
  dsimp only
  by_cases hX : (p.len + p.hp) * p.n ≤ htSigRest.size
  · simp only [hX, ↓reduceIte]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_split_ok htSigRest ((p.len + p.hp) * p.n) _ _ rfl hX)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint (Int.ofNat (p.len * p.n)) _)]
    dsimp only
    generalize htSigRest.extract 0 ((p.len + p.hp) * p.n) = xsig
    generalize htSigRest.extract ((p.len + p.hp) * p.n) htSigRest.size = htNext
    by_cases hW : p.len * p.n ≤ xsig.size
    · simp only [hW, ↓reduceIte]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_split_ok xsig (p.len * p.n) _ _ rfl hW)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_pickStruct 9 (.vBytes psp) _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_pickStruct 5 (.vBytes ta8) _ rfl)]
      dsimp only
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_pickStruct 5 (.vBytes kp4) _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_roll 4 (.vBytes (xsig.extract 0 (p.len * p.n))) _ rfl)]
      dsimp only [List.eraseIdx]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_roll 10 (.vBytes curNode) _ rfl)]
      dsimp only [List.eraseIdx]
      rw [Stack.Eval.runOps_append]
      have hWots := runOps_emitSLHWotsAll p pA layer hn hl1 hl2 hnPos hl2Eq
        psp ta8 kp4 (xsig.extract 0 (p.len * p.n)) curNode
        (.vBytes (xsig.extract (p.len * p.n) xsig.size) :: .vBytes htNext :: .vBytes kp4 :: .vBytes ta8 ::
          .vBigint treeIdx :: .vBigint leafIdx :: .vBytes R :: .vBytes psp ::
          .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest)
        { s with stack := .vBytes curNode :: .vBytes (xsig.extract 0 (p.len * p.n)) ::
            .vBytes kp4 :: .vBytes ta8 :: .vBytes psp ::
            .vBytes (xsig.extract (p.len * p.n) xsig.size) :: .vBytes htNext :: .vBytes kp4 :: .vBytes ta8 ::
            .vBigint treeIdx :: .vBigint leafIdx :: .vBytes R :: .vBytes psp ::
            .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest }
        rfl
      cases hEvW : evalWotsAll? pA layer psp ta8 kp4 (xsig.extract 0 (p.len * p.n)) curNode with
      | none =>
          simp only [hEvW, RunOptMatch] at hWots ⊢
          obtain ⟨e, he⟩ := hWots; rw [he]; exact ⟨e, rfl⟩
      | some wpk =>
          simp only [hEvW, RunOptMatch] at hWots ⊢
          rw [hWots]; dsimp only
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
          dsimp only
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ _ rfl)]
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_pickStruct 8 (.vBytes psp) _ rfl)]
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_pickStruct 5 (.vBytes ta8) _ rfl)]
          dsimp only
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_pickStruct 5 (.vBytes kp4) _ rfl)]
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_roll 9 (.vBigint leafIdx) _ rfl)]
          dsimp only [List.eraseIdx]
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_roll 5 (.vBytes (xsig.extract (p.len * p.n) xsig.size)) _ rfl)]
          dsimp only [List.eraseIdx]
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_roll 5 (.vBytes wpk) _ rfl)]
          dsimp only [List.eraseIdx]
          rw [Stack.Eval.runOps_append]
          have hMerk := runOps_emitSLHMerkle p pA layer hn hhp psp ta8 kp4
            (xsig.extract (p.len * p.n) xsig.size) wpk leafIdx
            (.vBytes htNext :: .vBytes kp4 :: .vBytes ta8 :: .vBigint treeIdx ::
              .vBytes R :: .vBytes psp :: .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest)
            { s with stack := .vBytes wpk :: .vBytes (xsig.extract (p.len * p.n) xsig.size) ::
                .vBigint leafIdx :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp ::
                .vBytes htNext :: .vBytes kp4 :: .vBytes ta8 :: .vBigint treeIdx ::
                .vBytes R :: .vBytes psp :: .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest }
            rfl
          cases hEvM : evalMerkle? pA layer psp ta8 leafIdx (xsig.extract (p.len * p.n) xsig.size) wpk with
          | none =>
              simp only [hEvM, RunOptMatch] at hMerk ⊢
              obtain ⟨e, he⟩ := hMerk; rw [he]; exact ⟨e, rfl⟩
          | some root =>
              simp only [hEvM, RunOptMatch] at hMerk ⊢
              rw [hMerk]; dsimp only
              rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
              rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
              rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
              rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
              dsimp only
              rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ _ rfl)]
              rw [Stack.Eval.runOps_nil]
    · simp only [hW, ↓reduceIte]
      obtain ⟨e, he⟩ := step_split_err xsig (p.len * p.n) _
        { s with stack := .vBigint (Int.ofNat (p.len * p.n)) :: .vBytes xsig ::
            .vBytes htNext :: .vBytes kp4 :: .vBytes ta8 :: .vBigint treeIdx :: .vBigint leafIdx ::
            .vBytes curNode :: .vBytes R :: .vBytes psp ::
            .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest }
        rfl (by omega)
      rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (fun _ _ h => by cases h), he]
      exact ⟨e, rfl⟩
  · simp only [hX, ↓reduceIte]
    obtain ⟨e, he⟩ := step_split_err htSigRest ((p.len + p.hp) * p.n) _
      { s with stack := .vBigint (Int.ofNat ((p.len + p.hp) * p.n)) :: .vBytes htSigRest ::
          .vBytes kp4 :: .vBytes ta8 :: .vBigint treeIdx :: .vBigint leafIdx :: .vBytes curNode ::
          .vBytes R :: .vBytes psp :: .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest }
      rfl (by omega)
    rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (fun _ _ h => by cases h), he]
    exact ⟨e, rfl⟩

private theorem runOps_updateLayer (hp : Nat)
    (msg pkSeed pkRoot psp R ta8 kp4 htNext root : ByteArray) (treeIdx : Int)
    (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes root :: .vBytes htNext :: .vBytes kp4 :: .vBytes ta8 ::
              .vBigint treeIdx :: .vBytes R :: .vBytes psp ::
              .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest) :
    RunOptMatch (runOps (updateLayerOps hp) s)
      (let leafIdx' := Int.tmod treeIdx ((1 : Int) <<< hp)
       let treeIdx' := Int.tdiv treeIdx ((1 : Int) <<< hp)
       match num2binBE? treeIdx' 8 with
       | none => none
       | some ta8' =>
           match num2binBE? leafIdx' 4 with
           | none => none
           | some kp4' => some (ta8', kp4'))
      (fun r => { s with stack := .vBytes r.2 :: .vBytes r.1 ::
                  .vBigint (Int.tdiv treeIdx ((1 : Int) <<< hp)) :: .vBigint (Int.tmod treeIdx ((1 : Int) <<< hp)) ::
                  .vBytes root :: .vBytes htNext :: .vBytes R :: .vBytes psp ::
                  .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest }) := by
  unfold updateLayerOps
  simp only [List.append_assoc, List.cons_append, List.nil_append]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_roll 4 (.vBigint treeIdx) s (by simp [hStk]))]
  simp only [hStk, List.eraseIdx]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_dup _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint ((1 <<< hp : Nat) : Int) _)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_mod _ _ _ _ rfl (pow2_int_ne_zero_top hp))]
  dsimp only
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint ((1 <<< hp : Nat) : Int) _)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_div _ _ _ _ rfl (pow2_int_ne_zero_top hp))]
  dsimp only
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_roll 5 (.vBytes ta8) _ rfl)]
  dsimp only [List.eraseIdx]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_dup _ _ _ rfl)]
  dsimp only
  rw [int_shiftLeft_one_eq_nat hp]
  rw [show ∀ (xs : List StackOp),
      StackOp.push (.bigint 8) :: StackOp.opcode "OP_NUM2BIN" :: (emitReverseN 8 ++ xs) =
      ([StackOp.push (.bigint (Int.ofNat 8)), StackOp.opcode "OP_NUM2BIN"] ++ emitReverseN 8) ++ xs from fun _ => rfl]
  have hBE8 := runOps_toBE 8 (by omega) (Int.tdiv treeIdx ((1 <<< hp : Nat) : Int))
    (.vBigint (Int.tdiv treeIdx ((1 <<< hp : Nat) : Int)) :: .vBigint (Int.tmod treeIdx ((1 <<< hp : Nat) : Int)) ::
      .vBytes root :: .vBytes htNext :: .vBytes kp4 :: .vBytes R :: .vBytes psp ::
      .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest)
    { s with stack := .vBigint (Int.tdiv treeIdx ((1 <<< hp : Nat) : Int)) ::
        .vBigint (Int.tdiv treeIdx ((1 <<< hp : Nat) : Int)) :: .vBigint (Int.tmod treeIdx ((1 <<< hp : Nat) : Int)) ::
        .vBytes root :: .vBytes htNext :: .vBytes kp4 :: .vBytes R :: .vBytes psp ::
        .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest }
    rfl
  cases h8 : num2binBE? (Int.tdiv treeIdx ((1 <<< hp : Nat) : Int)) 8 with
  | none =>
      simp only [h8, RunOptMatch] at hBE8 ⊢
      rw [Stack.Eval.runOps_append]
      obtain ⟨e, he⟩ := hBE8; rw [he]; exact ⟨e, rfl⟩
  | some ta8' =>
      simp only [h8, RunOptMatch] at hBE8 ⊢
      rw [Stack.Eval.runOps_append, hBE8]; dsimp only
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_roll 5 (.vBytes kp4) _ rfl)]
      dsimp only [List.eraseIdx]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h)
        (step_pickStruct 2 (.vBigint (Int.tmod treeIdx ((1 <<< hp : Nat) : Int))) _ rfl)]
      dsimp only
      rw [show (StackOp.push (.bigint 4) :: StackOp.opcode "OP_NUM2BIN" :: emitReverseN 4) =
          ([StackOp.push (.bigint (Int.ofNat 4)), StackOp.opcode "OP_NUM2BIN"] ++ emitReverseN 4) from rfl]
      have hBE4 := runOps_toBE 4 (by omega) (Int.tmod treeIdx ((1 <<< hp : Nat) : Int))
        (.vBytes ta8' :: .vBigint (Int.tdiv treeIdx ((1 <<< hp : Nat) : Int)) ::
          .vBigint (Int.tmod treeIdx ((1 <<< hp : Nat) : Int)) :: .vBytes root :: .vBytes htNext ::
          .vBytes R :: .vBytes psp :: .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest)
        { s with stack := .vBigint (Int.tmod treeIdx ((1 <<< hp : Nat) : Int)) ::
            .vBytes ta8' :: .vBigint (Int.tdiv treeIdx ((1 <<< hp : Nat) : Int)) ::
            .vBigint (Int.tmod treeIdx ((1 <<< hp : Nat) : Int)) :: .vBytes root :: .vBytes htNext ::
            .vBytes R :: .vBytes psp :: .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest }
        rfl
      cases h4 : num2binBE? (Int.tmod treeIdx ((1 <<< hp : Nat) : Int)) 4 with
      | none =>
          simp only [h4, RunOptMatch] at hBE4 ⊢; exact hBE4
      | some kp4' =>
          simp only [h4, RunOptMatch] at hBE4 ⊢; exact hBE4

private theorem runOps_epilogue (finalRoot pkRoot : ByteArray)
    (vHt vKp vTa vTi vR vPsp vPkSeed vMsg : Value) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes finalRoot :: vHt :: vKp :: vTa :: vTi ::
              vR :: vPsp :: .vBytes pkRoot :: vPkSeed :: vMsg :: rest) :
    runOps epilogueOps s =
      .ok { s with stack := .vBool (decide (finalRoot.toList = pkRoot.toList)) :: rest } := by
  unfold epilogueOps
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_roll 7 (.vBytes pkRoot) s (by simp [hStk]))]
  simp only [hStk, List.eraseIdx]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_equal_bytes finalRoot pkRoot _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
  dsimp only
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_roll 7 vMsg _ rfl)]
  dsimp only [List.eraseIdx]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_roll 4 vR _ rfl)]
  dsimp only [List.eraseIdx]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
  dsimp only
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_roll 5 vPkSeed _ rfl)]
  dsimp only [List.eraseIdx]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
  dsimp only
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_rot _ _ _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_rot _ _ _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
  dsimp only
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ _ rfl)]
  rw [Stack.Eval.runOps_nil]

private theorem runOps_hyperLoop_epilogue (p : Stack.SlhDsa.Params) (pA : SlhDsaParams)
    (hn : p.n = pA.n) (hl1 : p.len1 = pA.len1) (hl2 : p.len2 = pA.len2)
    (hlen : p.len = pA.len) (hhp : p.hp = pA.hp) (hd : p.d = pA.d)
    (hnPos : 0 < p.n) (hl2Eq : p.len2 = 3)
    (msg pkSeed pkRoot psp R : ByteArray) (rest : List Value) :
    ∀ (rem layer : Nat), p.d - layer = rem → 0 < rem →
    ∀ (treeIdx leafIdx : Int) (ta8 kp4 curNode htSigRest : ByteArray) (s : StackState),
      s.stack = (if layer = 0 then
          .vBytes curNode :: .vBytes htSigRest :: .vBytes kp4 :: .vBytes ta8 ::
          .vBigint leafIdx :: .vBigint treeIdx :: .vBytes R :: .vBytes psp ::
          .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest
        else
          .vBytes kp4 :: .vBytes ta8 :: .vBigint treeIdx :: .vBigint leafIdx ::
          .vBytes curNode :: .vBytes htSigRest :: .vBytes R :: .vBytes psp ::
          .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest) →
      RunOptMatch (runOps (hyperLoopOps p layer ++ epilogueOps) s)
        ((evalHyper? pA psp layer treeIdx leafIdx ta8 kp4 curNode htSigRest).map
          (fun finalRoot => decide (finalRoot.toList = pkRoot.toList)))
        (fun b => { s with stack := .vBool b :: rest })
  | 0, _, _, hPos, _, _, _, _, _, _, _, _ => by omega
  | 1, layer, hRem, _, treeIdx, leafIdx, ta8, kp4, curNode, htSigRest, s, hStk => by
      have hNotGe : ¬(layer ≥ p.d) := by omega
      have hNotGeA : ¬(layer ≥ pA.d) := by omega
      have hNotLt : ¬(layer < p.d - 1) := by omega
      have hNotLtA : ¬(layer < pA.d - 1) := by omega
      have hNextGe : layer + 1 ≥ p.d := by omega
      have hNextGeA : layer + 1 ≥ pA.d := by omega
      unfold hyperLoopOps evalHyper?
      simp only [hNotGe, hNotGeA, hNotLt, hNotLtA, ↓reduceIte, List.append_nil]
      unfold hyperLoopOps
      simp only [hNextGe, ↓reduceIte, List.append_nil]
      by_cases h0 : layer = 0
      · subst h0
        simp only [↓reduceIte] at hStk ⊢
        have hL := runOps_hypertreeLayer0 p pA hn hl1 hl2 hlen hhp hnPos hl2Eq
          msg pkSeed pkRoot psp R ta8 kp4 htSigRest curNode treeIdx leafIdx rest s hStk
        dsimp only at hL
        rw [Stack.Eval.runOps_append]
        by_cases hX : (pA.len + pA.hp) * pA.n ≤ htSigRest.size
        · simp only [hX, ↓reduceIte] at hL ⊢
          revert hL
          generalize htSigRest.extract 0 ((pA.len + pA.hp) * pA.n) = xsig
          generalize htSigRest.extract ((pA.len + pA.hp) * pA.n) htSigRest.size = htNext
          intro hL
          by_cases hW : pA.len * pA.n ≤ xsig.size
          · simp only [hW, ↓reduceIte] at hL ⊢
            cases hWots : evalWotsAll? pA 0 psp ta8 kp4 (xsig.extract 0 (pA.len * pA.n)) curNode with
            | none =>
                simp only [hWots, Option.map_none, RunOptMatch] at hL ⊢
                obtain ⟨e, he⟩ := hL; rw [he]; exact ⟨e, rfl⟩
            | some wpk =>
                simp only [hWots] at hL ⊢
                cases hMerk : evalMerkle? pA 0 psp ta8 leafIdx (xsig.extract (pA.len * pA.n) xsig.size) wpk with
                | none =>
                    simp only [hMerk, Option.map_none, RunOptMatch] at hL ⊢
                    obtain ⟨e, he⟩ := hL; rw [he]; exact ⟨e, rfl⟩
                | some root =>
                    simp only [hMerk, RunOptMatch] at hL ⊢
                    rw [hL]; dsimp only
                    unfold evalHyper?
                    simp only [hNextGeA, ↓reduceIte, Option.map_some]
                    exact runOps_epilogue root pkRoot _ _ _ _ _ _ _ _ rest _ rfl
          · simp only [hW, ↓reduceIte, Option.map_none, RunOptMatch] at hL ⊢
            obtain ⟨e, he⟩ := hL; rw [he]; exact ⟨e, rfl⟩
        · simp only [hX, ↓reduceIte, Option.map_none, RunOptMatch] at hL ⊢
          obtain ⟨e, he⟩ := hL; rw [he]; exact ⟨e, rfl⟩
      · simp only [h0, ↓reduceIte] at hStk ⊢
        have hL := runOps_hypertreeLayerSucc p pA layer hn hl1 hl2 hlen hhp hnPos hl2Eq
          msg pkSeed pkRoot psp R ta8 kp4 htSigRest curNode treeIdx leafIdx rest s hStk
        dsimp only at hL
        rw [Stack.Eval.runOps_append]
        by_cases hX : (pA.len + pA.hp) * pA.n ≤ htSigRest.size
        · simp only [hX, ↓reduceIte] at hL ⊢
          revert hL
          generalize htSigRest.extract 0 ((pA.len + pA.hp) * pA.n) = xsig
          generalize htSigRest.extract ((pA.len + pA.hp) * pA.n) htSigRest.size = htNext
          intro hL
          by_cases hW : pA.len * pA.n ≤ xsig.size
          · simp only [hW, ↓reduceIte] at hL ⊢
            cases hWots : evalWotsAll? pA layer psp ta8 kp4 (xsig.extract 0 (pA.len * pA.n)) curNode with
            | none =>
                simp only [hWots, Option.map_none, RunOptMatch] at hL ⊢
                obtain ⟨e, he⟩ := hL; rw [he]; exact ⟨e, rfl⟩
            | some wpk =>
                simp only [hWots] at hL ⊢
                cases hMerk : evalMerkle? pA layer psp ta8 leafIdx (xsig.extract (pA.len * pA.n) xsig.size) wpk with
                | none =>
                    simp only [hMerk, Option.map_none, RunOptMatch] at hL ⊢
                    obtain ⟨e, he⟩ := hL; rw [he]; exact ⟨e, rfl⟩
                | some root =>
                    simp only [hMerk, RunOptMatch] at hL ⊢
                    rw [hL]; dsimp only
                    unfold evalHyper?
                    simp only [hNextGeA, ↓reduceIte, Option.map_some]
                    exact runOps_epilogue root pkRoot _ _ _ _ _ _ _ _ rest _ rfl
          · simp only [hW, ↓reduceIte, Option.map_none, RunOptMatch] at hL ⊢
            obtain ⟨e, he⟩ := hL; rw [he]; exact ⟨e, rfl⟩
        · simp only [hX, ↓reduceIte, Option.map_none, RunOptMatch] at hL ⊢
          obtain ⟨e, he⟩ := hL; rw [he]; exact ⟨e, rfl⟩
  | k + 2, layer, hRem, _, treeIdx, leafIdx, ta8, kp4, curNode, htSigRest, s, hStk => by
      have hNotGe : ¬(layer ≥ p.d) := by omega
      have hNotGeA : ¬(layer ≥ pA.d) := by omega
      have hLt : layer < p.d - 1 := by omega
      have hLtA : layer < pA.d - 1 := by omega
      unfold hyperLoopOps evalHyper?
      simp only [hNotGe, hNotGeA, hLt, hLtA, ↓reduceIte, List.append_assoc]
      have hLayerStep :
          RunOptMatch (runOps (if layer = 0 then hypertreeLayer0Ops p else hypertreeLayerSuccOps p layer) s)
            (let xmssSigLen := (pA.len + pA.hp) * pA.n
             let wotsBytes := pA.len * pA.n
             if xmssSigLen ≤ htSigRest.size then
               let xsig := htSigRest.extract 0 xmssSigLen
               let htNext := htSigRest.extract xmssSigLen htSigRest.size
               if wotsBytes ≤ xsig.size then
                 let wsig := xsig.extract 0 wotsBytes
                 let auth := xsig.extract wotsBytes xsig.size
                 match evalWotsAll? pA layer psp ta8 kp4 wsig curNode with
                 | none => none
                 | some wpk =>
                     match evalMerkle? pA layer psp ta8 leafIdx auth wpk with
                     | none => none
                     | some root => some (htNext, root)
               else none
             else none)
            (fun r => { s with stack := .vBytes r.2 :: .vBytes r.1 :: .vBytes kp4 :: .vBytes ta8 ::
                        .vBigint treeIdx :: .vBytes R :: .vBytes psp ::
                        .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest }) := by
        by_cases h0 : layer = 0
        · subst h0; simp only [↓reduceIte] at hStk ⊢
          exact runOps_hypertreeLayer0 p pA hn hl1 hl2 hlen hhp hnPos hl2Eq
            msg pkSeed pkRoot psp R ta8 kp4 htSigRest curNode treeIdx leafIdx rest s hStk
        · simp only [h0, ↓reduceIte] at hStk ⊢
          exact runOps_hypertreeLayerSucc p pA layer hn hl1 hl2 hlen hhp hnPos hl2Eq
            msg pkSeed pkRoot psp R ta8 kp4 htSigRest curNode treeIdx leafIdx rest s hStk
      dsimp only at hLayerStep
      rw [Stack.Eval.runOps_append]
      by_cases hX : (pA.len + pA.hp) * pA.n ≤ htSigRest.size
      · simp only [hX, ↓reduceIte] at hLayerStep ⊢
        revert hLayerStep
        generalize htSigRest.extract 0 ((pA.len + pA.hp) * pA.n) = xsig
        generalize htSigRest.extract ((pA.len + pA.hp) * pA.n) htSigRest.size = htNext
        intro hLayerStep
        by_cases hW : pA.len * pA.n ≤ xsig.size
        · simp only [hW, ↓reduceIte] at hLayerStep ⊢
          cases hWots : evalWotsAll? pA layer psp ta8 kp4 (xsig.extract 0 (pA.len * pA.n)) curNode with
          | none =>
              simp only [hWots, Option.map_none, RunOptMatch] at hLayerStep ⊢
              obtain ⟨e, he⟩ := hLayerStep; rw [he]; exact ⟨e, rfl⟩
          | some wpk =>
              simp only [hWots] at hLayerStep ⊢
              cases hMerk : evalMerkle? pA layer psp ta8 leafIdx (xsig.extract (pA.len * pA.n) xsig.size) wpk with
              | none =>
                  simp only [hMerk, Option.map_none, RunOptMatch] at hLayerStep ⊢
                  obtain ⟨e, he⟩ := hLayerStep; rw [he]; exact ⟨e, rfl⟩
              | some root =>
                  simp only [hMerk, RunOptMatch] at hLayerStep ⊢
                  rw [hLayerStep]; dsimp only
                  rw [Stack.Eval.runOps_append]
                  have hUpd := runOps_updateLayer p.hp msg pkSeed pkRoot psp R ta8 kp4 htNext root treeIdx rest
                    { s with stack := .vBytes root :: .vBytes htNext :: .vBytes kp4 :: .vBytes ta8 ::
                        .vBigint treeIdx :: .vBytes R :: .vBytes psp ::
                        .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest }
                    rfl
                  rw [show ((1 : Int) <<< p.hp) = ((1 <<< pA.hp : Nat) : Int) by
                      rw [int_shiftLeft_one_eq_nat, hhp]] at hUpd
                  dsimp only at hUpd
                  cases hTa : num2binBE? (Int.tdiv treeIdx ((1 <<< pA.hp : Nat) : Int)) 8 with
                  | none =>
                      simp only [hTa, Option.map_none, RunOptMatch] at hUpd ⊢
                      obtain ⟨e, he⟩ := hUpd; rw [he]; exact ⟨e, rfl⟩
                  | some ta8' =>
                      simp only [hTa] at hUpd ⊢
                      cases hKp : num2binBE? (Int.tmod treeIdx ((1 <<< pA.hp : Nat) : Int)) 4 with
                      | none =>
                          simp only [hKp, Option.map_none, RunOptMatch] at hUpd ⊢
                          obtain ⟨e, he⟩ := hUpd; rw [he]; exact ⟨e, rfl⟩
                      | some kp4' =>
                          simp only [hKp, RunOptMatch] at hUpd ⊢
                          rw [hUpd]; dsimp only
                          have hRec := runOps_hyperLoop_epilogue p pA hn hl1 hl2 hlen hhp hd hnPos hl2Eq
                            msg pkSeed pkRoot psp R rest (k + 1) (layer + 1) (by omega) (by omega)
                            (Int.tdiv treeIdx ((1 <<< pA.hp : Nat) : Int)) (Int.tmod treeIdx ((1 <<< pA.hp : Nat) : Int))
                            ta8' kp4' root htNext
                            { s with stack := .vBytes kp4' :: .vBytes ta8' ::
                                .vBigint (Int.tdiv treeIdx ((1 <<< pA.hp : Nat) : Int)) ::
                                .vBigint (Int.tmod treeIdx ((1 <<< pA.hp : Nat) : Int)) ::
                                .vBytes root :: .vBytes htNext :: .vBytes R :: .vBytes psp ::
                                .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest }
                            (by simp)
                          exact hRec
        · simp only [hW, ↓reduceIte, Option.map_none, RunOptMatch] at hLayerStep ⊢
          obtain ⟨e, he⟩ := hLayerStep; rw [he]; exact ⟨e, rfl⟩
      · simp only [hX, ↓reduceIte, Option.map_none, RunOptMatch] at hLayerStep ⊢
        obtain ⟨e, he⟩ := hLayerStep; rw [he]; exact ⟨e, rfl⟩

/-! ## §8d. Top-Level Parametric Simulation (`runOps_emitVerifySLHDSABody_of_params`) -/

theorem runOps_emitVerifySLHDSABody_of_params (paramKey : String)
    (p : Stack.SlhDsa.Params) (pA : SlhDsaParams)
    (hKey : paramsByKey paramKey = some p)
    (hn : p.n = pA.n) (hh : p.h = pA.h) (hd : p.d = pA.d) (hhp : p.hp = pA.hp)
    (ha : p.a = pA.a) (hk : p.k = pA.k) (hl1 : p.len1 = pA.len1)
    (hl2 : p.len2 = pA.len2) (hlen : p.len = pA.len)
    (hnPos : 0 < p.n) (hnLt : p.n < 64) (hkPos : 0 < p.k) (hdPos : 0 < p.d)
    (hl2Eq : p.len2 = 3)
    (hDigestPos : 0 < (p.k * p.a + 7) / 8 + (p.h - p.hp + 7) / 8 + (p.hp + 7) / 8)
    (hLeafLe2 : (p.hp + 7) / 8 ≤ 2)
    (msg sig pk : ByteArray) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes pk :: .vBytes sig :: .vBytes msg :: rest) :
    RunOptMatch (runOps (emitVerifySLHDSABody paramKey) s)
      (slhDsaVerifyEval? pA msg sig pk)
      (fun b => { s with stack := .vBool b :: rest }) := by
  rw [emitVerifySLHDSABody_eq_decomp paramKey p hKey hnLt hdPos]
  rw [List.append_assoc]
  unfold phase0to6Ops slhDsaVerifyEval? expectedSigLen
  rw [← hn, ← hh, ← hd, ← hhp, ← ha, ← hk, ← hlen]
  dsimp only
  simp only [List.append_assoc, List.cons_append, List.nil_append]
  -- §0. BUG-011: OP_SIZE <expectedSigLen> OP_EQUALVERIFY
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ s hStk)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_size sig _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h)
    (step_push_bigint (Int.ofNat (p.n + p.k * (1 + p.a) * p.n + p.d * ((p.len + p.hp) * p.n))) _)]
  dsimp only
  by_cases hSigNe : sig.size ≠ p.n + p.k * (1 + p.a) * p.n + p.d * ((p.len + p.hp) * p.n)
  · rw [if_pos hSigNe]
    obtain ⟨e, he⟩ := step_equalverify_nat_err sig.size
      (p.n + p.k * (1 + p.a) * p.n + p.d * ((p.len + p.hp) * p.n))
      (.vBytes sig :: .vBytes pk :: .vBytes msg :: rest)
      { s with stack := .vBigint (Int.ofNat (p.n + p.k * (1 + p.a) * p.n + p.d * ((p.len + p.hp) * p.n))) ::
          .vBigint (Int.ofNat sig.size) :: .vBytes sig :: .vBytes pk :: .vBytes msg :: rest }
      rfl (by omega) hSigNe
    rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (fun _ _ h => by cases h), he]
    exact ⟨e, rfl⟩
  · have hSigEq : sig.size = p.n + p.k * (1 + p.a) * p.n + p.d * ((p.len + p.hp) * p.n) :=
      Classical.not_not.mp hSigNe
    rw [if_neg hSigNe]
    rw [runOps_cons_step (fun _ _ h => by cases h)
      (step_equalverify_nat_ok sig.size
        (p.n + p.k * (1 + p.a) * p.n + p.d * ((p.len + p.hp) * p.n))
        (.vBytes sig :: .vBytes pk :: .vBytes msg :: rest) _ rfl hSigEq)]
    -- §1. Parse pubkey -> pkSeed, pkRoot
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint (Int.ofNat p.n) _)]
    dsimp only
    by_cases hPkLt : pk.size < p.n
    · simp only [hPkLt, ↓reduceIte]
      obtain ⟨e, he⟩ := step_split_err pk p.n (.vBytes sig :: .vBytes msg :: rest)
        { s with stack := .vBigint (Int.ofNat p.n) :: .vBytes pk :: .vBytes sig :: .vBytes msg :: rest }
        rfl (by omega)
      rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (fun _ _ h => by cases h), he]
      exact ⟨e, rfl⟩
    · have hPkGe : p.n ≤ pk.size := by omega
      simp only [hPkLt, ↓reduceIte]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_split_ok pk p.n _ _ rfl hPkGe)]
      generalize pk.extract 0 p.n = pkSeed
      generalize pk.extract p.n pk.size = pkRoot
      have h64 : 64 - p.n > 0 := by omega
      simp only [h64, ↓reduceIte]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_over _ _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bytes (zerosN (64 - p.n)) _)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
      dsimp only
      unfold zerosN
      generalize pkSeed ++ ByteArray.mk (Array.replicate (64 - p.n) 0) = psp
      -- §2. Parse R from sig
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_roll 3 (.vBytes sig) _ rfl)]
      dsimp only [List.eraseIdx]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint (Int.ofNat p.n) _)]
      dsimp only
      by_cases hSigLt : sig.size < p.n
      · simp only [hSigLt, ↓reduceIte]
        obtain ⟨e, he⟩ := step_split_err sig p.n _
          { s with stack := .vBigint (Int.ofNat p.n) :: .vBytes sig :: .vBytes psp ::
              .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest }
          rfl (by omega)
        rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (fun _ _ h => by cases h), he]
        exact ⟨e, rfl⟩
      · have hSigGe : p.n ≤ sig.size := by omega
        simp only [hSigLt, ↓reduceIte]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_split_ok sig p.n _ _ rfl hSigGe)]
        generalize sig.extract 0 p.n = R
        generalize sig.extract p.n sig.size = sigRest
        -- §3. Hmsg
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_over _ _ _ _ rfl)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_pickStruct 5 (.vBytes pkSeed) _ rfl)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_pickStruct 3 (.vBytes R) _ rfl)]
        dsimp only
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_pickStruct 7 (.vBytes pkSeed) _ rfl)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_pickStruct 7 (.vBytes pkRoot) _ rfl)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_pickStruct 10 (.vBytes msg) _ rfl)]
        dsimp only
        revert hDigestPos hLeafLe2
        generalize (p.k * p.a + 7) / 8 = mdLen
        generalize (p.h - p.hp + 7) / 8 = treeIdxLen
        generalize (p.hp + 7) / 8 = leafIdxLen
        intro hDigestPos hLeafLe2
        revert hDigestPos
        generalize mdLen + treeIdxLen + leafIdxLen = digestLen
        intro hDigestPos
        rw [Stack.Eval.runOps_append]
        have hHmsg := runOps_emitSLHHmsg digestLen hDigestPos R pkSeed pkRoot msg
          (.vBytes sigRest :: .vBytes R :: .vBytes psp :: .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest)
          { s with stack := .vBytes msg :: .vBytes pkRoot :: .vBytes pkSeed :: .vBytes R ::
              .vBytes pkSeed :: .vBytes R :: .vBytes sigRest :: .vBytes R :: .vBytes psp ::
              .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest }
          rfl
        cases hEvH : evalHmsg? R pkSeed pkRoot msg digestLen with
        | none =>
            simp only [hEvH, RunOptMatch] at hHmsg ⊢
            obtain ⟨e, he⟩ := hHmsg; rw [he]; exact ⟨e, rfl⟩
        | some digest =>
            simp only [hEvH, RunOptMatch] at hHmsg ⊢
            rw [hHmsg]; dsimp only
            -- §4. Split digest -> md, drest -> treeBytes, leafBytes
            rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint (Int.ofNat mdLen) _)]
            by_cases hMdLt : digest.size < mdLen
            · simp only [hMdLt, ↓reduceIte]
              obtain ⟨e, he⟩ := step_split_err digest mdLen _
                { s with stack := .vBigint (Int.ofNat mdLen) :: .vBytes digest :: .vBytes sigRest ::
                    .vBytes R :: .vBytes psp :: .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest }
                rfl (by omega)
              rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (fun _ _ h => by cases h), he]
              exact ⟨e, rfl⟩
            · have hMdGe : mdLen ≤ digest.size := by omega
              simp only [hMdLt, ↓reduceIte]
              rw [runOps_cons_step (fun _ _ h => by cases h) (step_split_ok digest mdLen _ _ rfl hMdGe)]
              generalize digest.extract 0 mdLen = md
              generalize digest.extract mdLen digest.size = drest
              rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint (Int.ofNat treeIdxLen) _)]
              dsimp only
              by_cases hTiLt : drest.size < treeIdxLen
              · simp only [hTiLt, ↓reduceIte]
                obtain ⟨e, he⟩ := step_split_err drest treeIdxLen _
                  { s with stack := .vBigint (Int.ofNat treeIdxLen) :: .vBytes drest :: .vBytes md ::
                      .vBytes sigRest :: .vBytes R :: .vBytes psp :: .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest }
                  rfl (by omega)
                rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (fun _ _ h => by cases h), he]
                exact ⟨e, rfl⟩
              · have hTiGe : treeIdxLen ≤ drest.size := by omega
                simp only [hTiLt, ↓reduceIte]
                rw [runOps_cons_step (fun _ _ h => by cases h) (step_split_ok drest treeIdxLen _ _ rfl hTiGe)]
                have hTreeSz0 : (drest.extract 0 treeIdxLen).size = treeIdxLen :=
                  extract_size_le drest 0 treeIdxLen hTiGe (Nat.zero_le _)
                revert hTreeSz0
                generalize drest.extract 0 treeIdxLen = treeBytes
                generalize drest.extract treeIdxLen drest.size = leafBytes
                intro hTreeSz
                -- parseTreeIdx
                rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
                dsimp only
                have hTreeRev :
                    runOps (if treeIdxLen > 1 then emitReverseN treeIdxLen else [])
                      { s with stack := .vBytes treeBytes :: .vBytes leafBytes :: .vBytes md ::
                          .vBytes sigRest :: .vBytes R :: .vBytes psp ::
                          .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest } =
                    .ok { s with stack := .vBytes (if treeIdxLen > 1 then reverseBytes treeBytes else treeBytes) ::
                          .vBytes leafBytes :: .vBytes md ::
                          .vBytes sigRest :: .vBytes R :: .vBytes psp ::
                          .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest } := by
                  by_cases hGt : treeIdxLen > 1
                  · simp only [hGt, ↓reduceIte]
                    rw [runOps_emitReverseN treeIdxLen treeBytes _ _ hTreeSz rfl]
                    simp [hGt]
                  · simp only [hGt, ↓reduceIte, Stack.Eval.runOps_nil]
                rw [Stack.Eval.runOps_append, hTreeRev]; dsimp only
                generalize (if treeIdxLen > 1 then reverseBytes treeBytes else treeBytes) = treeRev
                rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 0 _)]
                rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 1 _)]
                rw [runOps_cons_step (fun _ _ h => by cases h) (step_num2bin_ok 0 1 _ _ _ rfl num2binEncode?_zero_one_top)]
                dsimp only
                rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
                rw [runOps_cons_step (fun _ _ h => by cases h) (step_bin2num _ _ _ rfl)]
                rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint ((1 <<< (p.h - p.hp) : Nat) : Int) _)]
                rw [runOps_cons_step (fun _ _ h => by cases h) (step_mod _ _ _ _ rfl (pow2_int_ne_zero_top (p.h - p.hp)))]
                dsimp only
                generalize Int.tmod (decodeMinimalLE (treeRev ++ ByteArray.mk #[0])) ((1 <<< (p.h - p.hp) : Nat) : Int) = treeIdx0
                -- parseLeafIdx
                rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
                dsimp only
                rw [Stack.Eval.runOps_append]
                have hLeafRev := runOps_emitReverseN_le2 leafIdxLen hLeafLe2 leafBytes
                  (.vBigint treeIdx0 :: .vBytes md :: .vBytes sigRest :: .vBytes R :: .vBytes psp ::
                    .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest)
                  { s with stack := .vBytes leafBytes :: .vBigint treeIdx0 :: .vBytes md ::
                      .vBytes sigRest :: .vBytes R :: .vBytes psp ::
                      .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest }
                  rfl
                cases hEvLR : reverseNBytes? leafIdxLen leafBytes with
                | none =>
                    simp only [hEvLR, RunOptMatch] at hLeafRev ⊢
                    obtain ⟨e, he⟩ := hLeafRev; rw [he]; exact ⟨e, rfl⟩
                | some leafRev =>
                    simp only [hEvLR, RunOptMatch] at hLeafRev ⊢
                    rw [hLeafRev]; dsimp only
                    rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 0 _)]
                    rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 1 _)]
                    rw [runOps_cons_step (fun _ _ h => by cases h) (step_num2bin_ok 0 1 _ _ _ rfl num2binEncode?_zero_one_top)]
                    dsimp only
                    rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
                    rw [runOps_cons_step (fun _ _ h => by cases h) (step_bin2num _ _ _ rfl)]
                    rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint ((1 <<< p.hp : Nat) : Int) _)]
                    rw [runOps_cons_step (fun _ _ h => by cases h) (step_mod _ _ _ _ rfl (pow2_int_ne_zero_top p.hp))]
                    dsimp only
                    generalize Int.tmod (decodeMinimalLE (leafRev ++ ByteArray.mk #[0])) ((1 <<< p.hp : Nat) : Int) = leafIdx0
                    -- §4b. treeAddr8
                    rw [runOps_cons_step (fun _ _ h => by cases h) (step_over _ _ _ _ rfl)]
                    dsimp only
                    rw [show ∀ (xs : List StackOp),
                        ((if decide (p.h - p.hp ≥ 64) = true then
                            [StackOp.push (.bigint 9), StackOp.opcode "OP_NUM2BIN", StackOp.push (.bigint 8),
                             StackOp.opcode "OP_SPLIT", StackOp.drop]
                          else [StackOp.push (.bigint 8), StackOp.opcode "OP_NUM2BIN"]) ++
                          (emitReverseN 8 ++ xs)) =
                        ((if decide (p.h - p.hp ≥ 64) = true then
                            [StackOp.push (.bigint 9), StackOp.opcode "OP_NUM2BIN", StackOp.push (.bigint 8),
                             StackOp.opcode "OP_SPLIT", StackOp.drop]
                          else [StackOp.push (.bigint 8), StackOp.opcode "OP_NUM2BIN"]) ++ emitReverseN 8) ++ xs
                        from fun _ => by simp [List.append_assoc]]
                    have hTa8 :
                        RunOptMatch
                          (runOps ((if decide (p.h - p.hp ≥ 64) = true then
                              [.push (.bigint 9), .opcode "OP_NUM2BIN", .push (.bigint 8), .opcode "OP_SPLIT", .drop]
                            else [.push (.bigint 8), .opcode "OP_NUM2BIN"]) ++ emitReverseN 8)
                            { s with stack := .vBigint treeIdx0 :: .vBigint leafIdx0 :: .vBigint treeIdx0 ::
                                .vBytes md :: .vBytes sigRest :: .vBytes R :: .vBytes psp ::
                                .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest })
                          (if p.h - p.hp ≥ 64 then num2bin8WideBE? treeIdx0 else num2binBE? treeIdx0 8)
                          (fun ta8 =>
                            { s with
                              stack := .vBytes ta8 :: .vBigint leafIdx0 :: .vBigint treeIdx0 ::
                                .vBytes md :: .vBytes sigRest :: .vBytes R :: .vBytes psp ::
                                .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest }) := by
                      by_cases hWide : p.h - p.hp ≥ 64
                      · simp only [hWide, decide_true, ↓reduceIte]
                        exact runOps_toBE8Wide treeIdx0 _ _ rfl
                      · simp only [hWide, decide_false, Bool.false_eq_true, ↓reduceIte]
                        exact runOps_toBE 8 (by omega) treeIdx0 _ _ rfl
                    rw [Stack.Eval.runOps_append]
                    cases hEvTa : (if p.h - p.hp ≥ 64 then num2bin8WideBE? treeIdx0 else num2binBE? treeIdx0 8) with
                    | none =>
                        simp only [hEvTa, RunOptMatch] at hTa8 ⊢
                        obtain ⟨e, he⟩ := hTa8; rw [he]; exact ⟨e, rfl⟩
                    | some ta8 =>
                        simp only [hEvTa, RunOptMatch] at hTa8 ⊢
                        rw [hTa8]; dsimp only
                        -- keypair4
                        rw [runOps_cons_step (fun _ _ h => by cases h) (step_over _ _ _ _ rfl)]
                        dsimp only
                        rw [show ∀ (xs : List StackOp),
                            StackOp.push (.bigint 4) :: StackOp.opcode "OP_NUM2BIN" :: (emitReverseN 4 ++ xs) =
                            ([StackOp.push (.bigint 4), StackOp.opcode "OP_NUM2BIN"] ++ emitReverseN 4) ++ xs
                            from fun _ => rfl]
                        have hKp4 := runOps_toBE 4 (by omega) leafIdx0
                          (.vBytes ta8 :: .vBigint leafIdx0 :: .vBigint treeIdx0 :: .vBytes md ::
                            .vBytes sigRest :: .vBytes R :: .vBytes psp ::
                            .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest)
                          { s with stack := .vBigint leafIdx0 :: .vBytes ta8 :: .vBigint leafIdx0 ::
                              .vBigint treeIdx0 :: .vBytes md :: .vBytes sigRest :: .vBytes R :: .vBytes psp ::
                              .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest }
                          rfl
                        rw [show (Int.ofNat 4 : Int) = 4 from rfl] at hKp4
                        rw [Stack.Eval.runOps_append]
                        cases hEvKp : num2binBE? leafIdx0 4 with
                        | none =>
                            simp only [hEvKp, RunOptMatch] at hKp4 ⊢
                            obtain ⟨e, he⟩ := hKp4; rw [he]; exact ⟨e, rfl⟩
                        | some kp4 =>
                            simp only [hEvKp, RunOptMatch] at hKp4 ⊢
                            rw [hKp4]; dsimp only
                            -- §5. Parse FORS sig
                            generalize p.k * (1 + p.a) * p.n = forsSigLen
                            rw [runOps_cons_step (fun _ _ h => by cases h) (step_roll 5 (.vBytes sigRest) _ rfl)]
                            dsimp only [List.eraseIdx]
                            rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint (Int.ofNat forsSigLen) _)]
                            dsimp only
                            by_cases hFLt : sigRest.size < forsSigLen
                            · simp only [hFLt, ↓reduceIte]
                              obtain ⟨e, he⟩ := step_split_err sigRest forsSigLen _
                                { s with stack := .vBigint (Int.ofNat forsSigLen) :: .vBytes sigRest ::
                                    .vBytes kp4 :: .vBytes ta8 :: .vBigint leafIdx0 :: .vBigint treeIdx0 ::
                                    .vBytes md :: .vBytes R :: .vBytes psp ::
                                    .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest }
                                rfl (by omega)
                              rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (fun _ _ h => by cases h), he]
                              exact ⟨e, rfl⟩
                            · have hFGe : forsSigLen ≤ sigRest.size := by omega
                              simp only [hFLt, ↓reduceIte]
                              rw [runOps_cons_step (fun _ _ h => by cases h) (step_split_ok sigRest forsSigLen _ _ rfl hFGe)]
                              generalize sigRest.extract 0 forsSigLen = forsSig
                              generalize sigRest.extract forsSigLen sigRest.size = htSigRest
                              -- §6. FORS
                              rw [runOps_cons_step (fun _ _ h => by cases h) (step_pickStruct 8 (.vBytes psp) _ rfl)]
                              rw [runOps_cons_step (fun _ _ h => by cases h) (step_pickStruct 4 (.vBytes ta8) _ rfl)]
                              rw [runOps_cons_step (fun _ _ h => by cases h) (step_pickStruct 4 (.vBytes kp4) _ rfl)]
                              dsimp only
                              rw [runOps_cons_step (fun _ _ h => by cases h) (step_roll 4 (.vBytes forsSig) _ rfl)]
                              dsimp only [List.eraseIdx]
                              rw [runOps_cons_step (fun _ _ h => by cases h) (step_roll 9 (.vBytes md) _ rfl)]
                              dsimp only [List.eraseIdx]
                              rw [Stack.Eval.runOps_append]
                              have hFors := runOps_emitSLHFors p pA hn ha hk hkPos psp ta8 kp4 forsSig md
                                (.vBytes htSigRest :: .vBytes kp4 :: .vBytes ta8 :: .vBigint leafIdx0 ::
                                  .vBigint treeIdx0 :: .vBytes R :: .vBytes psp ::
                                  .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest)
                                { s with stack := .vBytes md :: .vBytes forsSig :: .vBytes kp4 :: .vBytes ta8 ::
                                    .vBytes psp :: .vBytes htSigRest :: .vBytes kp4 :: .vBytes ta8 ::
                                    .vBigint leafIdx0 :: .vBigint treeIdx0 :: .vBytes R :: .vBytes psp ::
                                    .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest }
                                rfl
                              cases hEvF : evalFors? pA psp ta8 kp4 forsSig md with
                              | none =>
                                  simp only [hEvF, RunOptMatch] at hFors ⊢
                                  obtain ⟨e, he⟩ := hFors; rw [he]; exact ⟨e, rfl⟩
                              | some forsPk =>
                                  simp only [hEvF, RunOptMatch] at hFors ⊢
                                  rw [hFors]; dsimp only
                                  rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
                                  rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
                                  rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
                                  rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
                                  dsimp only
                                  rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ _ rfl)]
                                  -- §7 + §8 + §9: hyperLoop + epilogue
                                  have hHyp := runOps_hyperLoop_epilogue p pA hn hl1 hl2 hlen hhp hd hnPos hl2Eq
                                    msg pkSeed pkRoot psp R rest p.d 0 (by omega) hdPos
                                    treeIdx0 leafIdx0 ta8 kp4 forsPk htSigRest
                                    { s with stack := .vBytes forsPk :: .vBytes htSigRest :: .vBytes kp4 :: .vBytes ta8 ::
                                        .vBigint leafIdx0 :: .vBigint treeIdx0 :: .vBytes R :: .vBytes psp ::
                                        .vBytes pkRoot :: .vBytes pkSeed :: .vBytes msg :: rest }
                                    (by simp)
                                  cases hEvHyp : evalHyper? pA psp 0 treeIdx0 leafIdx0 ta8 kp4 forsPk htSigRest with
                                  | none =>
                                      simp only [hEvHyp, Option.map_none, RunOptMatch] at hHyp ⊢
                                      exact hHyp
                                  | some finalRoot =>
                                      simp only [hEvHyp, Option.map_some, RunOptMatch] at hHyp ⊢
                                      exact hHyp

/-! ## §9. `noFlatIfTokens`, Lowering, and Per-Param-Set Dispatch Theorems -/

private theorem noFlatIfTokens_reverseSplitPhase : ∀ k, noFlatIfTokens (reverseSplitPhase k) = true
  | 0 => by simp [reverseSplitPhase, noFlatIfTokens]
  | k + 1 => by simp [reverseSplitPhase, noFlatIfTokens_append, noFlatIfTokens_reverseSplitPhase k, noFlatIfTokens]

private theorem noFlatIfTokens_reverseConcatPhase : ∀ k, noFlatIfTokens (reverseConcatPhase k) = true
  | 0 => by simp [reverseConcatPhase, noFlatIfTokens]
  | k + 1 => by simp [reverseConcatPhase, noFlatIfTokens_append, noFlatIfTokens_reverseConcatPhase k, noFlatIfTokens]

private theorem noFlatIfTokens_emitReverseN (n : Nat) : noFlatIfTokens (emitReverseN n) = true := by
  unfold emitReverseN
  split
  · simp [noFlatIfTokens]
  · simp [noFlatIfTokens_append, noFlatIfTokens_reverseSplitPhase, noFlatIfTokens_reverseConcatPhase]

private theorem noFlatIfTokens_emitBuildADRS18 (layer typ chain ta8Depth : Nat) (kp4 : Kp4Source) :
    noFlatIfTokens (emitBuildADRS18 layer typ chain ta8Depth kp4) = true := by
  unfold emitBuildADRS18
  cases kp4 <;> simp [noFlatIfTokens]

private theorem noFlatIfTokens_emitBuildADRS (layer typ chain ta8Depth : Nat) (kp4 : Kp4Source) (h : HashSource) :
    noFlatIfTokens (emitBuildADRS layer typ chain ta8Depth kp4 h) = true := by
  unfold emitBuildADRS
  cases h <;> simp [noFlatIfTokens_append, noFlatIfTokens_emitBuildADRS18, noFlatIfTokens]

private theorem noFlatIfTokens_emitSLHT_raw (n d : Nat) : noFlatIfTokens (emitSLHT_raw n d) = true := by
  unfold emitSLHT_raw
  by_cases h : n < 32 <;> simp [h, noFlatIfTokens]

private theorem noFlatIfTokens_slhChainStepThen (n d : Nat) : noFlatIfTokens (slhChainStepThen n d) = true := by
  unfold slhChainStepThen
  by_cases h : n < 32 <;> simp [h, noFlatIfTokens_append, noFlatIfTokens_emitReverseN, noFlatIfTokens]

private theorem noFlatIfTokens_slhChainLoop_go (body : List StackOp) (hBody : noFlatIfTokens body = true) :
    ∀ (i : Nat) (acc : List StackOp), noFlatIfTokens acc = true →
      noFlatIfTokens (slhChainLoop.go ([.over, .opcode "OP_0NOTEQUAL", .ifOp body none] : List StackOp) i acc) = true := by
  intro i
  induction hRem : (15 - i) generalizing i with
  | zero =>
      intro acc hAcc; unfold slhChainLoop.go
      have hGe : i ≥ 15 := by omega
      simp [hGe, hAcc]
  | succ k ih =>
      intro acc hAcc; unfold slhChainLoop.go
      have hNotGe : ¬(i ≥ 15) := by omega
      simp only [hNotGe, ↓reduceIte]
      apply ih (i + 1) (by omega)
      simp [noFlatIfTokens_append, hAcc, hBody, noFlatIfTokens]

private theorem noFlatIfTokens_emitSLHOneChain (n layer chainIdx pspD ta8D kp4D : Nat) :
    noFlatIfTokens (emitSLHOneChain n layer chainIdx pspD ta8D kp4D) = true := by
  unfold emitSLHOneChain slhChainLoop
  simp [noFlatIfTokens_append, noFlatIfTokens_emitBuildADRS18,
    noFlatIfTokens_slhChainLoop_go _ (noFlatIfTokens_slhChainStepThen _ _), noFlatIfTokens]

private theorem noFlatIfTokens_emitWotsByteBlock (n layer byteIdx : Nat) :
    noFlatIfTokens (emitWotsByteBlock n layer byteIdx) = true := by
  unfold emitWotsByteBlock
  by_cases h : byteIdx + 1 < n <;>
    simp [h, noFlatIfTokens_append, noFlatIfTokens_emitSLHOneChain, noFlatIfTokens]

private theorem noFlatIfTokens_emitWotsAllBytes_go (n layer : Nat) :
    ∀ (i : Nat) (acc : List StackOp), noFlatIfTokens acc = true →
      noFlatIfTokens (emitWotsAllBytes.go n layer i acc) = true := by
  intro i
  induction hRem : (n - i) generalizing i with
  | zero =>
      intro acc hAcc; unfold emitWotsAllBytes.go
      have hGe : i ≥ n := by omega
      simp [hGe, hAcc]
  | succ k ih =>
      intro acc hAcc; unfold emitWotsAllBytes.go
      have hNotGe : ¬(i ≥ n) := by omega
      simp only [hNotGe, ↓reduceIte]
      apply ih (i + 1) (by omega)
      simp [noFlatIfTokens_append, hAcc, noFlatIfTokens_emitWotsByteBlock]

private theorem noFlatIfTokens_emitWotsChecksumChains_go (n layer len1 len2 : Nat) :
    ∀ (ci : Nat) (acc : List StackOp), noFlatIfTokens acc = true →
      noFlatIfTokens (emitWotsChecksumChains.go n layer len1 len2 ci acc) = true := by
  intro ci
  induction hRem : (len2 - ci) generalizing ci with
  | zero =>
      intro acc hAcc; unfold emitWotsChecksumChains.go
      have hGe : ci ≥ len2 := by omega
      simp [hGe, hAcc]
  | succ k ih =>
      intro acc hAcc; unfold emitWotsChecksumChains.go
      have hNotGe : ¬(ci ≥ len2) := by omega
      simp only [hNotGe, ↓reduceIte]
      apply ih (ci + 1) (by omega)
      simp [noFlatIfTokens_append, hAcc, noFlatIfTokens_emitSLHOneChain, noFlatIfTokens]

private theorem noFlatIfTokens_emitSLHWotsAll (p : Stack.SlhDsa.Params) (layer : Nat) :
    noFlatIfTokens (emitSLHWotsAll p layer) = true := by
  unfold emitSLHWotsAll emitWotsAllBytes emitWotsChecksumChains
  simp [noFlatIfTokens_append, noFlatIfTokens_emitWotsAllBytes_go,
    noFlatIfTokens_emitWotsChecksumChains_go, noFlatIfTokens_emitBuildADRS,
    noFlatIfTokens_emitSLHT_raw, noFlatIfTokens]

private theorem noFlatIfTokens_merkleAuthHashOps (n layer j : Nat) :
    noFlatIfTokens (merkleAuthHashOps n layer j) = true := by
  unfold merkleAuthHashOps
  simp [noFlatIfTokens_append, noFlatIfTokens_emitReverseN,
    noFlatIfTokens_emitBuildADRS, noFlatIfTokens_emitSLHT_raw, noFlatIfTokens]

private theorem noFlatIfTokens_merkleStep (n layer j : Nat) :
    noFlatIfTokens (merkleStep n layer j) = true := by
  unfold merkleStep
  by_cases hj : j > 0 <;>
    simp [hj, noFlatIfTokens_merkleAuthHashOps, noFlatIfTokens]

private theorem noFlatIfTokens_mergeSteps (layer n hp : Nat) :
    ∀ (j : Nat) (acc : List StackOp), noFlatIfTokens acc = true →
      noFlatIfTokens (emitSLHMerkle.mergeSteps layer n hp j acc) = true := by
  intro j
  induction hRem : (hp - j) generalizing j with
  | zero =>
      intro acc hAcc; unfold emitSLHMerkle.mergeSteps
      have hGe : j ≥ hp := by omega
      simp [hGe, hAcc]
  | succ k ih =>
      intro acc hAcc; unfold emitSLHMerkle.mergeSteps
      have hNotGe : ¬(j ≥ hp) := by omega
      simp only [hNotGe, ↓reduceIte]
      apply ih (j + 1) (by omega)
      simp [noFlatIfTokens_append, hAcc, noFlatIfTokens_merkleStep]

private theorem noFlatIfTokens_emitSLHMerkle (p : Stack.SlhDsa.Params) (layer : Nat) :
    noFlatIfTokens (emitSLHMerkle p layer) = true := by
  unfold emitSLHMerkle
  simp [noFlatIfTokens_append, noFlatIfTokens_mergeSteps, noFlatIfTokens]

private theorem noFlatIfTokens_forsExtractIdx (a i : Nat) :
    noFlatIfTokens (forsExtractIdx a i) = true := by
  unfold forsExtractIdx
  dsimp only
  split <;> split <;> split <;>
    simp [noFlatIfTokens_append, noFlatIfTokens_emitReverseN, noFlatIfTokens]

private theorem noFlatIfTokens_forsLeafHashOps (n a i : Nat) :
    noFlatIfTokens (forsLeafHashOps n a i) = true := by
  unfold forsLeafHashOps
  by_cases hi : i > 0 <;>
    simp [hi, noFlatIfTokens_append, noFlatIfTokens_emitReverseN,
      noFlatIfTokens_emitBuildADRS, noFlatIfTokens_emitSLHT_raw, noFlatIfTokens]

private theorem noFlatIfTokens_forsAuthHashOps (n a i j : Nat) :
    noFlatIfTokens (forsAuthHashOps n a i j) = true := by
  unfold forsAuthHashOps
  dsimp only
  by_cases hb : i * (1 <<< (a - j - 1)) > 0 <;>
    simp [hb, noFlatIfTokens_append, noFlatIfTokens_emitReverseN,
      noFlatIfTokens_emitBuildADRS, noFlatIfTokens_emitSLHT_raw, noFlatIfTokens]

private theorem noFlatIfTokens_forsAuthStep (n a i j : Nat) :
    noFlatIfTokens (Stack.SlhDsa.forsAuthStep n a i j) = true := by
  unfold Stack.SlhDsa.forsAuthStep
  by_cases hj : j > 0 <;>
    simp [hj, noFlatIfTokens_forsAuthHashOps, noFlatIfTokens]

private theorem noFlatIfTokens_forsAuthSteps (n a i : Nat) :
    ∀ (j : Nat) (acc : List StackOp), noFlatIfTokens acc = true →
      noFlatIfTokens (forsTree.authSteps n a i j acc) = true := by
  intro j
  induction hRem : (a - j) generalizing j with
  | zero =>
      intro acc hAcc; unfold forsTree.authSteps
      have hGe : j ≥ a := by omega
      simp [hGe, hAcc]
  | succ k ih =>
      intro acc hAcc; unfold forsTree.authSteps
      have hNotGe : ¬(j ≥ a) := by omega
      simp only [hNotGe, ↓reduceIte]
      apply ih (j + 1) (by omega)
      simp [noFlatIfTokens_append, hAcc, noFlatIfTokens_forsAuthStep]

private theorem noFlatIfTokens_forsTree (n a i : Nat) :
    noFlatIfTokens (forsTree n a i) = true := by
  unfold forsTree
  simp [noFlatIfTokens_append, noFlatIfTokens_forsExtractIdx,
    noFlatIfTokens_forsLeafHashOps, noFlatIfTokens_forsAuthSteps, noFlatIfTokens]

private theorem noFlatIfTokens_forsTrees (n a k : Nat) :
    ∀ (i : Nat) (acc : List StackOp), noFlatIfTokens acc = true →
      noFlatIfTokens (emitSLHFors.trees n a k i acc) = true := by
  intro i
  induction hRem : (k - i) generalizing i with
  | zero =>
      intro acc hAcc; unfold emitSLHFors.trees
      have hGe : i ≥ k := by omega
      simp [hGe, hAcc]
  | succ m ih =>
      intro acc hAcc; unfold emitSLHFors.trees
      have hNotGe : ¬(i ≥ k) := by omega
      simp only [hNotGe, ↓reduceIte]
      apply ih (i + 1) (by omega)
      simp [noFlatIfTokens_append, hAcc, noFlatIfTokens_forsTree]

private theorem noFlatIfTokens_emitSLHFors (p : Stack.SlhDsa.Params) :
    noFlatIfTokens (emitSLHFors p) = true := by
  unfold emitSLHFors
  simp [noFlatIfTokens_append, noFlatIfTokens_forsTrees,
    noFlatIfTokens_emitBuildADRS, noFlatIfTokens_emitSLHT_raw, noFlatIfTokens]

private theorem noFlatIfTokens_hmsgMultiBlock_go (outLen blocks : Nat) :
    ∀ (ctr : Nat) (acc : List StackOp), noFlatIfTokens acc = true →
      noFlatIfTokens (hmsgMultiBlock.go outLen blocks ctr acc) = true := by
  intro ctr
  induction hRem : (blocks - ctr) generalizing ctr with
  | zero =>
      intro acc hAcc; unfold hmsgMultiBlock.go
      have hGe : ctr ≥ blocks := by omega
      simp [hGe, hAcc]
  | succ m ih =>
      intro acc hAcc; unfold hmsgMultiBlock.go
      have hNotGe : ¬(ctr ≥ blocks) := by omega
      simp only [hNotGe, ↓reduceIte]
      apply ih (ctr + 1) (by omega)
      by_cases hL : ctr + 1 = blocks
      · by_cases hR : outLen - ctr * 32 < 32 <;>
          simp [hL, hR, noFlatIfTokens_append, hAcc, noFlatIfTokens]
      · simp [hL, noFlatIfTokens_append, hAcc, noFlatIfTokens]

private theorem noFlatIfTokens_emitSLHHmsg (outLen : Nat) :
    noFlatIfTokens (emitSLHHmsg outLen) = true := by
  unfold emitSLHHmsg hmsgMultiBlock
  by_cases h1 : (outLen + 31) / 32 = 1
  · by_cases hLt : outLen < 32 <;> simp [h1, hLt, noFlatIfTokens]
  · simp [h1, noFlatIfTokens_hmsgMultiBlock_go, noFlatIfTokens]

private theorem noFlatIfTokens_phase0to6Ops (p : Stack.SlhDsa.Params) :
    noFlatIfTokens (phase0to6Ops p) = true := by
  unfold phase0to6Ops
  dsimp only
  simp only [noFlatIfTokens_append, noFlatIfTokens_emitSLHHmsg, noFlatIfTokens_emitSLHFors,
    noFlatIfTokens_emitReverseN, Bool.and_true]
  have h1 : noFlatIfTokens (if (p.h - p.hp + 7) / 8 > 1 then emitReverseN ((p.h - p.hp + 7) / 8) else []) = true := by
    split <;> simp [noFlatIfTokens_emitReverseN, noFlatIfTokens]
  have h2 : noFlatIfTokens (if (p.hp + 7) / 8 > 1 then emitReverseN ((p.hp + 7) / 8) else []) = true := by
    split <;> simp [noFlatIfTokens_emitReverseN, noFlatIfTokens]
  have h3 : noFlatIfTokens (if 64 ≤ p.h - p.hp then
      [.push (.bigint 9), .opcode "OP_NUM2BIN", .push (.bigint 8), .opcode "OP_SPLIT", .drop]
    else [.push (.bigint 8), .opcode "OP_NUM2BIN"]) = true := by
    split <;> simp [noFlatIfTokens]
  simp [h1, h2, h3, noFlatIfTokens]

private theorem noFlatIfTokens_hyperLoopOps (p : Stack.SlhDsa.Params) :
    ∀ (layer : Nat), noFlatIfTokens (hyperLoopOps p layer) = true := by
  intro layer
  induction hRem : (p.d - layer) generalizing layer with
  | zero =>
      unfold hyperLoopOps
      have hGe : layer ≥ p.d := by omega
      simp [hGe, noFlatIfTokens]
  | succ k ih =>
      unfold hyperLoopOps
      have hNotGe : ¬(layer ≥ p.d) := by omega
      simp only [hNotGe, ↓reduceIte, noFlatIfTokens_append, ih (layer + 1) (by omega), Bool.and_true]
      have hL : noFlatIfTokens (if layer = 0 then hypertreeLayer0Ops p else hypertreeLayerSuccOps p layer) = true := by
        split
        · unfold hypertreeLayer0Ops
          simp [noFlatIfTokens_append, noFlatIfTokens_emitSLHWotsAll, noFlatIfTokens_emitSLHMerkle, noFlatIfTokens]
        · unfold hypertreeLayerSuccOps
          simp [noFlatIfTokens_append, noFlatIfTokens_emitSLHWotsAll, noFlatIfTokens_emitSLHMerkle, noFlatIfTokens]
      have hU : noFlatIfTokens (if layer < p.d - 1 then updateLayerOps p.hp else []) = true := by
        split
        · unfold updateLayerOps
          simp [noFlatIfTokens_append, noFlatIfTokens_emitReverseN, noFlatIfTokens]
        · simp [noFlatIfTokens]
      simp [hL, hU]

private theorem noFlatIfTokens_epilogueOps : noFlatIfTokens epilogueOps = true := by
  simp [epilogueOps, noFlatIfTokens]

theorem noFlatIfTokens_emitVerifySLHDSABody_of_params (paramKey : String) (p : Stack.SlhDsa.Params)
    (hKey : paramsByKey paramKey = some p) (hnLt : p.n < 64) (hd : 0 < p.d) :
    noFlatIfTokens (emitVerifySLHDSABody paramKey) = true := by
  rw [emitVerifySLHDSABody_eq_decomp paramKey p hKey hnLt hd]
  simp [noFlatIfTokens_append, noFlatIfTokens_phase0to6Ops,
    noFlatIfTokens_hyperLoopOps, noFlatIfTokens_epilogueOps]

/-! ## §9b. Dispatch Helpers for `CryptoDispatch` (All 6 FIPS 205 SHA-2 Sets) -/

def slhDsaParamKey? : String → Option String
  | "verifySLHDSA_SHA2_128s" => some "SHA2_128s"
  | "verifySLHDSA_SHA2_128f" => some "SHA2_128f"
  | "verifySLHDSA_SHA2_192s" => some "SHA2_192s"
  | "verifySLHDSA_SHA2_192f" => some "SHA2_192f"
  | "verifySLHDSA_SHA2_256s" => some "SHA2_256s"
  | "verifySLHDSA_SHA2_256f" => some "SHA2_256f"
  | _ => none

def slhDsaBuiltinSig (func : String) : Option (List ValType × ValType) :=
  match slhDsaParamKey? func with
  | some _ => some ([.tBytes, .tBytes, .tBytes], .tBool)
  | none   => none

def slhDsaBuiltinBody (func : String) : List StackOp :=
  match slhDsaParamKey? func with
  | some key => emitVerifySLHDSABody key
  | none     => []

private theorem slhDsaParamKey?_cases {func key : String} (h : slhDsaParamKey? func = some key) :
    (func = "verifySLHDSA_SHA2_128s" ∧ key = "SHA2_128s") ∨
    (func = "verifySLHDSA_SHA2_128f" ∧ key = "SHA2_128f") ∨
    (func = "verifySLHDSA_SHA2_192s" ∧ key = "SHA2_192s") ∨
    (func = "verifySLHDSA_SHA2_192f" ∧ key = "SHA2_192f") ∨
    (func = "verifySLHDSA_SHA2_256s" ∧ key = "SHA2_256s") ∨
    (func = "verifySLHDSA_SHA2_256f" ∧ key = "SHA2_256f") := by
  unfold slhDsaParamKey? at h
  split at h <;> simp only [Option.some.injEq, reduceCtorEq] at h <;> subst h <;> simp

theorem noFlatIfTokens_slhDsaBuiltinBody {func : String} {sig : List ValType × ValType}
    (h : slhDsaBuiltinSig func = some sig) :
    noFlatIfTokens (slhDsaBuiltinBody func) = true := by
  unfold slhDsaBuiltinSig at h
  cases hK : slhDsaParamKey? func with
  | none => rw [hK] at h; cases h
  | some key =>
      unfold slhDsaBuiltinBody
      rw [hK]
      rcases slhDsaParamKey?_cases hK with
        ⟨_, rfl⟩ | ⟨_, rfl⟩ | ⟨_, rfl⟩ | ⟨_, rfl⟩ | ⟨_, rfl⟩ | ⟨_, rfl⟩
      · exact noFlatIfTokens_emitVerifySLHDSABody_of_params "SHA2_128s" paramsSHA2_128s rfl (by decide) (by decide)
      · exact noFlatIfTokens_emitVerifySLHDSABody_of_params "SHA2_128f" paramsSHA2_128f rfl (by decide) (by decide)
      · exact noFlatIfTokens_emitVerifySLHDSABody_of_params "SHA2_192s" paramsSHA2_192s rfl (by decide) (by decide)
      · exact noFlatIfTokens_emitVerifySLHDSABody_of_params "SHA2_192f" paramsSHA2_192f rfl (by decide) (by decide)
      · exact noFlatIfTokens_emitVerifySLHDSABody_of_params "SHA2_256s" paramsSHA2_256s rfl (by decide) (by decide)
      · exact noFlatIfTokens_emitVerifySLHDSABody_of_params "SHA2_256f" paramsSHA2_256f rfl (by decide) (by decide)

theorem isStatefulBuiltinOverride_false_slhDsa {func : String} {sig : List ValType × ValType}
    (h : slhDsaBuiltinSig func = some sig) :
    ANF.Eval.isStatefulBuiltinOverride func = false := by
  unfold slhDsaBuiltinSig at h
  cases hK : slhDsaParamKey? func with
  | none => rw [hK] at h; cases h
  | some key =>
      rcases slhDsaParamKey?_cases hK with
        ⟨rfl, _⟩ | ⟨rfl, _⟩ | ⟨rfl, _⟩ | ⟨rfl, _⟩ | ⟨rfl, _⟩ | ⟨rfl, _⟩
      all_goals decide +kernel

theorem lowerValueP_call_slhDsa (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lu : List (String × Nat)) (outerProt lb : List String)
    (constInts : List (String × Int)) (sm : Lower.StackMap) (bn func : String)
    (args : List String) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    {argTys : List ValType} {retTy : ValType}
    (h : slhDsaBuiltinSig func = some (argTys, retTy))
    (hLen : args.length = argTys.length) :
    Lower.lowerValueP progMethods props budget idx lu outerProt lb constInts sm bn
      (.call func args) rawSlots insideBranch arrayElems =
      let (argOps, sm1) := Lower.lowerArgsLive idx lu outerProt args sm args
      (argOps ++ slhDsaBuiltinBody func, (sm1.popN args.length).push bn, lb) := by
  unfold slhDsaBuiltinSig at h
  cases hK : slhDsaParamKey? func with
  | none => rw [hK] at h; cases h
  | some key =>
      rw [hK] at h
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      rcases args with _ | ⟨msg, _ | ⟨sig, _ | ⟨pk, _ | _⟩⟩⟩ <;> try (simp at hLen)
      unfold slhDsaBuiltinBody
      rw [hK]
      rcases slhDsaParamKey?_cases hK with
        ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩
      · have hExt : Lower.isExtractor "verifySLHDSA_SHA2_128s" = false := by decide +kernel
        unfold Lower.lowerValueP
        simp only [hExt, String.reduceEq, decide_false, decide_true, Bool.or_false,
          Bool.false_eq_true, ↓reduceIte]
        simp only [Lower.lowerVerifySlhDsaOpsLive, Lower.lowerArgsLive, List.append_nil, List.append_assoc]
        rfl
      · have hExt : Lower.isExtractor "verifySLHDSA_SHA2_128f" = false := by decide +kernel
        unfold Lower.lowerValueP
        simp only [hExt, String.reduceEq, decide_false, decide_true, Bool.or_false,
          Bool.or_true, Bool.false_eq_true, ↓reduceIte]
        simp only [Lower.lowerVerifySlhDsaOpsLive, Lower.lowerArgsLive, List.append_nil, List.append_assoc]
        rfl
      · have hExt : Lower.isExtractor "verifySLHDSA_SHA2_192s" = false := by decide +kernel
        unfold Lower.lowerValueP
        simp only [hExt, String.reduceEq, decide_false, decide_true, Bool.or_false,
          Bool.or_true, Bool.false_eq_true, ↓reduceIte]
        simp only [Lower.lowerVerifySlhDsaOpsLive, Lower.lowerArgsLive, List.append_nil, List.append_assoc]
        rfl
      · have hExt : Lower.isExtractor "verifySLHDSA_SHA2_192f" = false := by decide +kernel
        unfold Lower.lowerValueP
        simp only [hExt, String.reduceEq, decide_false, decide_true, Bool.or_false,
          Bool.or_true, Bool.false_eq_true, ↓reduceIte]
        simp only [Lower.lowerVerifySlhDsaOpsLive, Lower.lowerArgsLive, List.append_nil, List.append_assoc]
        rfl
      · have hExt : Lower.isExtractor "verifySLHDSA_SHA2_256s" = false := by decide +kernel
        unfold Lower.lowerValueP
        simp only [hExt, String.reduceEq, decide_false, decide_true, Bool.or_false,
          Bool.or_true, Bool.false_eq_true, ↓reduceIte]
        simp only [Lower.lowerVerifySlhDsaOpsLive, Lower.lowerArgsLive, List.append_nil, List.append_assoc]
        rfl
      · have hExt : Lower.isExtractor "verifySLHDSA_SHA2_256f" = false := by decide +kernel
        unfold Lower.lowerValueP
        simp only [hExt, String.reduceEq, decide_false, decide_true, Bool.or_false,
          Bool.or_true, Bool.false_eq_true, ↓reduceIte]
        simp only [Lower.lowerVerifySlhDsaOpsLive, Lower.lowerArgsLive, List.append_nil, List.append_assoc]
        rfl

private theorem liftRunOptMatch_slhDsa {func paramKey : String}
    {p : Stack.SlhDsa.Params} {pA : SlhDsaParams}
    {msgV sigV pkV : Value} {rest : List Value} {s0 : StackState}
    (hKey : paramsByKey paramKey = some p)
    (hn : p.n = pA.n) (hh : p.h = pA.h) (hd : p.d = pA.d) (hhp : p.hp = pA.hp)
    (ha : p.a = pA.a) (hk : p.k = pA.k) (hl1 : p.len1 = pA.len1)
    (hl2 : p.len2 = pA.len2) (hlen : p.len = pA.len)
    (hnPos : 0 < p.n) (hnLt : p.n < 64) (hkPos : 0 < p.k) (hdPos : 0 < p.d)
    (hl2Eq : p.len2 = 3)
    (hDigestPos : 0 < (p.k * p.a + 7) / 8 + (p.h - p.hp + 7) / 8 + (p.hp + 7) / 8)
    (hLeafLe2 : (p.hp + 7) / 8 ≤ 2)
    (hCall : ∀ m s pk,
      ANF.Eval.callBuiltin? func [.vBytes m, .vBytes s, .vBytes pk] =
        match slhDsaVerifyEval? pA m s pk with
        | some b => .ok (some (.vBool b))
        | none   => .error .assertFailed)
    (hMsg : valMatchesType msgV .tBytes)
    (hSig : valMatchesType sigV .tBytes)
    (hPk : valMatchesType pkV .tBytes)
    (hStk : s0.stack = pkV :: sigV :: msgV :: rest) :
    (∃ vRes, ANF.Eval.callBuiltin? func [msgV, sigV, pkV] = .ok (some vRes) ∧
             runOps (emitVerifySLHDSABody paramKey) s0 = .ok { s0 with stack := vRes :: rest } ∧
             valMatchesType vRes .tBool) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? func [msgV, sigV, pkV] = .error e1 ∧
              runOps (emitVerifySLHDSABody paramKey) s0 = .error e2) := by
  cases msgV <;> try (simp [valMatchesType] at hMsg)
  cases sigV <;> try (simp [valMatchesType] at hSig)
  cases pkV <;> try (simp [valMatchesType] at hPk)
  rename_i m sg pk
  have hSim := runOps_emitVerifySLHDSABody_of_params paramKey p pA hKey
    hn hh hd hhp ha hk hl1 hl2 hlen hnPos hnLt hkPos hdPos hl2Eq hDigestPos hLeafLe2
    m sg pk rest s0 hStk
  rw [hCall m sg pk]
  cases hEv : slhDsaVerifyEval? pA m sg pk with
  | none =>
      simp only [hEv, RunOptMatch] at hSim ⊢
      obtain ⟨e2, he2⟩ := hSim
      exact Or.inr ⟨.assertFailed, e2, rfl, he2⟩
  | some b =>
      simp only [hEv, RunOptMatch] at hSim ⊢
      exact Or.inl ⟨.vBool b, rfl, hSim, trivial⟩

theorem runOps_slhDsaBuiltinBody_sim {func : String} {argTys : List ValType} {retTy : ValType}
    {argVals rest : List Value} {s0 : StackState}
    (hSig : slhDsaBuiltinSig func = some (argTys, retTy))
    (hLen : argVals.length = argTys.length)
    (hTys : ∀ i (hi : i < argVals.length), valMatchesType argVals[i] argTys[i]!)
    (hStk : s0.stack = argVals.reverse ++ rest) :
    (∃ vRes, ANF.Eval.callBuiltin? func argVals = .ok (some vRes) ∧
             runOps (slhDsaBuiltinBody func) s0 = .ok { s0 with stack := vRes :: rest } ∧
             valMatchesType vRes retTy) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? func argVals = .error e1 ∧
              runOps (slhDsaBuiltinBody func) s0 = .error e2) := by
  unfold slhDsaBuiltinSig at hSig
  cases hK : slhDsaParamKey? func with
  | none => rw [hK] at hSig; cases hSig
  | some key =>
      rw [hK] at hSig
      simp only [Option.some.injEq, Prod.mk.injEq] at hSig
      obtain ⟨rfl, rfl⟩ := hSig
      rcases argVals with _ | ⟨mv, _ | ⟨sv, _ | ⟨pv, _ | _⟩⟩⟩ <;> try (simp at hLen)
      have hM : valMatchesType mv .tBytes := hTys 0 (by simp)
      have hS : valMatchesType sv .tBytes := hTys 1 (by simp)
      have hP : valMatchesType pv .tBytes := hTys 2 (by simp)
      simp only [List.reverse_cons, List.reverse_nil, List.nil_append, List.cons_append] at hStk
      unfold slhDsaBuiltinBody
      rw [hK]
      rcases slhDsaParamKey?_cases hK with
        ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩
      · exact liftRunOptMatch_slhDsa (p := paramsSHA2_128s) (pA := params128s) rfl
          rfl rfl rfl rfl rfl rfl rfl rfl rfl (by decide) (by decide) (by decide) (by decide) rfl
          (by decide) (by decide) (fun m s pk => by simp [ANF.Eval.callBuiltin?, Value.asBytes?, Pure.pure, Except.pure]; rfl)
          hM hS hP hStk
      · exact liftRunOptMatch_slhDsa (p := paramsSHA2_128f) (pA := params128f) rfl
          rfl rfl rfl rfl rfl rfl rfl rfl rfl (by decide) (by decide) (by decide) (by decide) rfl
          (by decide) (by decide) (fun m s pk => by simp [ANF.Eval.callBuiltin?, Value.asBytes?, Pure.pure, Except.pure]; rfl)
          hM hS hP hStk
      · exact liftRunOptMatch_slhDsa (p := paramsSHA2_192s) (pA := params192s) rfl
          rfl rfl rfl rfl rfl rfl rfl rfl rfl (by decide) (by decide) (by decide) (by decide) rfl
          (by decide) (by decide) (fun m s pk => by simp [ANF.Eval.callBuiltin?, Value.asBytes?, Pure.pure, Except.pure]; rfl)
          hM hS hP hStk
      · exact liftRunOptMatch_slhDsa (p := paramsSHA2_192f) (pA := params192f) rfl
          rfl rfl rfl rfl rfl rfl rfl rfl rfl (by decide) (by decide) (by decide) (by decide) rfl
          (by decide) (by decide) (fun m s pk => by simp [ANF.Eval.callBuiltin?, Value.asBytes?, Pure.pure, Except.pure]; rfl)
          hM hS hP hStk
      · exact liftRunOptMatch_slhDsa (p := paramsSHA2_256s) (pA := params256s) rfl
          rfl rfl rfl rfl rfl rfl rfl rfl rfl (by decide) (by decide) (by decide) (by decide) rfl
          (by decide) (by decide) (fun m s pk => by simp [ANF.Eval.callBuiltin?, Value.asBytes?, Pure.pure, Except.pure]; rfl)
          hM hS hP hStk
      · exact liftRunOptMatch_slhDsa (p := paramsSHA2_256f) (pA := params256f) rfl
          rfl rfl rfl rfl rfl rfl rfl rfl rfl (by decide) (by decide) (by decide) (by decide) rfl
          (by decide) (by decide) (fun m s pk => by simp [ANF.Eval.callBuiltin?, Value.asBytes?, Pure.pure, Except.pure]; rfl)
          hM hS hP hStk

end SlhDsaTopProof
end CompSim
end RunarVerification.Stack
