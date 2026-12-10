/-!
# RFC 8391 WOTS+ + XMSS L-tree specification (`WOTSP-SHA2_256`)

Pure, total, axiom-free Lean 4 specification of RFC 8391 WOTS+ verification
(parameter set `WOTSP-SHA2_256`: `n = 32`, `w = 16`, `len1 = 64`, `len2 = 3`,
`len = 67`) combined with the RFC 8391 §4.1.5 XMSS L-tree compression.

This module is a leaf module (depends only on Lean core `Init`) and is
parametric in the underlying 32-byte hash function `sha : ByteArray → ByteArray`.
The compiler proofs instantiate `sha := RunarVerification.ANF.Eval.Crypto.sha256`
under the explicit size hypothesis `hSha32 : ∀ b, (sha b).size = 32`, avoiding
any new axioms in the trusted computing base.

## Main definitions
* `toByte32`, `be4` — RFC 8391 big-endian integer encodings (`toByte(x, 32)` and `toByte(x, 4)`).
* `xorBytes` — bytewise XOR on equal-length `ByteArray`s.
* `prf` — RFC 8391 §5.1 `PRF(KEY, M) = SHA2-256(toByte(3, 32) || KEY || M)`.
* `tweakF` — RFC 8391 §3.1.2 / §5.1 keyed & bitmasked chaining function `F`.
* `chainFrom` — RFC 8391 Algorithm 2 `chain(X, i, s, SEED, ADRS)`.
* `chainLoop` — constant-15-iteration form matching the branchless/unrolled Script loop,
  proved equal to `chainFrom` in `chainLoop_eq_chainFrom`.
* `msgDigits`, `checksum`, `csumDigits`, `allDigits` — base-16 message & Winternitz
  checksum digits (`len1 = 64`, `len2 = 3`, `len = 67`).
* `pkFromSig` — RFC 8391 Algorithm 6 `WOTS_pkFromSig` (67 recovered 32-byte endpoints).
* `tweakH`, `ltreeLevel`, `ltree` — RFC 8391 §4.1.5 Algorithm 8 XMSS L-tree.
* `verifyWOTSPlus` — total verification predicate `(sha msg sig pubkey) → Bool`.

## Key mathematical theorems
* `chainLoop_eq_chainFrom` — equivalence between constant-15-step conditional loop and RFC 8391 `chain`.
* `csumDigits_reconstruct` — `256 * d64 + 16 * d65 + d66 = checksum msg` (and `csumDigits_eq_rfc8391_shift`).
* `wotsPlus_no_strict_dominance` — Winternitz checksum anti-dominance: for any two 32-byte
  messages `m1, m2`, if every digit (message + checksum) of `m1` is `≤` the corresponding
  digit of `m2`, then `m1 = m2`.
* `pkFromSig_length`, `ltree_size` — structural length invariants under `hSha32`.
-/

namespace RunarVerification.Crypto.WotsPlusSpec

/-! ## Parameter constants (`WOTSP-SHA2_256`) -/

/-- Hash output / node size in bytes (`n = 32`). -/
def N : Nat := 32

/-- Winternitz parameter (`w = 16`, `log2_w = 4`). -/
def W : Nat := 16

/-- Message digit count (`len1 = 2 * n = 64`). -/
def LEN1 : Nat := 64

/-- Checksum digit count (`len2 = 3`). -/
def LEN2 : Nat := 3

/-- Total chain count (`len = len1 + len2 = 67`). -/
def LEN : Nat := 67

/-- Encoded signature length in bytes (`67 * 32 = 2144`). -/
def SIG_BYTES : Nat := 2144

/-- Address prefix length in bytes (20 bytes: `layer || tree || type || ots/ltree_addr`). -/
def ADDRESS_BYTES : Nat := 20

/-- Encoded public key length in bytes (`32 + 20 + 20 + 32 = 104`). -/
def PUBKEY_BYTES : Nat := 104

/-! ## Byte encoding & XOR primitives -/

/-- RFC 8391 `toByte(x, 32)` for small domain tags `x < 256`: 31 zero bytes followed by `x`. -/
def toByte32 (x : UInt8) : ByteArray :=
  ByteArray.mk (Array.replicate 31 (0 : UInt8) |>.push x)

/-- Zero 32-byte block (`toByte(0, 32)`). -/
def zero32 : ByteArray := ByteArray.mk (Array.replicate 32 (0 : UInt8))

/-- 31 zero bytes (`num2bin(0, 31)`). -/
def zero31 : ByteArray := ByteArray.mk (Array.replicate 31 (0 : UInt8))

theorem toByte32_size (x : UInt8) : (toByte32 x).size = 32 := by
  simp [toByte32, ByteArray.size]

theorem zero32_size : zero32.size = 32 := by
  simp [zero32, ByteArray.size]

theorem zero31_size : zero31.size = 31 := by
  simp [zero31, ByteArray.size]

theorem toByte32_zero_eq_zero32 : toByte32 0 = zero32 := by
  apply ByteArray.ext
  decide

theorem toByte32_eq_zero31_append (x : UInt8) :
    toByte32 x = zero31 ++ ByteArray.mk #[x] := by
  apply ByteArray.ext
  change (Array.replicate 31 (0 : UInt8)).push x =
    (ByteArray.mk (Array.replicate 31 (0 : UInt8)) ++ ByteArray.mk #[x]).data
  simp

/-- RFC 8391 `toByte(x, 4)`: 4-byte big-endian unsigned encoding of `x`. -/
def be4 (x : Nat) : ByteArray :=
  ByteArray.mk
    #[ (x / 16777216 % 256).toUInt8
     , (x / 65536 % 256).toUInt8
     , (x / 256 % 256).toUInt8
     , (x % 256).toUInt8 ]

theorem be4_size (x : Nat) : (be4 x).size = 4 := rfl

private theorem toList_loop_eq (bs : ByteArray) :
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

theorem toList_eq_data_toList (bs : ByteArray) : bs.toList = bs.data.toList := by
  unfold ByteArray.toList
  simpa using toList_loop_eq bs bs.size 0 [] (by omega)

theorem toList_length (bs : ByteArray) : bs.toList.length = bs.size := by
  rw [toList_eq_data_toList]; rfl

theorem toList_append (a b : ByteArray) :
    (a ++ b).toList = a.toList ++ b.toList := by
  rw [toList_eq_data_toList, toList_eq_data_toList a, toList_eq_data_toList b]
  exact ByteArray.toList_data_append

/-- Bytewise XOR of two `ByteArray`s (truncates to `min a.size b.size`; on equal-size
inputs this matches `Stack.Eval.zipBytesWith? (· ^^^ ·)`). -/
def xorBytes (a b : ByteArray) : ByteArray :=
  ByteArray.mk (List.zipWith (· ^^^ ·) a.toList b.toList).toArray

theorem xorBytes_size (a b : ByteArray) :
    (xorBytes a b).size = min a.size b.size := by
  change (List.zipWith (· ^^^ ·) a.toList b.toList).length = min a.size b.size
  rw [List.length_zipWith, toList_length, toList_length]

theorem xorBytes_size_eq {a b : ByteArray} (h : a.size = b.size) :
    (xorBytes a b).size = a.size := by
  rw [xorBytes_size, h, Nat.min_self]

theorem xorBytes_append {a1 a2 b1 b2 : ByteArray} (h1 : a1.size = b1.size) :
    xorBytes (a1 ++ a2) (b1 ++ b2) = xorBytes a1 b1 ++ xorBytes a2 b2 := by
  have h1' : a1.toList.length = b1.toList.length := by
    rw [toList_length, toList_length, h1]
  have hlist :
      (xorBytes (a1 ++ a2) (b1 ++ b2)).toList =
      (xorBytes a1 b1 ++ xorBytes a2 b2).toList := by
    rw [toList_append, toList_eq_data_toList, toList_eq_data_toList, toList_eq_data_toList]
    simp only [xorBytes, toList_append]
    exact List.zipWith_append (h := h1')
  cases hx : xorBytes (a1 ++ a2) (b1 ++ b2) with | mk xd =>
  cases hy : xorBytes a1 b1 ++ xorBytes a2 b2 with | mk yd =>
  rw [hx, hy, toList_eq_data_toList, toList_eq_data_toList] at hlist
  exact ByteArray.ext (Array.ext' hlist)

/-! ## RFC 8391 §5.1 keyed hash primitives (`PRF`, `F`, `H`) -/

/-- RFC 8391 §5.1 `PRF(KEY, M) = SHA2-256(toByte(3, 32) || KEY || M)`. -/
def prf (sha : ByteArray → ByteArray) (pubSeed adrs32 : ByteArray) : ByteArray :=
  sha (toByte32 3 ++ pubSeed ++ adrs32)

/-- 31-byte OTS address base (bytes 0..30; byte 31 is `keyAndMask ∈ {0, 1}`). -/
def otsAdrsBase (otsPrefix : ByteArray) (chainIdx step : Nat) : ByteArray :=
  otsPrefix ++ be4 chainIdx ++ be4 step ++ ByteArray.mk #[0, 0, 0]

/-- Single RFC 8391 WOTS+ chaining step `F(KEY, X XOR BM)` at `(chainIdx, step)`. -/
def tweakF (sha : ByteArray → ByteArray) (pubSeed otsPrefix : ByteArray)
    (chainIdx step : Nat) (x : ByteArray) : ByteArray :=
  let base := otsAdrsBase otsPrefix chainIdx step
  let key  := prf sha pubSeed (base ++ ByteArray.mk #[0])
  let bm   := prf sha pubSeed (base ++ ByteArray.mk #[1])
  sha (toByte32 0 ++ key ++ xorBytes x bm)

theorem tweakF_size {sha : ByteArray → ByteArray} (hSha32 : ∀ b, (sha b).size = 32)
    (pubSeed otsPrefix : ByteArray) (chainIdx step : Nat) (x : ByteArray) :
    (tweakF sha pubSeed otsPrefix chainIdx step x).size = 32 :=
  hSha32 _

/-- RFC 8391 Algorithm 2: `chain(X, start, steps, SEED, ADRS)`.
Iterates `tweakF` for `hashAddr = start, start + 1, ..., start + steps - 1`. -/
def chainFrom (sha : ByteArray → ByteArray) (pubSeed otsPrefix : ByteArray)
    (chainIdx start : Nat) : Nat → ByteArray → ByteArray
  | 0, x => x
  | steps + 1, x =>
      let prev := chainFrom sha pubSeed otsPrefix chainIdx start steps x
      tweakF sha pubSeed otsPrefix chainIdx (start + steps) prev

theorem chainFrom_size {sha : ByteArray → ByteArray} (hSha32 : ∀ b, (sha b).size = 32)
    (pubSeed otsPrefix : ByteArray) (chainIdx start steps : Nat) (x : ByteArray)
    (hx : x.size = 32) :
    (chainFrom sha pubSeed otsPrefix chainIdx start steps x).size = 32 := by
  induction steps with
  | zero => simpa [chainFrom] using hx
  | succ k _ => exact tweakF_size hSha32 _ _ _ _ _

/-- Constant-iteration chain loop (`step = 0, 1, ..., limit - 1`): applies `tweakF`
at `step` iff `digit ≤ step`. This matches the unrolled 15-step Bitcoin Script loop. -/
def chainLoop (sha : ByteArray → ByteArray) (pubSeed otsPrefix : ByteArray)
    (chainIdx digit : Nat) : Nat → ByteArray → ByteArray
  | 0, x => x
  | limit + 1, x =>
      let prev := chainLoop sha pubSeed otsPrefix chainIdx digit limit x
      if digit ≤ limit then
        tweakF sha pubSeed otsPrefix chainIdx limit prev
      else
        prev

theorem chainLoop_eq_of_le_digit (sha : ByteArray → ByteArray) (pubSeed otsPrefix : ByteArray)
    (chainIdx digit limit : Nat) (x : ByteArray) (h : limit ≤ digit) :
    chainLoop sha pubSeed otsPrefix chainIdx digit limit x = x := by
  induction limit with
  | zero => rfl
  | succ k ih =>
      have hk : k < digit := Nat.lt_of_succ_le h
      have hnot : ¬ (digit ≤ k) := Nat.not_le.mpr hk
      simp [chainLoop, hnot, ih (Nat.le_of_lt hk)]

/-- Key structural equivalence: running `chainLoop` for `limit ≥ digit` steps is
identical to RFC 8391 Algorithm 2 `chainFrom ... digit (limit - digit) x`. -/
theorem chainLoop_eq_chainFrom (sha : ByteArray → ByteArray) (pubSeed otsPrefix : ByteArray)
    (chainIdx digit limit : Nat) (x : ByteArray) (h : digit ≤ limit) :
    chainLoop sha pubSeed otsPrefix chainIdx digit limit x =
      chainFrom sha pubSeed otsPrefix chainIdx digit (limit - digit) x := by
  induction limit with
  | zero =>
      have hd : digit = 0 := Nat.eq_zero_of_le_zero h
      subst hd
      rfl
  | succ k ih =>
      by_cases hdk : digit ≤ k
      · have hsub : k + 1 - digit = (k - digit) + 1 := by omega
        have hadd : digit + (k - digit) = k := by omega
        rw [chainLoop, if_pos hdk, ih hdk, hsub, chainFrom, hadd]
      · have hd : digit = k + 1 := by omega
        subst hd
        have hnot : ¬ (k + 1 ≤ k) := by omega
        rw [chainLoop, if_neg hnot, chainLoop_eq_of_le_digit _ _ _ _ _ _ _ (by omega)]
        simp [chainFrom]

/-- Specialization to `w = 16` (`limit = 15`): for any base-16 digit `digit ≤ 15`,
the 15-iteration conditional loop computes RFC 8391 `chain(x, digit, 15 - digit)`. -/
theorem chainLoop15_eq_chainFrom (sha : ByteArray → ByteArray) (pubSeed otsPrefix : ByteArray)
    (chainIdx digit : Nat) (x : ByteArray) (h : digit ≤ 15) :
    chainLoop sha pubSeed otsPrefix chainIdx digit 15 x =
      chainFrom sha pubSeed otsPrefix chainIdx digit (15 - digit) x :=
  chainLoop_eq_chainFrom sha pubSeed otsPrefix chainIdx digit 15 x h

/-! ## RFC 8391 §4.1.5 XMSS L-tree (`H` and `ltree`) -/

/-- 31-byte L-tree address base (bytes 0..30; byte 31 is `keyAndMask ∈ {0, 1, 2}`). -/
def ltreeAdrsBase (ltreePrefix : ByteArray) (height index : Nat) : ByteArray :=
  ltreePrefix ++ be4 height ++ be4 index ++ ByteArray.mk #[0, 0, 0]

/-- RFC 8391 §5.1 randomized tree hash `H(KEY, (left XOR bm0) || (right XOR bm1))`. -/
def tweakH (sha : ByteArray → ByteArray) (pubSeed ltreePrefix : ByteArray)
    (height index : Nat) (left right : ByteArray) : ByteArray :=
  let base := ltreeAdrsBase ltreePrefix height index
  let key  := prf sha pubSeed (base ++ ByteArray.mk #[0])
  let bm0  := prf sha pubSeed (base ++ ByteArray.mk #[1])
  let bm1  := prf sha pubSeed (base ++ ByteArray.mk #[2])
  sha (toByte32 1 ++ key ++ xorBytes (left ++ right) (bm0 ++ bm1))

theorem tweakH_eq_split_xor {sha : ByteArray → ByteArray}
    (hSha32 : ∀ b, (sha b).size = 32)
    (pubSeed ltreePrefix : ByteArray) (height index : Nat) (left right : ByteArray)
    (hLeft : left.size = 32) :
    tweakH sha pubSeed ltreePrefix height index left right =
      let base := ltreeAdrsBase ltreePrefix height index
      let key  := prf sha pubSeed (base ++ ByteArray.mk #[0])
      let bm0  := prf sha pubSeed (base ++ ByteArray.mk #[1])
      let bm1  := prf sha pubSeed (base ++ ByteArray.mk #[2])
      sha (toByte32 1 ++ key ++ (xorBytes left bm0 ++ xorBytes right bm1)) := by
  unfold tweakH
  dsimp only
  have hbm0 : (prf sha pubSeed (ltreeAdrsBase ltreePrefix height index ++ ByteArray.mk #[1])).size = 32 :=
    hSha32 _
  rw [xorBytes_append (by omega)]

theorem tweakH_size {sha : ByteArray → ByteArray} (hSha32 : ∀ b, (sha b).size = 32)
    (pubSeed ltreePrefix : ByteArray) (height index : Nat) (left right : ByteArray) :
    (tweakH sha pubSeed ltreePrefix height index left right).size = 32 :=
  hSha32 _

/-- Pairwise compression of one L-tree level at `height`, starting at node index `idx`.
If an odd trailing node remains, it is promoted unchanged (RFC 8391 Algorithm 8). -/
def ltreeLevelGo (sha : ByteArray → ByteArray) (pubSeed ltreePrefix : ByteArray)
    (height idx : Nat) : List ByteArray → List ByteArray
  | left :: right :: rest =>
      tweakH sha pubSeed ltreePrefix height idx left right ::
        ltreeLevelGo sha pubSeed ltreePrefix height (idx + 1) rest
  | [single] => [single]
  | [] => []

/-- One full L-tree level at `height`. -/
def ltreeLevel (sha : ByteArray → ByteArray) (pubSeed ltreePrefix : ByteArray)
    (height : Nat) (nodes : List ByteArray) : List ByteArray :=
  ltreeLevelGo sha pubSeed ltreePrefix height 0 nodes

theorem ltreeLevelGo_length (sha : ByteArray → ByteArray) (pubSeed ltreePrefix : ByteArray)
    (height idx : Nat) (nodes : List ByteArray) :
    (ltreeLevelGo sha pubSeed ltreePrefix height idx nodes).length = (nodes.length + 1) / 2 := by
  match nodes with
  | [] => simp [ltreeLevelGo]
  | [_] => simp [ltreeLevelGo]
  | _ :: _ :: rest =>
      simp only [ltreeLevelGo, List.length_cons]
      rw [ltreeLevelGo_length sha pubSeed ltreePrefix height (idx + 1) rest]
      omega

theorem ltreeLevel_length (sha : ByteArray → ByteArray) (pubSeed ltreePrefix : ByteArray)
    (height : Nat) (nodes : List ByteArray) :
    (ltreeLevel sha pubSeed ltreePrefix height nodes).length = (nodes.length + 1) / 2 :=
  ltreeLevelGo_length sha pubSeed ltreePrefix height 0 nodes

theorem ltreeLevelGo_all_size32 {sha : ByteArray → ByteArray} (hSha32 : ∀ b, (sha b).size = 32)
    (pubSeed ltreePrefix : ByteArray) (height idx : Nat) (nodes : List ByteArray)
    (hNodes : ∀ x ∈ nodes, x.size = 32) :
    ∀ y ∈ ltreeLevelGo sha pubSeed ltreePrefix height idx nodes, y.size = 32 := by
  match nodes with
  | [] => simp [ltreeLevelGo]
  | [single] =>
      intro y hy
      simp only [ltreeLevelGo, List.mem_singleton] at hy
      subst hy
      exact hNodes y (by simp)
  | left :: right :: rest =>
      intro y hy
      simp only [ltreeLevelGo, List.mem_cons] at hy
      rcases hy with rfl | hy
      · exact tweakH_size hSha32 _ _ _ _ _ _
      · exact ltreeLevelGo_all_size32 hSha32 pubSeed ltreePrefix height (idx + 1) rest
          (fun x hx => hNodes x (by simp [hx])) y hy

/-- RFC 8391 Algorithm 8 `ltree`: compresses a list of nodes to a single 32-byte leaf
(iterating up to `fuel` heights; for 67 nodes, 7 levels suffice:
`67 → 34 → 17 → 9 → 5 → 3 → 2 → 1`). -/
def ltreeGo (sha : ByteArray → ByteArray) (pubSeed ltreePrefix : ByteArray)
    (height : Nat) : Nat → List ByteArray → List ByteArray
  | 0, nodes => nodes
  | fuel + 1, nodes =>
      if nodes.length ≤ 1 then nodes
      else ltreeGo sha pubSeed ltreePrefix (height + 1) fuel
             (ltreeLevel sha pubSeed ltreePrefix height nodes)

/-- Compress the 67 WOTS+ public key nodes into the 32-byte XMSS L-tree leaf. -/
def ltree (sha : ByteArray → ByteArray) (pubSeed ltreePrefix : ByteArray)
    (nodes : List ByteArray) : ByteArray :=
  match ltreeGo sha pubSeed ltreePrefix 0 8 nodes with
  | [root] => root
  | _ => ByteArray.empty

theorem ltreeGo_length_of_67 (sha : ByteArray → ByteArray) (pubSeed ltreePrefix : ByteArray)
    (nodes : List ByteArray) (hLen : nodes.length = 67) :
    (ltreeGo sha pubSeed ltreePrefix 0 8 nodes).length = 1 := by
  simp only [ltreeGo, hLen, show ¬ (67 ≤ 1) by omega, ↓reduceIte]
  have h1 : (ltreeLevel sha pubSeed ltreePrefix 0 nodes).length = 34 := by
    rw [ltreeLevel_length, hLen]
  simp only [h1, show ¬ (34 ≤ 1) by omega, ↓reduceIte]
  have h2 : (ltreeLevel sha pubSeed ltreePrefix 1
      (ltreeLevel sha pubSeed ltreePrefix 0 nodes)).length = 17 := by
    rw [ltreeLevel_length, h1]
  simp only [h2, show ¬ (17 ≤ 1) by omega, ↓reduceIte]
  have h3 : (ltreeLevel sha pubSeed ltreePrefix 2
      (ltreeLevel sha pubSeed ltreePrefix 1
        (ltreeLevel sha pubSeed ltreePrefix 0 nodes))).length = 9 := by
    rw [ltreeLevel_length, h2]
  simp only [h3, show ¬ (9 ≤ 1) by omega, ↓reduceIte]
  have h4 : (ltreeLevel sha pubSeed ltreePrefix 3
      (ltreeLevel sha pubSeed ltreePrefix 2
        (ltreeLevel sha pubSeed ltreePrefix 1
          (ltreeLevel sha pubSeed ltreePrefix 0 nodes)))).length = 5 := by
    rw [ltreeLevel_length, h3]
  simp only [h4, show ¬ (5 ≤ 1) by omega, ↓reduceIte]
  have h5 : (ltreeLevel sha pubSeed ltreePrefix 4
      (ltreeLevel sha pubSeed ltreePrefix 3
        (ltreeLevel sha pubSeed ltreePrefix 2
          (ltreeLevel sha pubSeed ltreePrefix 1
            (ltreeLevel sha pubSeed ltreePrefix 0 nodes))))).length = 3 := by
    rw [ltreeLevel_length, h4]
  simp only [h5, show ¬ (3 ≤ 1) by omega, ↓reduceIte]
  have h6 : (ltreeLevel sha pubSeed ltreePrefix 5
      (ltreeLevel sha pubSeed ltreePrefix 4
        (ltreeLevel sha pubSeed ltreePrefix 3
          (ltreeLevel sha pubSeed ltreePrefix 2
            (ltreeLevel sha pubSeed ltreePrefix 1
              (ltreeLevel sha pubSeed ltreePrefix 0 nodes)))))).length = 2 := by
    rw [ltreeLevel_length, h5]
  simp only [h6, show ¬ (2 ≤ 1) by omega, ↓reduceIte]
  have h7 : (ltreeLevel sha pubSeed ltreePrefix 6
      (ltreeLevel sha pubSeed ltreePrefix 5
        (ltreeLevel sha pubSeed ltreePrefix 4
          (ltreeLevel sha pubSeed ltreePrefix 3
            (ltreeLevel sha pubSeed ltreePrefix 2
              (ltreeLevel sha pubSeed ltreePrefix 1
                (ltreeLevel sha pubSeed ltreePrefix 0 nodes))))))).length = 1 := by
    rw [ltreeLevel_length, h6]
  simp only [h7, show (1 ≤ 1) by omega, ↓reduceIte]

theorem ltreeGo_all_size32 {sha : ByteArray → ByteArray} (hSha32 : ∀ b, (sha b).size = 32)
    (pubSeed ltreePrefix : ByteArray) (height fuel : Nat) (nodes : List ByteArray)
    (hNodes : ∀ x ∈ nodes, x.size = 32) :
    ∀ y ∈ ltreeGo sha pubSeed ltreePrefix height fuel nodes, y.size = 32 := by
  induction fuel generalizing height nodes with
  | zero => exact hNodes
  | succ f ih =>
      unfold ltreeGo
      split
      · exact hNodes
      · exact ih (height + 1) (ltreeLevel sha pubSeed ltreePrefix height nodes)
          (ltreeLevelGo_all_size32 hSha32 pubSeed ltreePrefix height 0 nodes hNodes)

theorem ltree_size {sha : ByteArray → ByteArray} (hSha32 : ∀ b, (sha b).size = 32)
    (pubSeed ltreePrefix : ByteArray) (nodes : List ByteArray)
    (hLen : nodes.length = 67) (hNodes : ∀ x ∈ nodes, x.size = 32) :
    (ltree sha pubSeed ltreePrefix nodes).size = 32 := by
  unfold ltree
  have h1 := ltreeGo_length_of_67 sha pubSeed ltreePrefix nodes hLen
  have h32 := ltreeGo_all_size32 hSha32 pubSeed ltreePrefix 0 8 nodes hNodes
  cases hres : ltreeGo sha pubSeed ltreePrefix 0 8 nodes with
  | nil => simp [hres] at h1
  | cons r rs =>
      cases rs with
      | nil => exact h32 r (by simp [hres])
      | cons _ _ => simp [hres] at h1

/-! ## Base-16 message digits & Winternitz checksum (RFC 8391 §3.1.5) -/

/-- Expand a byte into its two base-16 nibbles `[hi, lo]`. -/
def byteNibbles (b : UInt8) : List Nat :=
  [b.toNat / 16, b.toNat % 16]

/-- The `2 * msg.size` base-16 digits of `msg` (high nibble first per byte). -/
def msgDigits (msg : ByteArray) : List Nat :=
  msg.toList.flatMap byteNibbles

theorem msgDigits_length (msg : ByteArray) :
    (msgDigits msg).length = 2 * msg.size := by
  have h : ∀ l : List UInt8, (l.flatMap byteNibbles).length = 2 * l.length := by
    intro l
    induction l with
    | nil => rfl
    | cons b bs ih =>
        simp [byteNibbles, ih]
        omega
  rw [msgDigits, h msg.toList, toList_length]

theorem msgDigits_lt_16 (msg : ByteArray) :
    ∀ d ∈ msgDigits msg, d < 16 := by
  intro d hd
  simp only [msgDigits, List.mem_flatMap, byteNibbles, List.mem_cons, List.not_mem_nil,
    or_false] at hd
  rcases hd with ⟨b, _, rfl | rfl⟩
  · have hb : b.toNat < 256 := b.toNat_lt
    omega
  · omega

/-- RFC 8391 §3.1.5 Winternitz checksum: `Σ_{i=0}^{len1-1} (15 - d_i)`. -/
def checksum (msg : ByteArray) : Nat :=
  (msgDigits msg).foldl (fun acc d => acc + (15 - d)) 0

/-- Helper relating `foldl (acc + f d) init` to `init + foldl (acc + f d) 0`. -/
theorem foldl_add_shift (f : Nat → Nat) (xs : List Nat) (init : Nat) :
    xs.foldl (fun acc d => acc + f d) init = init + xs.foldl (fun acc d => acc + f d) 0 := by
  induction xs generalizing init with
  | nil => simp
  | cons x xs ih =>
      simp only [List.foldl_cons, Nat.zero_add]
      rw [ih (init + f x), ih (f x)]
      omega

theorem checksum_le (msg : ByteArray) :
    checksum msg ≤ 15 * (msgDigits msg).length := by
  unfold checksum
  have h : ∀ xs : List Nat, xs.foldl (fun acc d => acc + (15 - d)) 0 ≤ 15 * xs.length := by
    intro xs
    induction xs with
    | nil => simp
    | cons x xs ih =>
        simp only [List.foldl_cons, Nat.zero_add, List.length_cons]
        rw [foldl_add_shift (fun d => 15 - d) xs (15 - x)]
        omega
  exact h (msgDigits msg)

theorem checksum_le_960 {msg : ByteArray} (hMsg : msg.size = 32) :
    checksum msg ≤ 960 := by
  have h := checksum_le msg
  rw [msgDigits_length, hMsg] at h
  omega

/-- The 3 base-16 checksum digits `[d64, d65, d66]` (most significant first). -/
def csumDigits (c : Nat) : List Nat :=
  [(c / 256) % 16, (c / 16) % 16, c % 16]

theorem csumDigits_length (c : Nat) : (csumDigits c).length = 3 := rfl

theorem csumDigits_lt_16 (c : Nat) : ∀ d ∈ csumDigits c, d < 16 := by
  intro d hd
  simp only [csumDigits, List.mem_cons, List.not_mem_nil, or_false] at hd
  rcases hd with rfl | rfl | rfl <;> omega

/-- Exact base-16 reconstruction of any checksum `c < 4096` (including all valid
`c ≤ 960` for 32-byte messages). -/
theorem csumDigits_reconstruct {c : Nat} (hc : c < 4096) :
    256 * ((c / 256) % 16) + 16 * ((c / 16) % 16) + (c % 16) = c := by
  omega

/-- Equivalence with RFC 8391 §3.1.5 bit-shift encoding: `csum << 4` written as 2
big-endian bytes `[b0, b1]` has top 3 nibbles `[b0 / 16, b0 % 16, b1 / 16]` equal
to `csumDigits c` for all `c < 4096`. -/
theorem csumDigits_eq_rfc8391_shift {c : Nat} (hc : c < 4096) :
    let shifted := c * 16
    let b0 := (shifted / 256) % 256
    let b1 := shifted % 256
    [b0 / 16, b0 % 16, b1 / 16] = csumDigits c := by
  simp only [csumDigits, List.cons.injEq, and_true]
  exact ⟨by omega, by omega, by omega⟩

/-- All 67 WOTS+ chain digits (`64` message nibbles ++ `3` checksum nibbles). -/
def allDigits (msg : ByteArray) : List Nat :=
  msgDigits msg ++ csumDigits (checksum msg)

theorem allDigits_length {msg : ByteArray} (hMsg : msg.size = 32) :
    (allDigits msg).length = 67 := by
  simp [allDigits, msgDigits_length, hMsg, csumDigits_length]

theorem allDigits_lt_16 (msg : ByteArray) :
    ∀ d ∈ allDigits msg, d < 16 := by
  intro d hd
  simp only [allDigits, List.mem_append] at hd
  rcases hd with h1 | h2
  · exact msgDigits_lt_16 msg d h1
  · exact csumDigits_lt_16 (checksum msg) d h2

/-! ## Winternitz checksum anti-dominance theorem

If an adversary holds a valid signature for `m1` (so they can compute chain
steps forward from `d1_i` to any `d2_i ≥ d1_i` without inverting `F`), can they
forge a signature for a different message `m2`? Only if `d1_i ≤ d2_i` for ALL
67 chains `i ∈ {0..66}`. We prove that this is impossible unless `m1 = m2`. -/

private theorem foldl_compl_antitone
    (xs ys : List Nat) (hLen : xs.length = ys.length)
    (hLe : ∀ i (hi : i < xs.length), xs[i] ≤ ys[i]'(hLen ▸ hi)) :
    ys.foldl (fun acc d => acc + (15 - d)) 0 ≤
    xs.foldl (fun acc d => acc + (15 - d)) 0 := by
  induction xs generalizing ys with
  | nil =>
      cases ys with
      | nil => simp
      | cons _ _ => simp at hLen
  | cons a as ih =>
      cases ys with
      | nil => simp at hLen
      | cons b bs =>
          have hab : a ≤ b := hLe 0 (by simp)
          have htail := ih bs (by simpa using hLen)
            (fun i hi => by simpa using hLe (i + 1) (by simpa using Nat.succ_lt_succ hi))
          simp only [List.foldl_cons, Nat.zero_add]
          rw [foldl_add_shift (fun d => 15 - d) bs (15 - b),
              foldl_add_shift (fun d => 15 - d) as (15 - a)]
          omega

private theorem list_eq_of_le_of_sum_compl_eq
    (xs ys : List Nat)
    (hLen : xs.length = ys.length)
    (hX : ∀ x ∈ xs, x ≤ 15)
    (hY : ∀ y ∈ ys, y ≤ 15)
    (hLe : ∀ i (hi : i < xs.length), xs[i] ≤ ys[i]'(hLen ▸ hi))
    (hSum : xs.foldl (fun acc d => acc + (15 - d)) 0 ≤
            ys.foldl (fun acc d => acc + (15 - d)) 0) :
    xs = ys := by
  induction xs generalizing ys with
  | nil =>
      cases ys with
      | nil => rfl
      | cons _ _ => simp at hLen
  | cons x xs ih =>
      cases ys with
      | nil => simp at hLen
      | cons y ys =>
          have hLen' : xs.length = ys.length := by simpa using hLen
          have hx : x ≤ 15 := hX x (by simp)
          have hy : y ≤ 15 := hY y (by simp)
          have hxy : x ≤ y := hLe 0 (by simp)
          have hLe' : ∀ i (hi : i < xs.length), xs[i] ≤ ys[i]'(hLen' ▸ hi) := by
            intro i hi
            simpa using hLe (i + 1) (by simpa using Nat.succ_lt_succ hi)
          have hGeTail := foldl_compl_antitone xs ys hLen' hLe'
          simp only [List.foldl_cons, Nat.zero_add] at hSum
          rw [foldl_add_shift (fun d => 15 - d) xs (15 - x),
              foldl_add_shift (fun d => 15 - d) ys (15 - y)] at hSum
          have hxy_eq : x = y := by omega
          have hSum' : xs.foldl (fun acc d => acc + (15 - d)) 0 ≤
                       ys.foldl (fun acc d => acc + (15 - d)) 0 := by omega
          have htail_eq := ih ys hLen'
            (fun z hz => hX z (by simp [hz]))
            (fun z hz => hY z (by simp [hz]))
            hLe' hSum'
          rw [hxy_eq, htail_eq]

private theorem byteList_eq_of_flatMap_nibbles_eq (l1 l2 : List UInt8)
    (h : l1.flatMap byteNibbles = l2.flatMap byteNibbles) : l1 = l2 := by
  induction l1 generalizing l2 with
  | nil =>
      cases l2 with
      | nil => rfl
      | cons b bs => simp [byteNibbles] at h
  | cons a as ih =>
      cases l2 with
      | nil => simp [byteNibbles] at h
      | cons b bs =>
          simp only [List.flatMap_cons, byteNibbles, List.cons_append, List.nil_append,
            List.cons.injEq] at h
          rcases h with ⟨hHi, hLo, hRest⟩
          have habNat : a.toNat = b.toNat := by omega
          have hab : a = b := UInt8.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq habNat)
          rw [hab, ih bs hRest]

/-- **Winternitz checksum anti-dominance (RFC 8391 §3.1.5):**
For any two 32-byte messages `m1, m2`, if every WOTS+ digit (all 64 message
nibbles and all 3 checksum nibbles) of `m1` is `≤` the corresponding digit of
`m2`, then `m1 = m2`. -/
theorem wotsPlus_no_strict_dominance (m1 m2 : ByteArray)
    (hm1 : m1.size = 32) (hm2 : m2.size = 32)
    (hDom : ∀ i < 67, (allDigits m1)[i]! ≤ (allDigits m2)[i]!) :
    m1 = m2 := by
  have hLen1 : (msgDigits m1).length = 64 := by rw [msgDigits_length, hm1]
  have hLen2 : (msgDigits m2).length = 64 := by rw [msgDigits_length, hm2]
  have hAll1 : (allDigits m1).length = 67 := allDigits_length hm1
  have hAll2 : (allDigits m2).length = 67 := allDigits_length hm2
  have hCsum1 : checksum m1 < 4096 := Nat.lt_of_le_of_lt (checksum_le_960 hm1) (by omega)
  have hCsum2 : checksum m2 < 4096 := Nat.lt_of_le_of_lt (checksum_le_960 hm2) (by omega)
  -- Checksum digits at indices 64, 65, 66 are componentwise ≤
  have hc0 : (checksum m1 / 256) % 16 ≤ (checksum m2 / 256) % 16 := by
    have h := hDom 64 (by omega)
    simp only [allDigits, csumDigits] at h
    rw [List.getElem!_eq_getElem?_getD, List.getElem!_eq_getElem?_getD,
        List.getElem?_append_right (by omega), List.getElem?_append_right (by omega)] at h
    simpa [hLen1, hLen2] using h
  have hc1 : (checksum m1 / 16) % 16 ≤ (checksum m2 / 16) % 16 := by
    have h := hDom 65 (by omega)
    simp only [allDigits, csumDigits] at h
    rw [List.getElem!_eq_getElem?_getD, List.getElem!_eq_getElem?_getD,
        List.getElem?_append_right (by omega), List.getElem?_append_right (by omega)] at h
    simpa [hLen1, hLen2] using h
  have hc2 : checksum m1 % 16 ≤ checksum m2 % 16 := by
    have h := hDom 66 (by omega)
    simp only [allDigits, csumDigits] at h
    rw [List.getElem!_eq_getElem?_getD, List.getElem!_eq_getElem?_getD,
        List.getElem?_append_right (by omega), List.getElem?_append_right (by omega)] at h
    simpa [hLen1, hLen2] using h
  have hCsumLe : checksum m1 ≤ checksum m2 := by
    have hr1 := csumDigits_reconstruct hCsum1
    have hr2 := csumDigits_reconstruct hCsum2
    omega
  -- Message digits at indices 0..63 are componentwise ≤
  have hMsgLe : ∀ i (hi : i < (msgDigits m1).length),
      (msgDigits m1)[i] ≤ (msgDigits m2)[i]'(by omega) := by
    intro i hi
    have hi64 : i < 64 := by omega
    have h := hDom i (by omega)
    simp only [allDigits] at h
    rw [List.getElem!_eq_getElem?_getD, List.getElem!_eq_getElem?_getD,
        List.getElem?_append_left (by omega), List.getElem?_append_left (by omega)] at h
    simpa [List.getElem?_eq_getElem hi, List.getElem?_eq_getElem (by omega : i < (msgDigits m2).length)] using h
  have hMsgEq : msgDigits m1 = msgDigits m2 :=
    list_eq_of_le_of_sum_compl_eq (msgDigits m1) (msgDigits m2)
      (by omega)
      (fun x hx => Nat.le_of_lt_succ (msgDigits_lt_16 m1 x hx))
      (fun y hy => Nat.le_of_lt_succ (msgDigits_lt_16 m2 y hy))
      hMsgLe
      hCsumLe
  have hListEq : m1.toList = m2.toList :=
    byteList_eq_of_flatMap_nibbles_eq m1.toList m2.toList hMsgEq
  rw [toList_eq_data_toList, toList_eq_data_toList] at hListEq
  cases m1; cases m2
  exact ByteArray.ext (Array.ext' hListEq)

/-! ## RFC 8391 Algorithm 6 `WOTS_pkFromSig` and top-level `verifyWOTSPlus` -/

/-- Recover the 67 WOTS+ public key endpoints (32 bytes each) from `msg` and `sig`. -/
def pkFromSig (sha : ByteArray → ByteArray) (msg sig pubSeed otsPrefix : ByteArray) :
    List ByteArray :=
  let digits := allDigits msg
  (List.range LEN).map fun i =>
    let d := digits[i]!
    let sigChunk := sig.extract (i * N) ((i + 1) * N)
    chainFrom sha pubSeed otsPrefix i d (15 - d) sigChunk

theorem pkFromSig_length (sha : ByteArray → ByteArray) (msg sig pubSeed otsPrefix : ByteArray) :
    (pkFromSig sha msg sig pubSeed otsPrefix).length = 67 := by
  simp [pkFromSig, LEN]

theorem pkFromSig_all_size32 {sha : ByteArray → ByteArray} (hSha32 : ∀ b, (sha b).size = 32)
    (msg sig pubSeed otsPrefix : ByteArray) (hSig : sig.size = SIG_BYTES) :
    ∀ x ∈ pkFromSig sha msg sig pubSeed otsPrefix, x.size = 32 := by
  intro x hx
  simp only [pkFromSig, List.mem_map, List.mem_range] at hx
  rcases hx with ⟨i, hi, rfl⟩
  apply chainFrom_size hSha32
  simp only [ByteArray.size_extract, hSig, SIG_BYTES, N, LEN] at hi ⊢
  omega

/-- Compute the recovered 32-byte XMSS L-tree leaf from `(msg, sig, pubSeed, otsPrefix, ltreePrefix)`. -/
def computeLeaf (sha : ByteArray → ByteArray)
    (msg sig pubSeed otsPrefix ltreePrefix : ByteArray) : ByteArray :=
  ltree sha pubSeed ltreePrefix (pkFromSig sha msg sig pubSeed otsPrefix)

theorem computeLeaf_size {sha : ByteArray → ByteArray} (hSha32 : ∀ b, (sha b).size = 32)
    (msg sig pubSeed otsPrefix ltreePrefix : ByteArray) (hSig : sig.size = SIG_BYTES) :
    (computeLeaf sha msg sig pubSeed otsPrefix ltreePrefix).size = 32 :=
  ltree_size hSha32 pubSeed ltreePrefix _
    (pkFromSig_length sha msg sig pubSeed otsPrefix)
    (pkFromSig_all_size32 hSha32 msg sig pubSeed otsPrefix hSig)

/-- Total RFC 8391 WOTS+ + XMSS L-tree verification predicate.

Expects:
* `msg` — 32-byte message digest
* `sig` — 2144-byte WOTS+ signature (67 × 32-byte chain values)
* `pubkey` — 104-byte key blob `pubSeed (32) || otsPrefix (20) || ltreePrefix (20) || leaf (32)`

Returns `true` iff all lengths match and the L-tree root of `pkFromSig` equals `leaf`. -/
def verifyWOTSPlus (sha : ByteArray → ByteArray)
    (msg sig pubkey : ByteArray) : Bool :=
  if msg.size == N && sig.size == SIG_BYTES && pubkey.size == PUBKEY_BYTES then
    let pubSeed      := pubkey.extract 0 32
    let otsPrefix    := pubkey.extract 32 52
    let ltreePrefix  := pubkey.extract 52 72
    let expectedLeaf := pubkey.extract 72 104
    let leaf         := computeLeaf sha msg sig pubSeed otsPrefix ltreePrefix
    decide (leaf.toList = expectedLeaf.toList)
  else
    false

/-- Equivalent form of `verifyWOTSPlus` when `pubkey.size ≥ 72` (matching the Script's
final `OP_EQUAL` against `pubkey.extract 72 pubkey.size` without an explicit pubkey
length gate, because `leaf.size = 32` forces `pubkey.size - 72 = 32`). -/
theorem verifyWOTSPlus_eq_of_ge72 {sha : ByteArray → ByteArray}
    (hSha32 : ∀ b, (sha b).size = 32)
    (msg sig pubkey : ByteArray)
    (hMsg : msg.size = 32) (hSig : sig.size = 2144) (hPk : 72 ≤ pubkey.size) :
    verifyWOTSPlus sha msg sig pubkey =
      decide ((computeLeaf sha msg sig
                (pubkey.extract 0 32) (pubkey.extract 32 52) (pubkey.extract 52 72)).toList =
              (pubkey.extract 72 pubkey.size).toList) := by
  unfold verifyWOTSPlus
  by_cases h104 : pubkey.size = 104
  · simp [hMsg, hSig, h104, N, SIG_BYTES, PUBKEY_BYTES]
  · have hfalse : (msg.size == N && sig.size == SIG_BYTES && pubkey.size == PUBKEY_BYTES) = false := by
      simp [hMsg, hSig, h104, N, SIG_BYTES, PUBKEY_BYTES]
    rw [hfalse]
    simp only [Bool.false_eq_true, ↓reduceIte]
    symm
    rw [decide_eq_false_iff_not]
    intro heq
    have hlen := congrArg List.length heq
    have hLeaf32 := computeLeaf_size hSha32 msg sig
      (pubkey.extract 0 32) (pubkey.extract 32 52) (pubkey.extract 52 72) hSig
    have hL1 : (computeLeaf sha msg sig
        (pubkey.extract 0 32) (pubkey.extract 32 52) (pubkey.extract 52 72)).toList.length = 32 := by
      rw [toList_length, hLeaf32]
    have hL2 : (pubkey.extract 72 pubkey.size).toList.length = pubkey.size - 72 := by
      rw [toList_length, ByteArray.size_extract]
      omega
    omega

end RunarVerification.Crypto.WotsPlusSpec
