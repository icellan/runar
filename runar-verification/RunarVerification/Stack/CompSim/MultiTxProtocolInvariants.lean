import RunarVerification.Stack.CompSim.ShippedContractInvariants
import RunarVerification.Stack.CompSim.Bip143TxDerivation
import RunarVerification.Stack.CompSim.StatefulOutputCapstones
import RunarVerification.AxiomAuditCmd

/-!
# Wave 64b + Wave 69: Outpoint-Linked Multi-Transaction Inductive Protocol Invariants (`FungibleToken` & `Auction`)

Zero-compiler-axiom, zero-`sorry`, zero-`native_decide` **outpoint-linked multi-step inductive protocol proofs**
over arbitrary `k`-step Bitcoin SV spending transaction chains, where **every individual transition**
is grounded directly in a concrete `SpendingTx`, its input outpoints (`tx.inputs[i].outpoint`),
its serialized `txidOf tx` output outpoints (`⟨txidOf tx, vout⟩`), its exact `tx.outputs` bytes/state,
and the compiled Bitcoin Script security theorems of `ShippedContractInvariants.lean` &
`StatefulOutputCapstones.lean`:

0. **Companion Parent-Transaction Walker Inversion (`parseCompanionParentTxOutput0_serializeSpendingTx`)
   & Balance Derivation (`companionParent_derives_otherBalance`):**
   - Proves that for ANY `parentTx : SpendingTx` with `1 ≤ parentTx.inputs.length ≤ 3`, 32-byte `prevTxid`s,
     `scriptSig.size < 253`, `parentTx.outputs = out0 :: restOuts`, and `253 ≤ out0.lockingScript.size < 65536`,
     `parseCompanionParentTxOutput0 (serializeSpendingTx parentTx) = some out0.lockingScript`.
   - Combines `CompanionParentOutput0Spec` (proved inside `ShippedFtMergeSpec` from the 33-statement on-chain
     raw-tx walker in `ShippedContractInvariants.lean`) with `Hash256CollisionFreeAt` to **derive**
     `otherBalance = u2.balance + u2.mergeBalance` and `u2.outpoint.vout = 0` directly from `parentTx2.outputs[0]`!

1. **Outpoint-Linked `FungibleToken` Arbitrary `k`-Step UTXO-Pool Total-Supply Conservation:**
   - Each live UTXO `FtUtxo` carries `(outpoint, owner, balance, mergeBalance, satoshis)`.
   - Every `FtPoolStep` (`send`, `transferFull`, `transferSplit`, `merge`) carries a concrete `SpendingTx`,
     links spent UTXO outpoint(s) to `tx.inputs`, links created UTXO outpoint(s) to `⟨txidOf tx, vout⟩`,
     and grounds every output's `satoshis` and decoded state in `tx.outputs`.
   - `FtPoolStep.merge` requires two distinct outpoints (`u1.outpoint ≠ u2.outpoint`), binds both to
     `tx.inputs = [i0, i1]` (in either order), links `u2.outpoint.txid = txidOf parentTx2`, and **derives**
     both `otherBalance = u2.total` AND `(slot1, slot2)` conservation directly from `ShippedFtMergeSpec` +
     `tx.outputs[0]` — with **zero** bare `hSlots` hypothesis and **zero** hardcoded `u2.total` assumption!
   - All **4** compiled-script constructor helpers are exported:
     `ftPoolStep_send_of_compiled_accept`, `ftPoolStep_transferFull_of_compiled_accept`,
     `ftPoolStep_transferSplit_of_compiled_accept`, and `ftPoolStep_merge_of_compileHexSafe_accept`.

2. **Outpoint-Linked `Auction` Arbitrary `k`-Step Monotonic Bidding & Terminal `close` (including `k = 0`):**
   - `AuctionState` carries `(outpoint, highestBidder, highestBid, potSatoshis)`.
   - Every `AuctionBidStep` links `s.outpoint` and `s.potSatoshis` to `tx.inputs[inputIdx]` and links
     `s'.outpoint = ⟨txidOf tx, inputIdx⟩`, `s'.potSatoshis`, and decoded `(s'.highestBidder, s'.highestBid)`
     to `tx.outputs[inputIdx]` via `shippedAuction_bid_txOutput_exact`.
   - `auctionLifecycle_close_after_k_bids` binds `closeTx.inputs[closeInputIdx]` directly to `sK.outpoint`
     and `sK.potSatoshis` for ALL `k : Nat`, with an explicit `k = 0` corollary
     `auctionLifecycle_close_at_zero_bids`.
-/

namespace RunarVerification.Stack
namespace CompSim
namespace MultiTxProtocolInvariants

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Frontend
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Script
open RunarVerification.Script.Emit
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.CompileHexSafeCapstone
open RunarVerification.Stack.CompSim.CompileHexSafeWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeActivePins
open RunarVerification.Stack.CompSim.CompileHexSafeComplete
open RunarVerification.Stack.CompSim.ShippedContractInvariants
open RunarVerification.Stack.CompSim.Bip143TxDerivation
open RunarVerification.Stack.CompSim.StatefulOutputCapstones

/-! ## Part 0: Little-Endian `decodeMinimalLE (bs ++ #[0x00])` & Raw-Tx Walker Inversion -/

private theorem uint8_ofNat_toNat_lt (m : Nat) (h : m < 256) : (UInt8.ofNat m).toNat = m := by
  change m % 2 ^ 8 = m
  omega

private theorem decodeMagnitudeLE_append_zero (xs : List UInt8) :
    decodeMagnitudeLE (xs ++ [0x00]) = decodeMagnitudeLE xs := by
  induction xs with
  | nil => rfl
  | cons b rest ih =>
      simp only [List.cons_append, decodeMagnitudeLE, ih]

private theorem decodeMagnitudeLE_natToFixedLE :
    ∀ (k n : Nat), n < 256 ^ k → decodeMagnitudeLE (natToFixedLE n k) = n
  | 0, n, h => by simp [natToFixedLE, decodeMagnitudeLE]; omega
  | k + 1, n, h => by
      simp only [natToFixedLE, decodeMagnitudeLE]
      rw [uint8_ofNat_toNat_lt (n % 256) (Nat.mod_lt _ (by decide))]
      have hDiv : n / 256 < 256 ^ k := by
        rw [Nat.pow_succ] at h; omega
      rw [decodeMagnitudeLE_natToFixedLE k (n / 256) hDiv]
      omega

/-- Appending a `0x00` sign byte to ANY byte array makes `decodeMinimalLE` decode its exact
unsigned little-endian integer value (`decodeMagnitudeLE bs.toList`). -/
theorem decodeMinimalLE_append_zero_eq_leNat (bs : ByteArray) :
    decodeMinimalLE (bs ++ ByteArray.mk #[0x00]) = Int.ofNat (decodeMagnitudeLE bs.toList) := by
  unfold decodeMinimalLE
  rw [RunarVerification.Script.Parse.ByteArray.toList_append,
      RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
      RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
  have hZ : (ByteArray.mk #[0x00]).data.toList = [0x00] := rfl
  rw [hZ]
  dsimp only
  rw [List.reverse_append]
  have hS0 : decide ((0x00 : UInt8) &&& 0x80 ≠ 0) = false := by decide
  simp only [List.reverse_cons, List.reverse_nil, List.nil_append, List.cons_append, hS0,
    Bool.false_eq_true, ↓reduceIte, List.reverse_reverse]
  have hM : ((0x00 : UInt8) &&& 0x7f) = 0x00 := by decide
  rw [hM, decodeMagnitudeLE_append_zero]
  rfl

private theorem decodeMinimalLE_byte_append_zero (b : UInt8) :
    decodeMinimalLE (ByteArray.mk #[b] ++ ByteArray.mk #[0x00]) = Int.ofNat b.toNat := by
  rw [decodeMinimalLE_append_zero_eq_leNat, RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
  change Int.ofNat (decodeMagnitudeLE [b]) = _
  simp [decodeMagnitudeLE]

private theorem decodeMinimalLE_natToFixedLE_2_append_zero (n : Nat) (hLt : n < 65536) :
    decodeMinimalLE (ByteArray.mk #[UInt8.ofNat (n % 256), UInt8.ofNat ((n / 256) % 256)] ++ ByteArray.mk #[0x00]) =
      Int.ofNat n := by
  rw [decodeMinimalLE_append_zero_eq_leNat, RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
  change Int.ofNat (decodeMagnitudeLE [UInt8.ofNat (n % 256), UInt8.ofNat ((n / 256) % 256)]) = Int.ofNat n
  simp only [decodeMagnitudeLE]
  rw [uint8_ofNat_toNat_lt _ (Nat.mod_lt _ (by decide)),
      uint8_ofNat_toNat_lt _ (Nat.mod_lt _ (by decide))]
  congr 1; omega

private theorem decodeMinimalLE_natToFixedLE_4_append_zero (n : Nat) (hLt : n < 2 ^ 32) :
    decodeMinimalLE (ByteArray.mk #[
        UInt8.ofNat (n % 256),
        UInt8.ofNat ((n / 256) % 256),
        UInt8.ofNat ((n / 65536) % 256),
        UInt8.ofNat ((n / 16777216) % 256)] ++ ByteArray.mk #[0x00]) =
      Int.ofNat n := by
  rw [decodeMinimalLE_append_zero_eq_leNat, RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
  change Int.ofNat (decodeMagnitudeLE [
    UInt8.ofNat (n % 256), UInt8.ofNat ((n / 256) % 256),
    UInt8.ofNat ((n / 65536) % 256), UInt8.ofNat ((n / 16777216) % 256)]) = Int.ofNat n
  simp only [decodeMagnitudeLE]
  rw [uint8_ofNat_toNat_lt _ (Nat.mod_lt _ (by decide)),
      uint8_ofNat_toNat_lt _ (Nat.mod_lt _ (by decide)),
      uint8_ofNat_toNat_lt _ (Nat.mod_lt _ (by decide)),
      uint8_ofNat_toNat_lt _ (Nat.mod_lt _ (by decide))]
  congr 1; omega

private theorem decodeMinimalLE_natToFixedLE_8_append_zero (n : Nat) (hLt : n < 2 ^ 64) :
    decodeMinimalLE (ByteArray.mk #[
        UInt8.ofNat (n % 256),
        UInt8.ofNat ((n / 256) % 256),
        UInt8.ofNat ((n / 65536) % 256),
        UInt8.ofNat ((n / 16777216) % 256),
        UInt8.ofNat ((n / 4294967296) % 256),
        UInt8.ofNat ((n / 1099511627776) % 256),
        UInt8.ofNat ((n / 281474976710656) % 256),
        UInt8.ofNat ((n / 72057594037927936) % 256)] ++ ByteArray.mk #[0x00]) =
      Int.ofNat n := by
  rw [decodeMinimalLE_append_zero_eq_leNat, RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
  change Int.ofNat (decodeMagnitudeLE [
    UInt8.ofNat (n % 256), UInt8.ofNat ((n / 256) % 256),
    UInt8.ofNat ((n / 65536) % 256), UInt8.ofNat ((n / 16777216) % 256),
    UInt8.ofNat ((n / 4294967296) % 256), UInt8.ofNat ((n / 1099511627776) % 256),
    UInt8.ofNat ((n / 281474976710656) % 256), UInt8.ofNat ((n / 72057594037927936) % 256)]) = Int.ofNat n
  simp only [decodeMagnitudeLE]
  rw [uint8_ofNat_toNat_lt _ (Nat.mod_lt _ (by decide)),
      uint8_ofNat_toNat_lt _ (Nat.mod_lt _ (by decide)),
      uint8_ofNat_toNat_lt _ (Nat.mod_lt _ (by decide)),
      uint8_ofNat_toNat_lt _ (Nat.mod_lt _ (by decide)),
      uint8_ofNat_toNat_lt _ (Nat.mod_lt _ (by decide)),
      uint8_ofNat_toNat_lt _ (Nat.mod_lt _ (by decide)),
      uint8_ofNat_toNat_lt _ (Nat.mod_lt _ (by decide)),
      uint8_ofNat_toNat_lt _ (Nat.mod_lt _ (by decide))]
  congr 1; omega

private theorem decodeMinimalLE_encodeUInt32LE_append_zero (x : UInt32) :
    decodeMinimalLE (encodeUInt32LE x ++ ByteArray.mk #[0x00]) = Int.ofNat x.toNat := by
  have hBytes : encodeUInt32LE x = ByteArray.mk #[
      UInt8.ofNat (x.toNat % 256),
      UInt8.ofNat ((x.toNat / 256) % 256),
      UInt8.ofNat ((x.toNat / 65536) % 256),
      UInt8.ofNat ((x.toNat / 16777216) % 256)] := by
    have hByte : ∀ (k : UInt32), k.toNat < 32 →
        ((x >>> k) &&& 0xff).toUInt8 = UInt8.ofNat ((x.toNat / 2 ^ k.toNat) % 256) := by
      intro k hk
      apply UInt8.eq_of_toBitVec_eq
      apply BitVec.eq_of_toNat_eq
      change (((x >>> k) &&& 0xff).toUInt8).toNat = (UInt8.ofNat ((x.toNat / 2 ^ k.toNat) % 256)).toNat
      have hMod32 : k.toNat % 32 = k.toNat := Nat.mod_eq_of_lt hk
      have hSh : (x >>> k).toNat = x.toNat / 2 ^ k.toNat := by
        rw [UInt32.toNat_shiftRight, hMod32, Nat.shiftRight_eq_div_pow]
      have hAnd : ((x >>> k) &&& 0xff).toNat = (x.toNat / 2 ^ k.toNat) % 256 := by
        rw [UInt32.toNat_and, hSh]
        change (x.toNat / 2 ^ k.toNat) &&& (2 ^ 8 - 1) = _
        rw [Nat.and_two_pow_sub_one_eq_mod]
      rw [UInt32.toNat_toUInt8, hAnd, uint8_ofNat_toNat_lt _ (Nat.mod_lt _ (by decide))]
      exact Nat.mod_eq_of_lt (Nat.mod_lt _ (by decide))
    unfold encodeUInt32LE
    have hb0 : (x &&& 0xff).toUInt8 = UInt8.ofNat (x.toNat % 256) := by
      have := hByte 0 (by decide); simpa using this
    have hb1 := hByte 8 (by decide)
    have hb2 := hByte 16 (by decide)
    have hb3 := hByte 24 (by decide)
    rw [hb0, hb1, hb2, hb3]; rfl
  rw [hBytes]
  exact decodeMinimalLE_natToFixedLE_4_append_zero x.toNat x.toBitVec.isLt

private theorem decodeMinimalLE_num2bin8_append_zero (v : Int) (h0 : 0 ≤ v) (hLt : v < (2 ^ 63 : Nat))
    (bs : ByteArray) (hEnc : num2binEncode? v 8 = some bs) :
    decodeMinimalLE (bs ++ ByteArray.mk #[0x00]) = v := by
  have hNat : v = Int.ofNat v.toNat := by cases v <;> simp at h0 ⊢
  have hLt63 : 2 * v.toNat < 256 ^ 8 := by omega
  rw [hNat] at hEnc
  rw [num2binEncode?_nat_eq_natToFixedLE v.toNat 8 (by decide) hLt63] at hEnc
  have hBsEq : ByteArray.mk (natToFixedLE v.toNat 8).toArray = bs := Option.some.inj hEnc
  subst hBsEq
  rw [decodeMinimalLE_append_zero_eq_leNat, RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
  have hArr : (natToFixedLE v.toNat 8).toArray.toList = natToFixedLE v.toNat 8 := rfl
  rw [hArr, decodeMagnitudeLE_natToFixedLE 8 v.toNat (by omega)]
  exact hNat.symm

private theorem encodeUInt32LE_size_mt (x : UInt32) : (encodeUInt32LE x).size = 4 := rfl

private theorem nat_shift_and_ff_toUInt8 (n k : Nat) :
    ((n >>> k) &&& 0xff).toUInt8 = UInt8.ofNat ((n / 2 ^ k) % 256) := by
  rw [Nat.shiftRight_eq_div_pow]
  change ((n / 2 ^ k) &&& (2 ^ 8 - 1)).toUInt8 = _
  rw [Nat.and_two_pow_sub_one_eq_mod]

private theorem byteArray_mk_cons (b : UInt8) (xs : List UInt8) :
    ByteArray.mk (b :: xs).toArray = ByteArray.mk #[b] ++ ByteArray.mk xs.toArray := by
  apply ByteArray.ext
  apply Array.ext'
  have hL := RunarVerification.Script.Parse.ByteArray.toList_append (ByteArray.mk #[b]) (ByteArray.mk xs.toArray)
  rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
      RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
      RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList] at hL
  rw [hL]; rfl

private theorem byteArray_extract_mid_mt (a m b : ByteArray) :
    (a ++ m ++ b).extract a.size (a.size + m.size) = m := by
  apply ByteArray.ext; apply Array.ext
  · change ((a ++ m ++ b).extract a.size (a.size + m.size)).size = m.size
    rw [ByteArray.size_extract, ByteArray.size_append, ByteArray.size_append]; omega
  · intro i h1 h2
    have h2' : i < m.size := h2
    have hLt1 : a.size + i < (a ++ m).size := by rw [ByteArray.size_append]; omega
    have hLt2 : a.size + i < (a ++ m ++ b).size := by rw [ByteArray.size_append]; omega
    have hExt : ((a ++ m ++ b).extract a.size (a.size + m.size))[i]'h1 =
        (a ++ m ++ b)[a.size + i]'hLt2 := ByteArray.getElem_extract ..
    have hS1 : (a ++ m ++ b)[a.size + i]'hLt2 = (a ++ m)[a.size + i]'hLt1 :=
      ByteArray.getElem_append_left hLt1
    have hS2 : (a ++ m)[a.size + i]'hLt1 = m[i]'h2' := by
      rw [ByteArray.getElem_append_right (Nat.le_add_right _ _)]
      congr 1; omega
    exact hExt.trans (hS1.trans hS2)

private theorem byteArray_append_empty_mt (x : ByteArray) : x ++ ByteArray.empty = x := by
  cases x with | mk d =>
  have hL : (ByteArray.mk d ++ ByteArray.empty).data.toList = d.toList := by
    have hApp := RunarVerification.Script.Parse.ByteArray.toList_append (ByteArray.mk d) ByteArray.empty
    rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
        RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
        RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList] at hApp
    have hE : ByteArray.empty.data.toList = [] := rfl
    rw [hE, List.append_nil] at hApp; exact hApp
  exact congrArg ByteArray.mk (Array.ext' hL)

private theorem byteArray_append_eq_of_size_eq_mt {a1 b1 a2 b2 : ByteArray}
    (hSz : a1.size = a2.size) (hEq : a1 ++ b1 = a2 ++ b2) : a1 = a2 ∧ b1 = b2 := by
  have hL : (a1 ++ b1).toList = (a2 ++ b2).toList := congrArg ByteArray.toList hEq
  rw [RunarVerification.Script.Parse.ByteArray.toList_append,
      RunarVerification.Script.Parse.ByteArray.toList_append] at hL
  have hLen : a1.toList.length = a2.toList.length := by
    simp only [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList, Array.length_toList]; exact hSz
  obtain ⟨hAL, hBL⟩ := List.append_inj hL hLen
  have hExt : ∀ x y : ByteArray, x.toList = y.toList → x = y := by
    intro x y hXY
    cases x with | mk dx => cases y with | mk dy =>
    simp only [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList] at hXY
    exact congrArg ByteArray.mk (Array.ext' hXY)
  exact ⟨hExt _ _ hAL, hExt _ _ hBL⟩

private theorem serializeTxInputForTxid_size (inp : TxInput)
    (hTx : inp.prevTxid.size = 32) (hSig : inp.scriptSig.size < 65536) :
    (serializeTxInputForTxid inp).size =
      36 + (if inp.scriptSig.size < 253 then 1 else 3) + inp.scriptSig.size + 4 := by
  unfold serializeTxInputForTxid serializeOutpoint encodeVarInt
  by_cases h1 : inp.scriptSig.size < 253
  · rw [if_pos h1, if_pos h1]
    simp only [ByteArray.size_append, hTx, encodeUInt32LE_size_mt]; rfl
  · rw [if_neg h1, if_pos (by omega : inp.scriptSig.size ≤ 65535), if_neg h1]
    simp only [ByteArray.size_append, hTx, encodeUInt32LE_size_mt]; rfl

private theorem ftWalkerSkipInput_at_inp (pfx sfx : ByteArray) (inp : TxInput) (inCount idx : Nat)
    (hLt : idx < inCount) (hTx : inp.prevTxid.size = 32) (hSig : inp.scriptSig.size < 65536) :
    ftWalkerSkipInput (pfx ++ serializeTxInputForTxid inp ++ sfx) inCount idx pfx.size =
      some (pfx.size + (serializeTxInputForTxid inp).size) := by
  have hOpSz : (serializeOutpoint inp).size = 36 := by
    unfold serializeOutpoint; rw [ByteArray.size_append, hTx, encodeUInt32LE_size_mt]
  have hInpSz := serializeTxInputForTxid_size inp hTx hSig
  by_cases h1 : inp.scriptSig.size < 253
  · let b := UInt8.ofNat inp.scriptSig.size
    have hSerEq : serializeTxInputForTxid inp =
        serializeOutpoint inp ++ ByteArray.mk #[b] ++ (inp.scriptSig ++ encodeUInt32LE inp.sequence) := by
      unfold serializeTxInputForTxid encodeVarInt
      rw [if_pos h1]
      simp only [b, ByteArray.append_assoc]
    have hTotSz : (pfx ++ serializeTxInputForTxid inp ++ sfx).size =
        pfx.size + (36 + 1 + inp.scriptSig.size + 4) + sfx.size := by
      simp only [ByteArray.size_append, hInpSz, if_pos h1]
    have hSlice : (pfx ++ serializeTxInputForTxid inp ++ sfx).extract (pfx.size + 36) (pfx.size + 37) =
        ByteArray.mk #[b] := by
      have hAssoc : pfx ++ serializeTxInputForTxid inp ++ sfx =
          (pfx ++ serializeOutpoint inp) ++ ByteArray.mk #[b] ++ ((inp.scriptSig ++ encodeUInt32LE inp.sequence) ++ sfx) := by
        rw [hSerEq]; simp only [ByteArray.append_assoc]
      rw [hAssoc]
      have hA : pfx.size + 36 = (pfx ++ serializeOutpoint inp).size := by rw [ByteArray.size_append, hOpSz]
      have hB : pfx.size + 37 = (pfx ++ serializeOutpoint inp).size + (ByteArray.mk #[b]).size := by
        rw [ByteArray.size_append, hOpSz]; rfl
      rw [hA, hB]
      exact byteArray_extract_mid_mt _ _ _
    have hSlVal : decodeMinimalLE (ByteArray.mk #[b] ++ ByteArray.mk #[0x00]) = Int.ofNat inp.scriptSig.size := by
      rw [decodeMinimalLE_byte_append_zero, uint8_ofNat_toNat_lt _ (by omega)]
    unfold ftWalkerSkipInput
    rw [if_pos hLt]
    have hNotGt : ¬ (pfx.size + 37 > (pfx ++ serializeTxInputForTxid inp ++ sfx).size) := by omega
    rw [if_neg hNotGt]
    dsimp only
    rw [hSlice, hSlVal]
    have hCondF : (decide (Int.ofNat inp.scriptSig.size < 0) || decide (Int.ofNat inp.scriptSig.size > 253)) = false := by
      simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not, Int.ofNat_eq_natCast]; omega
    have hNe253 : (Int.ofNat inp.scriptSig.size == 253) = false := by
      simp only [beq_eq_false_iff_ne, Int.ofNat_eq_natCast]; omega
    rw [hCondF]; simp only [Bool.false_eq_true, ↓reduceIte, hNe253]
    change some (pfx.size + 36 + 1 + inp.scriptSig.size + 4) = some (pfx.size + (serializeTxInputForTxid inp).size)
    rw [hInpSz, if_pos h1]; congr 1; omega
  · -- Case 2 (Wave 103 F-0229): 253 ≤ inp.scriptSig.size < 65536 (`0xfd` 3-byte uint16 LE varint)
    let bLo := UInt8.ofNat (inp.scriptSig.size % 256)
    let bHi := UInt8.ofNat ((inp.scriptSig.size / 256) % 256)
    have hVarEq : encodeVarInt inp.scriptSig.size = ByteArray.mk #[0xfd] ++ ByteArray.mk #[bLo, bHi] := by
      unfold encodeVarInt
      rw [if_neg h1, if_pos (by omega : inp.scriptSig.size ≤ 65535)]
      have h0 : (inp.scriptSig.size &&& 0xff).toUInt8 = bLo := by
        simpa [bLo] using nat_shift_and_ff_toUInt8 inp.scriptSig.size 0
      have h8 : ((inp.scriptSig.size >>> 8) &&& 0xff).toUInt8 = bHi := by
        simpa [bHi] using nat_shift_and_ff_toUInt8 inp.scriptSig.size 8
      change ByteArray.mk [0xfd, (inp.scriptSig.size &&& 0xff).toUInt8,
        ((inp.scriptSig.size >>> 8) &&& 0xff).toUInt8].toArray = _
      rw [h0, h8, byteArray_mk_cons]
    have hSerEq : serializeTxInputForTxid inp =
        serializeOutpoint inp ++ ByteArray.mk #[0xfd] ++ ByteArray.mk #[bLo, bHi] ++
          (inp.scriptSig ++ encodeUInt32LE inp.sequence) := by
      unfold serializeTxInputForTxid; rw [hVarEq]; simp only [ByteArray.append_assoc]
    have hTotSz : (pfx ++ serializeTxInputForTxid inp ++ sfx).size =
        pfx.size + (36 + 3 + inp.scriptSig.size + 4) + sfx.size := by
      simp only [ByteArray.size_append, hInpSz, if_neg h1]
    have hSlice0 : (pfx ++ serializeTxInputForTxid inp ++ sfx).extract (pfx.size + 36) (pfx.size + 37) =
        ByteArray.mk #[0xfd] := by
      have hAssoc : pfx ++ serializeTxInputForTxid inp ++ sfx =
          (pfx ++ serializeOutpoint inp) ++ ByteArray.mk #[0xfd] ++
            (ByteArray.mk #[bLo, bHi] ++ (inp.scriptSig ++ encodeUInt32LE inp.sequence) ++ sfx) := by
        rw [hSerEq]; simp only [ByteArray.append_assoc]
      rw [hAssoc]
      have hA : pfx.size + 36 = (pfx ++ serializeOutpoint inp).size := by rw [ByteArray.size_append, hOpSz]
      have hB : pfx.size + 37 = (pfx ++ serializeOutpoint inp).size + (ByteArray.mk #[0xfd]).size := by
        rw [ByteArray.size_append, hOpSz]; rfl
      rw [hA, hB]; exact byteArray_extract_mid_mt _ _ _
    have hSlice12 : (pfx ++ serializeTxInputForTxid inp ++ sfx).extract (pfx.size + 37) (pfx.size + 39) =
        ByteArray.mk #[bLo, bHi] := by
      have hAssoc : pfx ++ serializeTxInputForTxid inp ++ sfx =
          (pfx ++ serializeOutpoint inp ++ ByteArray.mk #[0xfd]) ++ ByteArray.mk #[bLo, bHi] ++
            ((inp.scriptSig ++ encodeUInt32LE inp.sequence) ++ sfx) := by
        rw [hSerEq]; simp only [ByteArray.append_assoc]
      rw [hAssoc]
      have hA : pfx.size + 37 = (pfx ++ serializeOutpoint inp ++ ByteArray.mk #[0xfd]).size := by
        simp only [ByteArray.size_append, hOpSz]; rfl
      have hB : pfx.size + 39 =
          (pfx ++ serializeOutpoint inp ++ ByteArray.mk #[0xfd]).size + (ByteArray.mk #[bLo, bHi]).size := by
        simp only [ByteArray.size_append, hOpSz]; rfl
      rw [hA, hB]; exact byteArray_extract_mid_mt _ _ _
    have hSl0Val : decodeMinimalLE (ByteArray.mk #[0xfd] ++ ByteArray.mk #[0x00]) = 253 := by
      rw [decodeMinimalLE_byte_append_zero]; rfl
    have hSl12Val : decodeMinimalLE (ByteArray.mk #[bLo, bHi] ++ ByteArray.mk #[0x00]) = Int.ofNat inp.scriptSig.size :=
      decodeMinimalLE_natToFixedLE_2_append_zero inp.scriptSig.size hSig
    unfold ftWalkerSkipInput
    rw [if_pos hLt,
        if_neg (by omega : ¬ (pfx.size + 37 > (pfx ++ serializeTxInputForTxid inp ++ sfx).size))]
    dsimp only
    rw [hSlice0, hSl0Val]
    have hCondF : (decide ((253 : Int) < 0) || decide ((253 : Int) > 253)) = false := by decide
    rw [hCondF]; simp only [Bool.false_eq_true, beq_self_eq_true, ↓reduceIte]
    rw [if_neg (by omega : ¬ (pfx.size + 39 > (pfx ++ serializeTxInputForTxid inp ++ sfx).size))]
    rw [hSlice12, hSl12Val]
    have hNotLt253 : ¬ (Int.ofNat inp.scriptSig.size < 253) := by
      simp only [Int.ofNat_eq_natCast]; omega
    rw [if_neg hNotLt253]
    change some (pfx.size + 2 + 36 + 1 + inp.scriptSig.size + 4) = some (pfx.size + (serializeTxInputForTxid inp).size)
    rw [hInpSz, if_neg h1]; congr 1; omega

/-- **Wave 69 + Wave 103 Universal Walker Inversion Theorem (`parseCompanionParentTxOutput_serializeSpendingTx`):**
For ANY well-formed companion parent transaction `parentTx : SpendingTx` with `1 ≤ inputs ≤ 3`,
32-byte `prevTxid`s, **`scriptSig.size < 65536`** (both 1-byte `< 253` AND F-0229 3-byte `0xfd`
uint16 LE `253..65535` — covering real ~6.8 KB stateful `send`/`transfer`/`merge` parent spends!),
and ANY companion output index `vout ≤ 1` (`parentTx.outputs[vout]? = some targetOut`) where every
output in `parentTx.outputs.take (vout + 1)` has `253 ≤ o.lockingScript.size < 65536`, the shipped
`FungibleToken.merge` raw-tx walker (`parseCompanionParentTxOutput`) recovers **exactly**
`some targetOut.lockingScript`! -/
theorem parseCompanionParentTxOutput_serializeSpendingTx
    (parentTx : SpendingTx) (vout : Nat) (targetOut : TxOutput)
    (hVoutLe1 : vout ≤ 1)
    (hInGe1 : 1 ≤ parentTx.inputs.length) (hInLe3 : parentTx.inputs.length ≤ 3)
    (hInWF : ∀ inp ∈ parentTx.inputs, inp.prevTxid.size = 32 ∧ inp.scriptSig.size < 65536)
    (hOutTgt : parentTx.outputs[vout]? = some targetOut)
    (hOutLenLt : parentTx.outputs.length < 2 ^ 64)
    (hScrsWF : ∀ o ∈ parentTx.outputs.take (vout + 1), 253 ≤ o.lockingScript.size ∧ o.lockingScript.size < 65536) :
    parseCompanionParentTxOutput (serializeSpendingTx parentTx) vout = some targetOut.lockingScript := by
  let raw := serializeSpendingTx parentTx
  let vBytes := encodeUInt32LE parentTx.version
  let inCntBytes := encodeVarInt parentTx.inputs.length
  let insBytes := serializeTxInputsForTxid parentTx.inputs
  let outCntBytes := encodeVarInt parentTx.outputs.length
  let outsBytes := serializeOutputs parentTx.outputs
  let ltBytes := encodeUInt32LE parentTx.locktime
  have hRawEq : raw = vBytes ++ inCntBytes ++ insBytes ++ outCntBytes ++ outsBytes ++ ltBytes := by
    unfold raw serializeSpendingTx; simp only [vBytes, inCntBytes, insBytes, outCntBytes, outsBytes, ltBytes, ByteArray.append_assoc]
  have hInCntEq : inCntBytes = ByteArray.mk #[UInt8.ofNat parentTx.inputs.length] := by
    unfold inCntBytes encodeVarInt; rw [if_pos (by omega)]
  have hVSz : vBytes.size = 4 := encodeUInt32LE_size_mt _
  have hICSz : inCntBytes.size = 1 := by rw [hInCntEq]; rfl
  have hInCntSlice : raw.extract 4 5 = ByteArray.mk #[UInt8.ofNat parentTx.inputs.length] := by
    have hAssoc : raw = vBytes ++ inCntBytes ++ (insBytes ++ outCntBytes ++ outsBytes ++ ltBytes) := by
      rw [hRawEq]; simp only [ByteArray.append_assoc]
    rw [hAssoc]
    have h4 : (4 : Nat) = vBytes.size := hVSz.symm
    have h5 : (5 : Nat) = vBytes.size + inCntBytes.size := by rw [hVSz, hICSz]
    rw [h4, h5, byteArray_extract_mid_mt, hInCntEq]
  have hInCntVal : decodeMinimalLE (raw.extract 4 5 ++ ByteArray.mk #[0x00]) = Int.ofNat parentTx.inputs.length := by
    rw [hInCntSlice, decodeMinimalLE_byte_append_zero, uint8_ofNat_toNat_lt _ (by omega)]
  -- Step 1: 3 walker input skips always land at `off3 = 5 + insBytes.size`.
  let hdr := vBytes ++ inCntBytes
  have hHdrSz : hdr.size = 5 := by simp only [hdr, ByteArray.size_append, hVSz, hICSz]
  let tailFromOutCnt := outCntBytes ++ outsBytes ++ ltBytes
  have hRawSplit : raw = hdr ++ insBytes ++ tailFromOutCnt := by
    rw [hRawEq]; simp only [hdr, tailFromOutCnt, ByteArray.append_assoc]
  have hSkips : ∃ off1 off2 : Nat,
      ftWalkerSkipInput raw parentTx.inputs.length 0 5 = some off1 ∧
      ftWalkerSkipInput raw parentTx.inputs.length 1 off1 = some off2 ∧
      ftWalkerSkipInput raw parentTx.inputs.length 2 off2 = some (5 + insBytes.size) := by
    match hIns : parentTx.inputs with
    | [] => rw [hIns] at hInGe1; simp at hInGe1
    | [i0] =>
        have ⟨hT0, hS0⟩ := hInWF i0 (by rw [hIns]; simp)
        have hInsEq : insBytes = serializeTxInputForTxid i0 := by
          simp only [insBytes, hIns, serializeTxInputsForTxid, byteArray_append_empty_mt]
        have hSk0 : ftWalkerSkipInput raw 1 0 5 = some (5 + (serializeTxInputForTxid i0).size) := by
          rw [hRawSplit, hInsEq, ← hHdrSz]
          exact ftWalkerSkipInput_at_inp hdr tailFromOutCnt i0 1 0 (by omega) hT0 hS0
        refine ⟨5 + (serializeTxInputForTxid i0).size, 5 + (serializeTxInputForTxid i0).size,
          by simpa [hIns] using hSk0,
          by simp [ftWalkerSkipInput],
          by simp [ftWalkerSkipInput, hInsEq]⟩
    | [i0, i1] =>
        have ⟨hT0, hS0⟩ := hInWF i0 (by rw [hIns]; simp)
        have ⟨hT1, hS1⟩ := hInWF i1 (by rw [hIns]; simp)
        have hInsEq : insBytes = serializeTxInputForTxid i0 ++ serializeTxInputForTxid i1 := by
          simp only [insBytes, hIns, serializeTxInputsForTxid, byteArray_append_empty_mt]
        have hSk0 : ftWalkerSkipInput raw 2 0 5 = some (5 + (serializeTxInputForTxid i0).size) := by
          have hR : raw = hdr ++ serializeTxInputForTxid i0 ++ (serializeTxInputForTxid i1 ++ tailFromOutCnt) := by
            rw [hRawSplit, hInsEq]; simp only [ByteArray.append_assoc]
          rw [hR, ← hHdrSz]
          exact ftWalkerSkipInput_at_inp hdr _ i0 2 0 (by omega) hT0 hS0
        have hSk1 : ftWalkerSkipInput raw 2 1 (5 + (serializeTxInputForTxid i0).size) =
            some (5 + (serializeTxInputForTxid i0).size + (serializeTxInputForTxid i1).size) := by
          have hR : raw = (hdr ++ serializeTxInputForTxid i0) ++ serializeTxInputForTxid i1 ++ tailFromOutCnt := by
            rw [hRawSplit, hInsEq]; simp only [ByteArray.append_assoc]
          have hP1Sz : (hdr ++ serializeTxInputForTxid i0).size = 5 + (serializeTxInputForTxid i0).size := by
            rw [ByteArray.size_append, hHdrSz]
          rw [hR, ← hP1Sz]
          exact ftWalkerSkipInput_at_inp (hdr ++ serializeTxInputForTxid i0) tailFromOutCnt i1 2 1 (by omega) hT1 hS1
        refine ⟨5 + (serializeTxInputForTxid i0).size,
          5 + (serializeTxInputForTxid i0).size + (serializeTxInputForTxid i1).size,
          by simpa [hIns] using hSk0,
          by simpa [hIns] using hSk1,
          by simp [ftWalkerSkipInput, hInsEq, ByteArray.size_append, Nat.add_assoc]⟩
    | [i0, i1, i2] =>
        have ⟨hT0, hS0⟩ := hInWF i0 (by rw [hIns]; simp)
        have ⟨hT1, hS1⟩ := hInWF i1 (by rw [hIns]; simp)
        have ⟨hT2, hS2⟩ := hInWF i2 (by rw [hIns]; simp)
        have hInsEq : insBytes = serializeTxInputForTxid i0 ++ serializeTxInputForTxid i1 ++ serializeTxInputForTxid i2 := by
          simp only [insBytes, hIns, serializeTxInputsForTxid, byteArray_append_empty_mt, ByteArray.append_assoc]
        have hSk0 : ftWalkerSkipInput raw 3 0 5 = some (5 + (serializeTxInputForTxid i0).size) := by
          have hR : raw = hdr ++ serializeTxInputForTxid i0 ++ (serializeTxInputForTxid i1 ++ serializeTxInputForTxid i2 ++ tailFromOutCnt) := by
            rw [hRawSplit, hInsEq]; simp only [ByteArray.append_assoc]
          rw [hR, ← hHdrSz]
          exact ftWalkerSkipInput_at_inp hdr _ i0 3 0 (by omega) hT0 hS0
        have hSk1 : ftWalkerSkipInput raw 3 1 (5 + (serializeTxInputForTxid i0).size) =
            some (5 + (serializeTxInputForTxid i0).size + (serializeTxInputForTxid i1).size) := by
          have hR : raw = (hdr ++ serializeTxInputForTxid i0) ++ serializeTxInputForTxid i1 ++ (serializeTxInputForTxid i2 ++ tailFromOutCnt) := by
            rw [hRawSplit, hInsEq]; simp only [ByteArray.append_assoc]
          have hP1Sz : (hdr ++ serializeTxInputForTxid i0).size = 5 + (serializeTxInputForTxid i0).size := by
            rw [ByteArray.size_append, hHdrSz]
          rw [hR, ← hP1Sz]
          exact ftWalkerSkipInput_at_inp (hdr ++ serializeTxInputForTxid i0) _ i1 3 1 (by omega) hT1 hS1
        have hSk2 : ftWalkerSkipInput raw 3 2 (5 + (serializeTxInputForTxid i0).size + (serializeTxInputForTxid i1).size) =
            some (5 + (serializeTxInputForTxid i0).size + (serializeTxInputForTxid i1).size + (serializeTxInputForTxid i2).size) := by
          have hR : raw = (hdr ++ serializeTxInputForTxid i0 ++ serializeTxInputForTxid i1) ++ serializeTxInputForTxid i2 ++ tailFromOutCnt := by
            rw [hRawSplit, hInsEq]; simp only [ByteArray.append_assoc]
          have hP2Sz : (hdr ++ serializeTxInputForTxid i0 ++ serializeTxInputForTxid i1).size =
              5 + (serializeTxInputForTxid i0).size + (serializeTxInputForTxid i1).size := by
            simp only [ByteArray.size_append, hHdrSz]
          rw [hR, ← hP2Sz]
          exact ftWalkerSkipInput_at_inp (hdr ++ serializeTxInputForTxid i0 ++ serializeTxInputForTxid i1) tailFromOutCnt i2 3 2 (by omega) hT2 hS2
        refine ⟨5 + (serializeTxInputForTxid i0).size,
          5 + (serializeTxInputForTxid i0).size + (serializeTxInputForTxid i1).size,
          by simpa [hIns] using hSk0,
          by simpa [hIns] using hSk1,
          by simpa [hIns, hInsEq, ByteArray.size_append, Nat.add_assoc] using hSk2⟩
    | _ :: _ :: _ :: _ :: _ => rw [hIns] at hInLe3; simp at hInLe3
  obtain ⟨off1, off2, hSk0, hSk1, hSk2⟩ := hSkips
  let off3 := 5 + insBytes.size
  have hPfx3Sz : (hdr ++ insBytes).size = off3 := by rw [ByteArray.size_append, hHdrSz]
  -- Step 2: `outCount` varint decoding at `off3` yields `some (Int.ofNat parentTx.outputs.length, outCntBytes.size)`.
  let nOut := parentTx.outputs.length
  have hNOutGt : vout < nOut := by
    by_cases hLt : vout < nOut
    · exact hLt
    · have hNone : parentTx.outputs[vout]? = none := List.getElem?_eq_none (by omega)
      rw [hNone] at hOutTgt; cases hOutTgt
  have hOutMarkerPair :
      let outMarker := decodeMinimalLE (raw.extract off3 (off3 + 1) ++ ByteArray.mk #[0x00])
      (if outMarker == 253 then
        if off3 + 3 > raw.size then none
        else
          let c := decodeMinimalLE (raw.extract (off3 + 1) (off3 + 3) ++ ByteArray.mk #[0x00])
          if c < 253 then none else some (c, 3)
      else if outMarker == 254 then
        if off3 + 5 > raw.size then none
        else
          let c := decodeMinimalLE (raw.extract (off3 + 1) (off3 + 5) ++ ByteArray.mk #[0x00])
          if c ≤ 65535 then none else some (c, 5)
      else if outMarker == 255 then
        if off3 + 9 > raw.size then none
        else
          let c := decodeMinimalLE (raw.extract (off3 + 1) (off3 + 9) ++ ByteArray.mk #[0x00])
          if c ≤ 4294967295 then none else some (c, 9)
      else some (outMarker, 1)) = some (Int.ofNat nOut, outCntBytes.size) := by
    by_cases h1 : nOut < 253
    · have hOC : outCntBytes = ByteArray.mk #[UInt8.ofNat nOut] := by
        unfold outCntBytes encodeVarInt; rw [if_pos h1]
      have hOCSz : outCntBytes.size = 1 := by rw [hOC]; rfl
      have hSl : raw.extract off3 (off3 + 1) = ByteArray.mk #[UInt8.ofNat nOut] := by
        have hR : raw = (hdr ++ insBytes) ++ outCntBytes ++ (outsBytes ++ ltBytes) := by
          rw [hRawSplit]; simp only [tailFromOutCnt, ByteArray.append_assoc]
        rw [hR, ← hPfx3Sz, show (hdr ++ insBytes).size + 1 = (hdr ++ insBytes).size + outCntBytes.size by rw [hOCSz]]
        rw [byteArray_extract_mid_mt, hOC]
      have hMk : decodeMinimalLE (raw.extract off3 (off3 + 1) ++ ByteArray.mk #[0x00]) = Int.ofNat nOut := by
        rw [hSl, decodeMinimalLE_byte_append_zero, uint8_ofNat_toNat_lt _ (by omega)]
      dsimp only; rw [hMk, hOCSz]
      have hN253 : (Int.ofNat nOut == 253) = false := beq_false_of_ne (by simp only [Int.ofNat_eq_natCast]; omega)
      have hN254 : (Int.ofNat nOut == 254) = false := beq_false_of_ne (by simp only [Int.ofNat_eq_natCast]; omega)
      have hN255 : (Int.ofNat nOut == 255) = false := beq_false_of_ne (by simp only [Int.ofNat_eq_natCast]; omega)
      rw [hN253, hN254, hN255]; rfl
    · by_cases h2 : nOut ≤ 65535
      · let body := ByteArray.mk #[UInt8.ofNat (nOut % 256), UInt8.ofNat ((nOut / 256) % 256)]
        have hOC : outCntBytes = ByteArray.mk #[0xfd] ++ body := by
          unfold outCntBytes encodeVarInt; rw [if_neg h1, if_pos h2]
          have hb0 : (nOut &&& 0xff).toUInt8 = UInt8.ofNat (nOut % 256) := by
            have := nat_shift_and_ff_toUInt8 nOut 0; simpa using this
          have hb1 := nat_shift_and_ff_toUInt8 nOut 8
          change ByteArray.mk [0xfd, (nOut &&& 0xff).toUInt8, ((nOut >>> 8) &&& 0xff).toUInt8].toArray = _
          rw [hb0, hb1, byteArray_mk_cons]
        have hOCSz : outCntBytes.size = 3 := by rw [hOC]; rfl
        have hSl0 : raw.extract off3 (off3 + 1) = ByteArray.mk #[0xfd] := by
          have hR : raw = (hdr ++ insBytes) ++ ByteArray.mk #[0xfd] ++ (body ++ outsBytes ++ ltBytes) := by
            rw [hRawSplit]; simp only [tailFromOutCnt]; rw [hOC]; simp only [ByteArray.append_assoc]
          rw [hR, ← hPfx3Sz, show (hdr ++ insBytes).size + 1 = (hdr ++ insBytes).size + (ByteArray.mk #[0xfd]).size from rfl]
          exact byteArray_extract_mid_mt _ _ _
        have hSlB : raw.extract (off3 + 1) (off3 + 3) = body := by
          have hR : raw = (hdr ++ insBytes ++ ByteArray.mk #[0xfd]) ++ body ++ (outsBytes ++ ltBytes) := by
            rw [hRawSplit]; simp only [tailFromOutCnt]; rw [hOC]; simp only [ByteArray.append_assoc]
          have hA : off3 + 1 = (hdr ++ insBytes ++ ByteArray.mk #[0xfd]).size := by
            rw [ByteArray.size_append, hPfx3Sz]; rfl
          have hB : off3 + 3 = (hdr ++ insBytes ++ ByteArray.mk #[0xfd]).size + body.size := by
            rw [ByteArray.size_append, hPfx3Sz]; rfl
          rw [hR, hA, hB]; exact byteArray_extract_mid_mt _ _ _
        have hMk : decodeMinimalLE (raw.extract off3 (off3 + 1) ++ ByteArray.mk #[0x00]) = 253 := by
          rw [hSl0, decodeMinimalLE_byte_append_zero]; rfl
        have hVal : decodeMinimalLE (raw.extract (off3 + 1) (off3 + 3) ++ ByteArray.mk #[0x00]) = Int.ofNat nOut := by
          rw [hSlB]; exact decodeMinimalLE_natToFixedLE_2_append_zero nOut (by omega)
        have hRawGe : off3 + 3 ≤ raw.size := by
          rw [hRawSplit]; simp only [tailFromOutCnt, ByteArray.size_append, hHdrSz, hOCSz]; omega
        dsimp only; rw [hMk, hOCSz, if_pos (by decide), if_neg (by omega)]
        rw [hVal, if_neg (by simp only [Int.ofNat_eq_natCast]; omega)]
      · by_cases h3 : nOut ≤ 4294967295
        · let body := ByteArray.mk #[
              UInt8.ofNat (nOut % 256), UInt8.ofNat ((nOut / 256) % 256),
              UInt8.ofNat ((nOut / 65536) % 256), UInt8.ofNat ((nOut / 16777216) % 256)]
          have hOC : outCntBytes = ByteArray.mk #[0xfe] ++ body := by
            unfold outCntBytes encodeVarInt; rw [if_neg h1, if_neg h2, if_pos h3]
            have hb0 : (nOut &&& 0xff).toUInt8 = UInt8.ofNat (nOut % 256) := by
              have := nat_shift_and_ff_toUInt8 nOut 0; simpa using this
            have hb1 := nat_shift_and_ff_toUInt8 nOut 8
            have hb2 := nat_shift_and_ff_toUInt8 nOut 16
            have hb3 := nat_shift_and_ff_toUInt8 nOut 24
            change ByteArray.mk [0xfe, (nOut &&& 0xff).toUInt8, ((nOut >>> 8) &&& 0xff).toUInt8,
              ((nOut >>> 16) &&& 0xff).toUInt8, ((nOut >>> 24) &&& 0xff).toUInt8].toArray = _
            rw [hb0, hb1, hb2, hb3, byteArray_mk_cons]
          have hOCSz : outCntBytes.size = 5 := by rw [hOC]; rfl
          have hSl0 : raw.extract off3 (off3 + 1) = ByteArray.mk #[0xfe] := by
            have hR : raw = (hdr ++ insBytes) ++ ByteArray.mk #[0xfe] ++ (body ++ outsBytes ++ ltBytes) := by
              rw [hRawSplit]; simp only [tailFromOutCnt]; rw [hOC]; simp only [ByteArray.append_assoc]
            rw [hR, ← hPfx3Sz, show (hdr ++ insBytes).size + 1 = (hdr ++ insBytes).size + (ByteArray.mk #[0xfe]).size from rfl]
            exact byteArray_extract_mid_mt _ _ _
          have hSlB : raw.extract (off3 + 1) (off3 + 5) = body := by
            have hR : raw = (hdr ++ insBytes ++ ByteArray.mk #[0xfe]) ++ body ++ (outsBytes ++ ltBytes) := by
              rw [hRawSplit]; simp only [tailFromOutCnt]; rw [hOC]; simp only [ByteArray.append_assoc]
            have hA : off3 + 1 = (hdr ++ insBytes ++ ByteArray.mk #[0xfe]).size := by
              rw [ByteArray.size_append, hPfx3Sz]; rfl
            have hB : off3 + 5 = (hdr ++ insBytes ++ ByteArray.mk #[0xfe]).size + body.size := by
              rw [ByteArray.size_append, hPfx3Sz]; rfl
            rw [hR, hA, hB]; exact byteArray_extract_mid_mt _ _ _
          have hMk : decodeMinimalLE (raw.extract off3 (off3 + 1) ++ ByteArray.mk #[0x00]) = 254 := by
            rw [hSl0, decodeMinimalLE_byte_append_zero]; rfl
          have hVal : decodeMinimalLE (raw.extract (off3 + 1) (off3 + 5) ++ ByteArray.mk #[0x00]) = Int.ofNat nOut := by
            rw [hSlB]; exact decodeMinimalLE_natToFixedLE_4_append_zero nOut (by omega)
          have hRawGe : off3 + 5 ≤ raw.size := by
            rw [hRawSplit]; simp only [tailFromOutCnt, ByteArray.size_append, hHdrSz, hOCSz]; omega
          dsimp only; rw [hMk, hOCSz, if_neg (by decide), if_pos (by decide), if_neg (by omega)]
          rw [hVal, if_neg (by simp only [Int.ofNat_eq_natCast]; omega)]
        · let body := ByteArray.mk #[
              UInt8.ofNat (nOut % 256), UInt8.ofNat ((nOut / 256) % 256),
              UInt8.ofNat ((nOut / 65536) % 256), UInt8.ofNat ((nOut / 16777216) % 256),
              UInt8.ofNat ((nOut / 4294967296) % 256), UInt8.ofNat ((nOut / 1099511627776) % 256),
              UInt8.ofNat ((nOut / 281474976710656) % 256), UInt8.ofNat ((nOut / 72057594037927936) % 256)]
          have hOC : outCntBytes = ByteArray.mk #[0xff] ++ body := by
            unfold outCntBytes encodeVarInt; rw [if_neg h1, if_neg h2, if_neg h3]
            have hb0 : (nOut &&& 0xff).toUInt8 = UInt8.ofNat (nOut % 256) := by
              have := nat_shift_and_ff_toUInt8 nOut 0; simpa using this
            have hb1 := nat_shift_and_ff_toUInt8 nOut 8
            have hb2 := nat_shift_and_ff_toUInt8 nOut 16
            have hb3 := nat_shift_and_ff_toUInt8 nOut 24
            have hb4 := nat_shift_and_ff_toUInt8 nOut 32
            have hb5 := nat_shift_and_ff_toUInt8 nOut 40
            have hb6 := nat_shift_and_ff_toUInt8 nOut 48
            have hb7 := nat_shift_and_ff_toUInt8 nOut 56
            change ByteArray.mk [0xff, (nOut &&& 0xff).toUInt8, ((nOut >>> 8) &&& 0xff).toUInt8,
              ((nOut >>> 16) &&& 0xff).toUInt8, ((nOut >>> 24) &&& 0xff).toUInt8,
              ((nOut >>> 32) &&& 0xff).toUInt8, ((nOut >>> 40) &&& 0xff).toUInt8,
              ((nOut >>> 48) &&& 0xff).toUInt8, ((nOut >>> 56) &&& 0xff).toUInt8].toArray = _
            rw [hb0, hb1, hb2, hb3, hb4, hb5, hb6, hb7, byteArray_mk_cons]
          have hOCSz : outCntBytes.size = 9 := by rw [hOC]; rfl
          have hSl0 : raw.extract off3 (off3 + 1) = ByteArray.mk #[0xff] := by
            have hR : raw = (hdr ++ insBytes) ++ ByteArray.mk #[0xff] ++ (body ++ outsBytes ++ ltBytes) := by
              rw [hRawSplit]; simp only [tailFromOutCnt]; rw [hOC]; simp only [ByteArray.append_assoc]
            rw [hR, ← hPfx3Sz, show (hdr ++ insBytes).size + 1 = (hdr ++ insBytes).size + (ByteArray.mk #[0xff]).size from rfl]
            exact byteArray_extract_mid_mt _ _ _
          have hSlB : raw.extract (off3 + 1) (off3 + 9) = body := by
            have hR : raw = (hdr ++ insBytes ++ ByteArray.mk #[0xff]) ++ body ++ (outsBytes ++ ltBytes) := by
              rw [hRawSplit]; simp only [tailFromOutCnt]; rw [hOC]; simp only [ByteArray.append_assoc]
            have hA : off3 + 1 = (hdr ++ insBytes ++ ByteArray.mk #[0xff]).size := by
              rw [ByteArray.size_append, hPfx3Sz]; rfl
            have hB : off3 + 9 = (hdr ++ insBytes ++ ByteArray.mk #[0xff]).size + body.size := by
              rw [ByteArray.size_append, hPfx3Sz]; rfl
            rw [hR, hA, hB]; exact byteArray_extract_mid_mt _ _ _
          have hMk : decodeMinimalLE (raw.extract off3 (off3 + 1) ++ ByteArray.mk #[0x00]) = 255 := by
            rw [hSl0, decodeMinimalLE_byte_append_zero]; rfl
          have hVal : decodeMinimalLE (raw.extract (off3 + 1) (off3 + 9) ++ ByteArray.mk #[0x00]) = Int.ofNat nOut := by
            rw [hSlB]; exact decodeMinimalLE_natToFixedLE_8_append_zero nOut hOutLenLt
          have hRawGe : off3 + 9 ≤ raw.size := by
            rw [hRawSplit]; simp only [tailFromOutCnt, ByteArray.size_append, hHdrSz, hOCSz]; omega
          dsimp only; rw [hMk, hOCSz, if_neg (by decide), if_neg (by decide), if_pos (by decide), if_neg (by omega)]
          rw [hVal, if_neg (by simp only [Int.ofNat_eq_natCast]; omega)]
  -- Helper: parse a single `0xfd`-prefixed output at offset `pfx.size`.
  have hFdOut : ∀ (pfx sfx : ByteArray) (o : TxOutput),
      raw = pfx ++ serializeOutput o ++ sfx →
      253 ≤ o.lockingScript.size → o.lockingScript.size < 65536 →
      pfx.size + 11 + o.lockingScript.size ≤ raw.size ∧
      (serializeOutput o).size = 11 + o.lockingScript.size ∧
      decodeMinimalLE (raw.extract (pfx.size + 8) (pfx.size + 9) ++ ByteArray.mk #[0x00]) = 253 ∧
      decodeMinimalLE (raw.extract (pfx.size + 9) (pfx.size + 11) ++ ByteArray.mk #[0x00]) = Int.ofNat o.lockingScript.size ∧
      raw.extract (pfx.size + 11) (pfx.size + 11 + o.lockingScript.size) = o.lockingScript := by
    intro pfx sfx o hRawO hGe hLt
    let satB := encodeUInt64LE o.satoshis
    let lenB := ByteArray.mk #[UInt8.ofNat (o.lockingScript.size % 256), UInt8.ofNat ((o.lockingScript.size / 256) % 256)]
    have hSatSz : satB.size = 8 := rfl
    have hLenSz : lenB.size = 2 := rfl
    have hFdSz : (ByteArray.mk #[0xfd]).size = 1 := rfl
    have hVar : encodeVarInt o.lockingScript.size = ByteArray.mk #[0xfd] ++ lenB := by
      unfold encodeVarInt; rw [if_neg (by omega), if_pos (by omega)]
      have hb0 : (o.lockingScript.size &&& 0xff).toUInt8 = UInt8.ofNat (o.lockingScript.size % 256) := by
        have := nat_shift_and_ff_toUInt8 o.lockingScript.size 0; simpa using this
      have hb1 := nat_shift_and_ff_toUInt8 o.lockingScript.size 8
      change ByteArray.mk [0xfd, (o.lockingScript.size &&& 0xff).toUInt8,
        ((o.lockingScript.size >>> 8) &&& 0xff).toUInt8].toArray = _
      rw [hb0, hb1, byteArray_mk_cons]
    have hSerO : serializeOutput o = satB ++ ByteArray.mk #[0xfd] ++ lenB ++ o.lockingScript := by
      unfold serializeOutput; rw [hVar]; simp only [satB, ByteArray.append_assoc]
    have hSerOSz : (serializeOutput o).size = 11 + o.lockingScript.size := by
      rw [hSerO]; simp only [ByteArray.size_append, hSatSz, hFdSz, hLenSz]
    have hRawExp : raw = pfx ++ satB ++ ByteArray.mk #[0xfd] ++ lenB ++ o.lockingScript ++ sfx := by
      rw [hRawO, hSerO]; simp only [ByteArray.append_assoc]
    have hSzGe : pfx.size + 11 + o.lockingScript.size ≤ raw.size := by
      rw [hRawExp]; simp only [ByteArray.size_append, hSatSz, hFdSz, hLenSz]; omega
    have hMkS : raw.extract (pfx.size + 8) (pfx.size + 9) = ByteArray.mk #[0xfd] := by
      have hR : raw = (pfx ++ satB) ++ ByteArray.mk #[0xfd] ++ (lenB ++ o.lockingScript ++ sfx) := by
        rw [hRawExp]; simp only [ByteArray.append_assoc]
      have hA : pfx.size + 8 = (pfx ++ satB).size := by rw [ByteArray.size_append, hSatSz]
      have hB : pfx.size + 9 = (pfx ++ satB).size + (ByteArray.mk #[0xfd]).size := by
        rw [ByteArray.size_append, hSatSz]; rfl
      rw [hR, hA, hB]; exact byteArray_extract_mid_mt _ _ _
    have hLenS : raw.extract (pfx.size + 9) (pfx.size + 11) = lenB := by
      have hR : raw = (pfx ++ satB ++ ByteArray.mk #[0xfd]) ++ lenB ++ (o.lockingScript ++ sfx) := by
        rw [hRawExp]; simp only [ByteArray.append_assoc]
      have hA : pfx.size + 9 = (pfx ++ satB ++ ByteArray.mk #[0xfd]).size := by
        simp only [ByteArray.size_append, hSatSz]; rfl
      have hB : pfx.size + 11 = (pfx ++ satB ++ ByteArray.mk #[0xfd]).size + lenB.size := by
        simp only [ByteArray.size_append, hSatSz]; rfl
      rw [hR, hA, hB]; exact byteArray_extract_mid_mt _ _ _
    have hScrS : raw.extract (pfx.size + 11) (pfx.size + 11 + o.lockingScript.size) = o.lockingScript := by
      have hA : pfx.size + 11 = (pfx ++ satB ++ ByteArray.mk #[0xfd] ++ lenB).size := by
        simp only [ByteArray.size_append, hSatSz]; rfl
      rw [hRawExp, hA]; exact byteArray_extract_mid_mt _ _ _
    refine ⟨hSzGe, hSerOSz, ?_, ?_, hScrS⟩
    · rw [hMkS, decodeMinimalLE_byte_append_zero]; rfl
    · rw [hLenS]; exact decodeMinimalLE_natToFixedLE_2_append_zero o.lockingScript.size hLt
  -- Step 3: Resolve target output offset for `vout = 0` vs `vout = 1`
  let offOut0 := off3 + outCntBytes.size
  let pfxOut0 := hdr ++ insBytes ++ outCntBytes
  have hPfxOut0Sz : pfxOut0.size = offOut0 := by simp only [pfxOut0, ByteArray.size_append, hHdrSz, offOut0, off3]
  have hOCPos : 1 ≤ outCntBytes.size := by
    unfold outCntBytes encodeVarInt
    split
    · change 1 ≤ 1; omega
    · split
      · change 1 ≤ 3; omega
      · split
        · change 1 ≤ 5; omega
        · change 1 ≤ 9; omega
  have hOffTarget :
      ∃ offOut : Nat,
        (if vout == 1 then
          if offOut0 + 9 > raw.size then none
          else
            let rMarker := decodeMinimalLE (raw.extract (offOut0 + 8) (offOut0 + 9) ++ ByteArray.mk #[0x00])
            if rMarker != 253 then none
            else if offOut0 + 11 > raw.size then none
            else
              let rLenI := decodeMinimalLE (raw.extract (offOut0 + 9) (offOut0 + 11) ++ ByteArray.mk #[0x00])
              if rLenI < 0 then none
              else some (offOut0 + 11 + rLenI.toNat)
        else some offOut0) = some offOut ∧
        offOut + 11 + targetOut.lockingScript.size ≤ raw.size ∧
        253 ≤ targetOut.lockingScript.size ∧
        decodeMinimalLE (raw.extract (offOut + 8) (offOut + 9) ++ ByteArray.mk #[0x00]) = 253 ∧
        decodeMinimalLE (raw.extract (offOut + 9) (offOut + 11) ++ ByteArray.mk #[0x00]) = Int.ofNat targetOut.lockingScript.size ∧
        raw.extract (offOut + 11) (offOut + 11 + targetOut.lockingScript.size) = targetOut.lockingScript := by
    rcases (by omega : vout = 0 ∨ vout = 1) with rfl | rfl
    · match hOuts : parentTx.outputs with
      | [] => rw [hOuts] at hOutTgt; simp at hOutTgt
      | o0 :: rest =>
          rw [hOuts] at hOutTgt; simp at hOutTgt; subst hOutTgt
          have ⟨hGe, hLt⟩ := hScrsWF o0 (by rw [hOuts]; simp)
          have hRawO0 : raw = pfxOut0 ++ serializeOutput o0 ++ (serializeOutputs rest ++ ltBytes) := by
            rw [hRawSplit]; simp only [pfxOut0, tailFromOutCnt, outsBytes, hOuts, serializeOutputs, ByteArray.append_assoc]
          obtain ⟨hSzGe, _, hMk, hLen, hScr⟩ := hFdOut pfxOut0 (serializeOutputs rest ++ ltBytes) o0 hRawO0 hGe hLt
          rw [hPfxOut0Sz] at hSzGe hMk hLen hScr
          exact ⟨offOut0, rfl, hSzGe, hGe, hMk, hLen, hScr⟩
    · match hOuts : parentTx.outputs with
      | [] => rw [hOuts] at hOutTgt; simp at hOutTgt
      | [_] => rw [hOuts] at hOutTgt; simp at hOutTgt
      | o0 :: o1 :: rest =>
          rw [hOuts] at hOutTgt; simp at hOutTgt; subst hOutTgt
          have ⟨hGe0, hLt0⟩ := hScrsWF o0 (by rw [hOuts]; simp)
          have ⟨hGe1, hLt1⟩ := hScrsWF o1 (by rw [hOuts]; simp)
          have hRawO0 : raw = pfxOut0 ++ serializeOutput o0 ++ (serializeOutput o1 ++ serializeOutputs rest ++ ltBytes) := by
            rw [hRawSplit]; simp only [pfxOut0, tailFromOutCnt, outsBytes, hOuts, serializeOutputs, ByteArray.append_assoc]
          obtain ⟨hSzGe0, hO0Sz, hMk0, hLen0, _⟩ :=
            hFdOut pfxOut0 (serializeOutput o1 ++ serializeOutputs rest ++ ltBytes) o0 hRawO0 hGe0 hLt0
          rw [hPfxOut0Sz] at hSzGe0 hMk0 hLen0
          let pfxOut1 := pfxOut0 ++ serializeOutput o0
          have hPfxOut1Sz : pfxOut1.size = offOut0 + 11 + o0.lockingScript.size := by
            simp only [pfxOut1, ByteArray.size_append, hPfxOut0Sz, hO0Sz]; omega
          have hRawO1 : raw = pfxOut1 ++ serializeOutput o1 ++ (serializeOutputs rest ++ ltBytes) := by
            rw [hRawO0]; simp only [pfxOut1, ByteArray.append_assoc]
          obtain ⟨hSzGe1, _, hMk1, hLen1, hScr1⟩ :=
            hFdOut pfxOut1 (serializeOutputs rest ++ ltBytes) o1 hRawO1 hGe1 hLt1
          rw [hPfxOut1Sz] at hSzGe1 hMk1 hLen1 hScr1
          refine ⟨offOut0 + 11 + o0.lockingScript.size, ?_, hSzGe1, hGe1, hMk1, hLen1, hScr1⟩
          simp only [beq_self_eq_true, ↓reduceIte,
            show ¬ (offOut0 + 9 > raw.size) by omega,
            hMk0, show ((253 : Int) != 253) = false by decide, Bool.false_eq_true,
            show ¬ (offOut0 + 11 > raw.size) by omega,
            hLen0, show ¬ (Int.ofNat o0.lockingScript.size < 0) by simp only [Int.ofNat_eq_natCast]; omega]
          rfl
  obtain ⟨offOut, hOffTgt, hRawSizeGe, hTgtGe, hMk253, hLenVal, hScrSlice⟩ := hOffTarget
  -- Assemble `parseCompanionParentTxOutput raw vout = some targetOut.lockingScript`
  change parseCompanionParentTxOutput raw vout = some targetOut.lockingScript
  unfold parseCompanionParentTxOutput
  rw [if_neg (by omega : ¬ (vout > 1))]
  rw [if_neg (by omega : ¬ (5 > raw.size))]
  dsimp only
  rw [hInCntVal]
  have hICF : (decide (Int.ofNat parentTx.inputs.length < 1) || decide (Int.ofNat parentTx.inputs.length > 3)) = false := by
    simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not, Int.ofNat_eq_natCast]; omega
  rw [hICF]; simp only [Bool.false_eq_true, ↓reduceIte]
  have hToNatIn : (Int.ofNat parentTx.inputs.length).toNat = parentTx.inputs.length := rfl
  rw [hToNatIn, hSk0]; dsimp only
  rw [hSk1]; dsimp only
  rw [hSk2]; dsimp only
  have hOff3Le : off3 + 1 ≤ raw.size := by
    rw [hRawSplit]; simp only [tailFromOutCnt, ByteArray.size_append, hHdrSz]; omega
  rw [if_neg (by omega : ¬ (off3 + 1 > raw.size))]
  rw [hOutMarkerPair]; dsimp only
  rw [if_neg (by simp only [Int.ofNat_eq_natCast]; omega : ¬ (Int.ofNat nOut ≤ (vout : Int)))]
  rw [hOffTgt]; dsimp only
  rw [if_neg (by omega : ¬ (offOut + 9 > raw.size))]
  rw [hMk253]
  have hMkF : ((253 : Int) != 253) = false := by decide
  rw [hMkF]; simp only [Bool.false_eq_true, ↓reduceIte]
  rw [if_neg (by omega : ¬ (offOut + 11 > raw.size))]
  rw [hLenVal]
  rw [if_neg (by simp only [Int.ofNat_eq_natCast]; omega : ¬ (Int.ofNat targetOut.lockingScript.size < 0))]
  have hToNatScr : (Int.ofNat targetOut.lockingScript.size).toNat = targetOut.lockingScript.size := rfl
  rw [hToNatScr]
  rw [if_neg (by omega : ¬ (raw.size < offOut + 11 + targetOut.lockingScript.size))]
  rw [if_neg (by omega : ¬ (targetOut.lockingScript.size ≤ 49))]
  rw [hScrSlice]

/-- **Wave 69 + Wave 103 Output-0 Walker Inversion Corollary (`parseCompanionParentTxOutput0_serializeSpendingTx`):**
Now supports `scriptSig.size < 65536` (`0xfd` multi-byte varints) for companion output 0! -/
theorem parseCompanionParentTxOutput0_serializeSpendingTx
    (parentTx : SpendingTx) (out0 : TxOutput) (restOuts : List TxOutput)
    (hInGe1 : 1 ≤ parentTx.inputs.length) (hInLe3 : parentTx.inputs.length ≤ 3)
    (hInWF : ∀ inp ∈ parentTx.inputs, inp.prevTxid.size = 32 ∧ inp.scriptSig.size < 65536)
    (hOuts : parentTx.outputs = out0 :: restOuts)
    (hOutLenLt : parentTx.outputs.length < 2 ^ 64)
    (hScrGe : 253 ≤ out0.lockingScript.size) (hScrLt : out0.lockingScript.size < 65536) :
    parseCompanionParentTxOutput0 (serializeSpendingTx parentTx) = some out0.lockingScript :=
  parseCompanionParentTxOutput_serializeSpendingTx parentTx 0 out0 (by omega)
    hInGe1 hInLe3 hInWF (by rw [hOuts]; rfl) hOutLenLt
    (fun o ho => by rw [hOuts] at ho; simp at ho; subst ho; exact ⟨hScrGe, hScrLt⟩)

/-- **Wave 103 Output-1 Walker Inversion Corollary (`parseCompanionParentTxOutput1_serializeSpendingTx`):**
Recovers `out1.lockingScript` from a 2-output split-transfer companion parent transaction
(`vout = 1`, `scriptSig.size < 65536`)! -/
theorem parseCompanionParentTxOutput1_serializeSpendingTx
    (parentTx : SpendingTx) (out0 out1 : TxOutput) (restOuts : List TxOutput)
    (hInGe1 : 1 ≤ parentTx.inputs.length) (hInLe3 : parentTx.inputs.length ≤ 3)
    (hInWF : ∀ inp ∈ parentTx.inputs, inp.prevTxid.size = 32 ∧ inp.scriptSig.size < 65536)
    (hOuts : parentTx.outputs = out0 :: out1 :: restOuts)
    (hOutLenLt : parentTx.outputs.length < 2 ^ 64)
    (hScr0Ge : 253 ≤ out0.lockingScript.size) (hScr0Lt : out0.lockingScript.size < 65536)
    (hScr1Ge : 253 ≤ out1.lockingScript.size) (hScr1Lt : out1.lockingScript.size < 65536) :
    parseCompanionParentTxOutput (serializeSpendingTx parentTx) 1 = some out1.lockingScript :=
  parseCompanionParentTxOutput_serializeSpendingTx parentTx 1 out1 (by omega)
    hInGe1 hInLe3 hInWF (by rw [hOuts]; rfl) hOutLenLt
    (fun o ho => by
      rw [hOuts] at ho; simp at ho
      rcases ho with rfl | rfl
      · exact ⟨hScr0Ge, hScr0Lt⟩
      · exact ⟨hScr1Ge, hScr1Lt⟩)

private theorem ftSer_unpack (tokenId owner2 stBytes2 : ByteArray) (bal2 mrg2 : Int)
    (hSer2 : ANF.Eval.serializeAddOutputValsChecked [.vBytes owner2, .vBigint bal2, .vBigint mrg2]
      ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) ByteArray.empty = .ok stBytes2) :
    owner2.size = 33 ∧
    ∃ b1 b2 : ByteArray,
      num2binEncode? bal2 8 = some b1 ∧
      num2binEncode? mrg2 8 = some b2 ∧
      stBytes2 = owner2 ++ b1 ++ b2 := by
  have hFilt : ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) =
      [{ name := "owner", type := .pubKey, readonly := false },
       { name := "balance", type := .bigint, readonly := false },
       { name := "mergeBalance", type := .bigint, readonly := false }] := rfl
  rw [hFilt] at hSer2
  simp only [ANF.Eval.serializeAddOutputValsChecked, Bind.bind, Except.bind,
    ANF.Eval.serializeStateFieldChecked, ANF.Eval.statePropNeedsWidthCheck, ANF.Eval.statePropIsNumeric,
    ANF.Eval.statePropFixedSize, ANF.Eval.valueAsBytesNum?, ANF.Eval.valueAsNum?, ↓reduceIte] at hSer2
  split at hSer2
  · cases hSer2
  · rename_i h33
    split at h33
    · cases h33
    · rename_i hSz33
      have hVEq := Except.ok.inj h33
      subst hVEq
      cases hB1 : num2binEncode? bal2 8 with
      | none => rw [hB1] at hSer2; cases hSer2
      | some b1 =>
          rw [hB1] at hSer2
          cases hB2 : num2binEncode? mrg2 8 with
          | none => rw [hB2] at hSer2; cases hSer2
          | some b2 =>
              rw [hB2] at hSer2
              have hStEq := Except.ok.inj hSer2
              refine ⟨Classical.not_not.mp hSz33, b1, b2, rfl, rfl, ?_⟩
              have hE : ByteArray.empty ++ owner2 = owner2 := by
                cases owner2 with | mk d =>
                have hL : (ByteArray.empty ++ ByteArray.mk d).data.toList = d.toList := by
                  have hApp := RunarVerification.Script.Parse.ByteArray.toList_append ByteArray.empty (ByteArray.mk d)
                  rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
                      RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
                      RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList] at hApp
                  have hEmp : ByteArray.empty.data.toList = [] := rfl
                  rw [hEmp, List.nil_append] at hApp; exact hApp
                exact congrArg ByteArray.mk (Array.ext' hL)
              rw [← hStEq, hE]

private theorem ftState_size_and_roundtrip_mt (tokenId owner stBytes : ByteArray) (bal mrg : Int)
    (hSer : ANF.Eval.serializeAddOutputValsChecked [.vBytes owner, .vBigint bal, .vBigint mrg]
      ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) ByteArray.empty = .ok stBytes) :
    stBytes.size = 49 ∧
    ANF.Eval.splitFixedStateFields
      ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) stBytes =
      .ok [("owner", .vBytes owner), ("balance", .vBigint bal), ("mergeBalance", .vBigint mrg)] := by
  obtain ⟨hOw33, b1, b2, hB1, hB2, hStEq⟩ := ftSer_unpack tokenId owner stBytes bal mrg hSer
  have hS1 : b1.size = 8 := (StatefulOutputCapstones.decodeMinimalLE_num2binEncode? bal 8 b1 hB1).1
  have hS2 : b2.size = 8 := (StatefulOutputCapstones.decodeMinimalLE_num2binEncode? mrg 8 b2 hB2).1
  have hSz : stBytes.size = 49 := by
    rw [hStEq]; simp only [ByteArray.size_append, hOw33, hS1, hS2]
  have hDec : ANF.Eval.splitFixedStateFields
      ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) stBytes =
      .ok [("owner", .vBytes owner), ("balance", .vBigint bal), ("mergeBalance", .vBigint mrg)] := by
    have hM : ∀ i (hi : i < ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)).length),
        FixedStateFieldMatch (((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly))[i]'hi)
          ([Value.vBytes owner, Value.vBigint bal, Value.vBigint mrg][i]'(by simpa [shippedFungibleTokenContract] using hi)) := by
      intro i hi; rcases i with _ | (_ | (_ | k))
      · exact Or.inl ⟨rfl, owner, rfl⟩
      · exact Or.inr ⟨rfl, rfl, bal, rfl⟩
      · exact Or.inr ⟨rfl, rfl, mrg, rfl⟩
      · simp [shippedFungibleTokenContract] at hi; omega
    simpa [shippedFungibleTokenContract] using
      splitFixedStateFields_roundtrip_serializeAddOutputValsChecked
        ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly))
        [.vBytes owner, .vBigint bal, .vBigint mrg] stBytes rfl hM hSer
  exact ⟨hSz, hDec⟩

/-- **Wave 69 + Wave 103 Companion Balance Derivation Theorem (`companionParentOutput_derives_otherBalance`):**
Combines `CompanionParentOutputSpec` (proved from shipped `FungibleToken.merge`'s F-0229 `0xfd`
multi-byte varint & `vout ∈ {0, 1}` raw-tx walker) with `Hash256CollisionFreeAt otherParentTx
(serializeSpendingTx parentTx)` and `parseCompanionParentTxOutput_serializeSpendingTx` to
**derive** `otherBalance = bal2 + mrg2` directly from `parentTx.outputs[vout]` (`vout ∈ {0, 1}`,
`scriptSig.size < 65536`) — zero hardcoded balance assumption! -/
theorem companionParentOutput_derives_otherBalance
    (tokenId codePart pre otherParentTx owner2 stBytes2 : ByteArray)
    (vout : Nat) (otherBalance bal2 mrg2 : Int)
    (parentTx : SpendingTx) (targetOut : TxOutput)
    (hVoutLe1 : vout ≤ 1)
    (hCompSpec : CompanionParentOutputSpec pre otherParentTx vout otherBalance)
    (hHash : Crypto.hash256 otherParentTx = txidOf parentTx)
    (hCF : Hash256CollisionFreeAt otherParentTx (serializeSpendingTx parentTx))
    (hInGe1 : 1 ≤ parentTx.inputs.length) (hInLe3 : parentTx.inputs.length ≤ 3)
    (hInWF : ∀ inp ∈ parentTx.inputs, inp.prevTxid.size = 32 ∧ inp.scriptSig.size < 65536)
    (hOutTgt : parentTx.outputs[vout]? = some targetOut)
    (hOutLenLt : parentTx.outputs.length < 2 ^ 64)
    (hScrsWF : ∀ o ∈ parentTx.outputs.take (vout + 1), 253 ≤ o.lockingScript.size ∧ o.lockingScript.size < 65536)
    (hOutScr : targetOut.lockingScript = codePart ++ ByteArray.mk #[0x6a] ++ stBytes2)
    (hSer2 : ANF.Eval.serializeAddOutputValsChecked [.vBytes owner2, .vBigint bal2, .vBigint mrg2]
      ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) ByteArray.empty = .ok stBytes2)
    (hBal0 : 0 ≤ bal2) (hBalLt : bal2 < (2 ^ 63 : Nat))
    (hMrg0 : 0 ≤ mrg2) (hMrgLt : mrg2 < (2 ^ 63 : Nat)) :
    otherBalance = bal2 + mrg2 := by
  have hTxEq : otherParentTx = serializeSpendingTx parentTx := hCF hHash
  obtain ⟨compScr, hParse, _, _, _, _, _, _, hSumEq⟩ := hCompSpec
  rw [hTxEq, parseCompanionParentTxOutput_serializeSpendingTx parentTx vout targetOut
    hVoutLe1 hInGe1 hInLe3 hInWF hOutTgt hOutLenLt hScrsWF] at hParse
  have hCsEq : targetOut.lockingScript = compScr := Option.some.inj hParse
  subst hCsEq
  obtain ⟨_, b1, b2, hB1, hB2, hStEq'⟩ := ftSer_unpack tokenId owner2 stBytes2 bal2 mrg2 hSer2
  have hB1Sz : b1.size = 8 := (StatefulOutputCapstones.decodeMinimalLE_num2binEncode? bal2 8 b1 hB1).1
  have hB2Sz : b2.size = 8 := (StatefulOutputCapstones.decodeMinimalLE_num2binEncode? mrg2 8 b2 hB2).1
  let pfx := codePart ++ ByteArray.mk #[0x6a] ++ owner2
  have hScrDecomp : targetOut.lockingScript = pfx ++ b1 ++ b2 := by
    rw [hOutScr, hStEq']; simp only [pfx, ByteArray.append_assoc]
  have hScrSz : targetOut.lockingScript.size = pfx.size + 16 := by
    rw [hScrDecomp]; simp only [ByteArray.size_append, hB1Sz, hB2Sz]
  have hEx1 : targetOut.lockingScript.extract (targetOut.lockingScript.size - 16) (targetOut.lockingScript.size - 8) = b1 := by
    rw [hScrDecomp]
    have hA : (pfx ++ b1 ++ b2).size - 16 = pfx.size := by rw [← hScrDecomp, hScrSz]; omega
    have hB : (pfx ++ b1 ++ b2).size - 8 = pfx.size + b1.size := by rw [← hScrDecomp, hScrSz, hB1Sz]; omega
    rw [hA, hB]; exact byteArray_extract_mid_mt pfx b1 b2
  have hEx2 : targetOut.lockingScript.extract (targetOut.lockingScript.size - 8) targetOut.lockingScript.size = b2 := by
    have hR : targetOut.lockingScript = (pfx ++ b1) ++ b2 ++ ByteArray.empty := by
      rw [hScrDecomp, byteArray_append_empty_mt]
    have hPfxB1Sz : (pfx ++ b1).size = pfx.size + 8 := by rw [ByteArray.size_append, hB1Sz]
    rw [hR]
    have hA : ((pfx ++ b1) ++ b2 ++ ByteArray.empty).size - 8 = (pfx ++ b1).size := by
      rw [← hR, hScrSz, hPfxB1Sz]; omega
    have hB : ((pfx ++ b1) ++ b2 ++ ByteArray.empty).size = (pfx ++ b1).size + b2.size := by
      rw [← hR, hScrSz, hPfxB1Sz, hB2Sz]
    rw [hA, hB]; exact byteArray_extract_mid_mt (pfx ++ b1) b2 ByteArray.empty
  rw [hEx1, hEx2] at hSumEq
  rw [decodeMinimalLE_num2bin8_append_zero bal2 hBal0 hBalLt b1 hB1,
      decodeMinimalLE_num2bin8_append_zero mrg2 hMrg0 hMrgLt b2 hB2] at hSumEq
  exact hSumEq.symm

/-- Output-0 specialization of `companionParentOutput_derives_otherBalance` (now with
`inp.scriptSig.size < 65536`!). -/
theorem companionParent_derives_otherBalance
    (tokenId codePart pre otherParentTx owner2 stBytes2 : ByteArray)
    (otherBalance bal2 mrg2 : Int)
    (parentTx : SpendingTx) (out0 : TxOutput) (restOuts : List TxOutput)
    (hCompSpec : CompanionParentOutput0Spec pre otherParentTx otherBalance)
    (hHash : Crypto.hash256 otherParentTx = txidOf parentTx)
    (hCF : Hash256CollisionFreeAt otherParentTx (serializeSpendingTx parentTx))
    (hInGe1 : 1 ≤ parentTx.inputs.length) (hInLe3 : parentTx.inputs.length ≤ 3)
    (hInWF : ∀ inp ∈ parentTx.inputs, inp.prevTxid.size = 32 ∧ inp.scriptSig.size < 65536)
    (hOuts : parentTx.outputs = out0 :: restOuts)
    (hOutLenLt : parentTx.outputs.length < 2 ^ 64)
    (hScrGe : 253 ≤ out0.lockingScript.size) (hScrLt : out0.lockingScript.size < 65536)
    (hOutScr : out0.lockingScript = codePart ++ ByteArray.mk #[0x6a] ++ stBytes2)
    (hSer2 : ANF.Eval.serializeAddOutputValsChecked [.vBytes owner2, .vBigint bal2, .vBigint mrg2]
      ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) ByteArray.empty = .ok stBytes2)
    (hBal0 : 0 ≤ bal2) (hBalLt : bal2 < (2 ^ 63 : Nat))
    (hMrg0 : 0 ≤ mrg2) (hMrgLt : mrg2 < (2 ^ 63 : Nat)) :
    otherBalance = bal2 + mrg2 :=
  companionParentOutput_derives_otherBalance tokenId codePart pre otherParentTx owner2 stBytes2 0
    otherBalance bal2 mrg2 parentTx out0 (by omega) hCompSpec hHash hCF hInGe1 hInLe3 hInWF
    (by rw [hOuts]; rfl) hOutLenLt
    (fun o ho => by rw [hOuts] at ho; simp at ho; subst ho; exact ⟨hScrGe, hScrLt⟩)
    hOutScr hSer2 hBal0 hBalLt hMrg0 hMrgLt

/-! ## Part 1: Outpoint-Linked `FungibleToken` Multi-UTXO Pool Supply Conservation -/

/-- A live `FungibleToken` UTXO on-chain, identified by its unique `Outpoint` `(txid, vout)` and
carrying `(owner, balance, mergeBalance, satoshis)`. -/
structure FtUtxo where
  outpoint : Outpoint
  owner : ByteArray
  balance : Int
  mergeBalance : Int
  satoshis : Int
  deriving DecidableEq

/-- Effective token value held by a single `FungibleToken` UTXO (`balance + mergeBalance`). -/
def FtUtxo.total (u : FtUtxo) : Int :=
  u.balance + u.mergeBalance

/-- Total circulating token supply across an arbitrary list of live `FungibleToken` UTXOs. -/
def poolTotalSupply : List FtUtxo → Int
  | [] => 0
  | u :: rest => u.total + poolTotalSupply rest

/-- Non-negative balance invariant across every UTXO in a pool. -/
def PoolAllNonNeg (pool : List FtUtxo) : Prop :=
  ∀ u ∈ pool, 0 ≤ u.balance ∧ 0 ≤ u.mergeBalance

theorem poolTotalSupply_append (a b : List FtUtxo) :
    poolTotalSupply (a ++ b) = poolTotalSupply a + poolTotalSupply b := by
  induction a with
  | nil => simp [poolTotalSupply]
  | cons u rest ih =>
      simp only [List.cons_append, poolTotalSupply, ih]
      omega

theorem poolTotalSupply_singleton (u : FtUtxo) :
    poolTotalSupply [u] = u.total := by
  simp [poolTotalSupply]

/-- **Wave 69 Outpoint-Linked `FtPoolStep`:**
Every pool transition is backed by a concrete `SpendingTx`, its input outpoints, its `txidOf tx`
output outpoints, its exact `tx.outputs` bytes/decoded state, and the compiled shipped-contract
security specifications:
- `send`: spends `u.outpoint` via `tx.inputs[inputIdx]`, creates `{ outpoint := ⟨txidOf tx, 0⟩, ... }` matching `tx.outputs[0]`.
- `transferFull`: spends `u.outpoint`, creates 1 UTXO at `⟨txidOf tx, 0⟩` matching `tx.outputs[0]`.
- `transferSplit`: spends `u.outpoint`, creates 2 UTXOs at `⟨txidOf tx, 0⟩` and `⟨txidOf tx, 1⟩` matching `tx.outputs[0..1]`.
- `merge`: spends two distinct outpoints `u1.outpoint ≠ u2.outpoint` via `tx.inputs = [i0, i1]` (in either order),
  links `u2.outpoint.txid = txidOf parentTx2`, and **derives** both `otherBalance = u2.total` AND
  `(slot1, slot2)` conservation directly from `ShippedFtMergeSpec` + `tx.outputs[0]` (ZERO bare `hSlots`!). -/
inductive FtPoolStep (tokenId codePart : ByteArray) : List FtUtxo → List FtUtxo → Prop where
  | send
      (pL pR : List FtUtxo) (u : FtUtxo)
      (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray) (inp : TxInput) (ctx : TxContext)
      (sig to changePkh stOut : ByteArray) (outputSatoshis changeAmount : Int)
      (hInp : tx.inputs[inputIdx]? = some inp)
      (hOutp : inp.outpoint = u.outpoint)
      (hTxid : inp.prevTxid.size = 32)
      (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx)
      (hSpec : ShippedFtSendSpec (shippedFungibleTokenContract tokenId).properties
        codePart (TxContext.buildPreimage ctx) sig to changePkh outputSatoshis changeAmount
        (encodeTxAuthKey tx inputIdx scriptCode 0x41))
      (hMatchIn : deserializeStateChecked (shippedFungibleTokenContract tokenId).properties true codePart
        (TxContext.buildPreimage ctx) =
        .ok [("owner", .vBytes u.owner), ("balance", .vBigint u.balance), ("mergeBalance", .vBigint u.mergeBalance)])
      (hOut0 : tx.outputs[0]? = some {
        satoshis := UInt64.ofNat outputSatoshis.toNat
        lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stOut })
      (hOutDec : ANF.Eval.splitFixedStateFields
        ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) stOut =
        .ok [("owner", .vBytes to), ("balance", .vBigint (u.balance + u.mergeBalance)), ("mergeBalance", .vBigint 0)]) :
      FtPoolStep tokenId codePart
        (pL ++ [u] ++ pR)
        (pL ++ [{ outpoint := { txid := txidOf tx, vout := 0 }, owner := to,
                  balance := u.balance + u.mergeBalance, mergeBalance := 0, satoshis := outputSatoshis }] ++ pR)
  | transferFull
      (pL pR : List FtUtxo) (u : FtUtxo)
      (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray) (inp : TxInput) (ctx : TxContext)
      (sig to changePkh stOut : ByteArray) (amount outputSatoshis changeAmount : Int)
      (hInp : tx.inputs[inputIdx]? = some inp)
      (hOutp : inp.outpoint = u.outpoint)
      (hTxid : inp.prevTxid.size = 32)
      (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx)
      (hSpec : ShippedFtTransferSpec (shippedFungibleTokenContract tokenId).properties
        codePart (TxContext.buildPreimage ctx) sig to changePkh amount outputSatoshis changeAmount
        (encodeTxAuthKey tx inputIdx scriptCode 0x41))
      (hMatchIn : deserializeStateChecked (shippedFungibleTokenContract tokenId).properties true codePart
        (TxContext.buildPreimage ctx) =
        .ok [("owner", .vBytes u.owner), ("balance", .vBigint u.balance), ("mergeBalance", .vBigint u.mergeBalance)])
      (hFull : amount = u.balance + u.mergeBalance)
      (hOut0 : tx.outputs[0]? = some {
        satoshis := UInt64.ofNat outputSatoshis.toNat
        lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stOut })
      (hOutDec : ANF.Eval.splitFixedStateFields
        ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) stOut =
        .ok [("owner", .vBytes to), ("balance", .vBigint amount), ("mergeBalance", .vBigint 0)]) :
      FtPoolStep tokenId codePart
        (pL ++ [u] ++ pR)
        (pL ++ [{ outpoint := { txid := txidOf tx, vout := 0 }, owner := to,
                  balance := amount, mergeBalance := 0, satoshis := outputSatoshis }] ++ pR)
  | transferSplit
      (pL pR : List FtUtxo) (u : FtUtxo)
      (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray) (inp : TxInput) (ctx : TxContext)
      (sig to changePkh stRecip stRem : ByteArray) (amount outputSatoshis changeAmount : Int)
      (hInp : tx.inputs[inputIdx]? = some inp)
      (hOutp : inp.outpoint = u.outpoint)
      (hTxid : inp.prevTxid.size = 32)
      (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx)
      (hSpec : ShippedFtTransferSpec (shippedFungibleTokenContract tokenId).properties
        codePart (TxContext.buildPreimage ctx) sig to changePkh amount outputSatoshis changeAmount
        (encodeTxAuthKey tx inputIdx scriptCode 0x41))
      (hMatchIn : deserializeStateChecked (shippedFungibleTokenContract tokenId).properties true codePart
        (TxContext.buildPreimage ctx) =
        .ok [("owner", .vBytes u.owner), ("balance", .vBigint u.balance), ("mergeBalance", .vBigint u.mergeBalance)])
      (hSplit : amount < u.balance + u.mergeBalance)
      (hOut0 : tx.outputs[0]? = some {
        satoshis := UInt64.ofNat outputSatoshis.toNat
        lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stRecip })
      (hOut1 : tx.outputs[1]? = some {
        satoshis := UInt64.ofNat outputSatoshis.toNat
        lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stRem })
      (hDec0 : ANF.Eval.splitFixedStateFields
        ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) stRecip =
        .ok [("owner", .vBytes to), ("balance", .vBigint amount), ("mergeBalance", .vBigint 0)])
      (hDec1 : ANF.Eval.splitFixedStateFields
        ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) stRem =
        .ok [("owner", .vBytes u.owner), ("balance", .vBigint (u.balance + u.mergeBalance - amount)), ("mergeBalance", .vBigint 0)]) :
      FtPoolStep tokenId codePart
        (pL ++ [u] ++ pR)
        (pL ++
          [ { outpoint := { txid := txidOf tx, vout := 0 }, owner := to,
              balance := amount, mergeBalance := 0, satoshis := outputSatoshis }
          , { outpoint := { txid := txidOf tx, vout := 1 }, owner := u.owner,
              balance := u.balance + u.mergeBalance - amount, mergeBalance := 0, satoshis := outputSatoshis } ] ++
          pR)
  | merge
      (pL pM pR : List FtUtxo) (u1 u2 : FtUtxo)
      (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray) (i0 i1 inp : TxInput) (ctx : TxContext)
      (sig allPrevouts otherParentTx changePkh stMerged : ByteArray)
      (otherBalance outputSatoshis changeAmount slot1 slot2 : Int)
      (parentTx2 : SpendingTx) (out2 : TxOutput) (st2 : ByteArray)
      (hInputs : tx.inputs = [i0, i1])
      (hInp : tx.inputs[inputIdx]? = some inp)
      (hTx0 : i0.prevTxid.size = 32) (hTx1 : i1.prevTxid.size = 32)
      (hDist : u1.outpoint ≠ u2.outpoint)
      (hLink : (inp = i0 ∧ i0.outpoint = u1.outpoint ∧ i1.outpoint = u2.outpoint) ∨
               (inp = i1 ∧ i0.outpoint = u2.outpoint ∧ i1.outpoint = u1.outpoint))
      (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx)
      (hSpec : ShippedFtMergeSpec (shippedFungibleTokenContract tokenId).properties
        tokenId codePart (TxContext.buildPreimage ctx) sig allPrevouts otherParentTx changePkh
        otherBalance outputSatoshis changeAmount
        (encodeTxAuthKey tx inputIdx scriptCode 0x41))
      (hMatchIn : deserializeStateChecked (shippedFungibleTokenContract tokenId).properties true codePart
        (TxContext.buildPreimage ctx) =
        .ok [("owner", .vBytes u1.owner), ("balance", .vBigint u1.balance), ("mergeBalance", .vBigint u1.mergeBalance)])
      (hPrevCF : Hash256CollisionFreeAt allPrevouts (serializeAllPrevouts tx.inputs))
      -- Wave 103 (F-0229): Companion parent transaction linkage supports BOTH 1-byte AND 3-byte
      -- `0xfd` multi-byte varint scriptSigs (`scriptSig.size < 65536`, covering ~6.8 KB stateful
      -- `send`/`transfer`/`merge` parent spends) AND both `vout = 0` and `vout = 1` (covering
      -- split-transfer remainder UTXOs!), deriving `otherBalance = u2.total` & `u2.outpoint.vout ≤ 1`!
      (hParentTxid : u2.outpoint.txid = txidOf parentTx2)
      (hParentCF : Hash256CollisionFreeAt otherParentTx (serializeSpendingTx parentTx2))
      (hP2InGe1 : 1 ≤ parentTx2.inputs.length) (hP2InLe3 : parentTx2.inputs.length ≤ 3)
      (hP2InWF : ∀ pi ∈ parentTx2.inputs, pi.prevTxid.size = 32 ∧ pi.scriptSig.size < 65536)
      (hP2OutTgt : parentTx2.outputs[u2.outpoint.vout.toNat]? = some out2)
      (hP2OutLenLt : parentTx2.outputs.length < 2 ^ 64)
      (hP2ScrsWF : ∀ o ∈ parentTx2.outputs.take (u2.outpoint.vout.toNat + 1),
        253 ≤ o.lockingScript.size ∧ o.lockingScript.size < 65536)
      (hP2Scr : out2.lockingScript = codePart ++ ByteArray.mk #[0x6a] ++ st2)
      (hP2Ser : ANF.Eval.serializeAddOutputValsChecked [.vBytes u2.owner, .vBigint u2.balance, .vBigint u2.mergeBalance]
        ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) ByteArray.empty = .ok st2)
      (hU2Bal0 : 0 ≤ u2.balance) (hU2BalLt : u2.balance < (2 ^ 63 : Nat))
      (hU2Mrg0 : 0 ≤ u2.mergeBalance) (hU2MrgLt : u2.mergeBalance < (2 ^ 63 : Nat))
      -- Merged output linkage to `tx.outputs[0]` (derives `slot1`, `slot2` directly from `hSpec` — ZERO bare `hSlots`!)
      (hOut0 : tx.outputs[0]? = some {
        satoshis := UInt64.ofNat outputSatoshis.toNat
        lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stMerged })
      (hOutDec : ANF.Eval.splitFixedStateFields
        ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) stMerged =
        .ok [("owner", .vBytes u1.owner), ("balance", .vBigint slot1), ("mergeBalance", .vBigint slot2)])
      (hOutLt : outputSatoshis < (2 ^ 63 : Nat))
      (hChgNonNeg : 0 ≤ changeAmount) (hChgLt : changeAmount < (2 ^ 63 : Nat)) (hPkh20 : changePkh.size = 20)
      (hCodeLt : codePart.size + 50 < 2 ^ 63)
      (hTxOutLt : ∀ o ∈ tx.outputs, o.lockingScript.size < 2 ^ 64)
      (hOutCF : ∀ a, Hash256CollisionFreeAt a (serializeOutputs tx.outputs)) :
      FtPoolStep tokenId codePart
        (pL ++ [u1] ++ pM ++ [u2] ++ pR)
        (pL ++ [{ outpoint := { txid := txidOf tx, vout := 0 }, owner := u1.owner,
                  balance := slot1, mergeBalance := slot2, satoshis := outputSatoshis }] ++ pM ++ pR)

/-- **Wave 69 + Wave 103 Merge Derivation Lemma (`ftMergeSpec_derives_slots_and_otherBalance`):**
From `ShippedFtMergeSpec`, the 2-input `SpendingTx`, companion `parentTx2` (with arbitrary
`scriptSig.size < 65536` and `vout ∈ {0, 1}`), and `tx.outputs[0]` alone, **derives**:
1. `u2.outpoint.vout.toNat ≤ 1`,
2. `otherBalance = u2.balance + u2.mergeBalance`, AND
3. `(slot1 = u1.total ∧ slot2 = u2.total) ∨ (slot1 = u2.total ∧ slot2 = u1.total)`! -/
theorem ftMergeSpec_derives_slots_and_otherBalance
    (tokenId codePart : ByteArray) (u1 u2 : FtUtxo)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray) (i0 i1 inp : TxInput) (ctx : TxContext)
    (sig allPrevouts otherParentTx changePkh stMerged : ByteArray)
    (otherBalance outputSatoshis changeAmount slot1 slot2 : Int)
    (parentTx2 : SpendingTx) (out2 : TxOutput) (st2 : ByteArray)
    (hInputs : tx.inputs = [i0, i1])
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hTx0 : i0.prevTxid.size = 32) (hTx1 : i1.prevTxid.size = 32)
    (hDist : u1.outpoint ≠ u2.outpoint)
    (hLink : (inp = i0 ∧ i0.outpoint = u1.outpoint ∧ i1.outpoint = u2.outpoint) ∨
             (inp = i1 ∧ i0.outpoint = u2.outpoint ∧ i1.outpoint = u1.outpoint))
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx)
    (hSpec : ShippedFtMergeSpec (shippedFungibleTokenContract tokenId).properties
      tokenId codePart (TxContext.buildPreimage ctx) sig allPrevouts otherParentTx changePkh
      otherBalance outputSatoshis changeAmount
      (encodeTxAuthKey tx inputIdx scriptCode 0x41))
    (hMatchIn : deserializeStateChecked (shippedFungibleTokenContract tokenId).properties true codePart
      (TxContext.buildPreimage ctx) =
      .ok [("owner", .vBytes u1.owner), ("balance", .vBigint u1.balance), ("mergeBalance", .vBigint u1.mergeBalance)])
    (hPrevCF : Hash256CollisionFreeAt allPrevouts (serializeAllPrevouts tx.inputs))
    (hParentTxid : u2.outpoint.txid = txidOf parentTx2)
    (hParentCF : Hash256CollisionFreeAt otherParentTx (serializeSpendingTx parentTx2))
    (hP2InGe1 : 1 ≤ parentTx2.inputs.length) (hP2InLe3 : parentTx2.inputs.length ≤ 3)
    (hP2InWF : ∀ pi ∈ parentTx2.inputs, pi.prevTxid.size = 32 ∧ pi.scriptSig.size < 65536)
    (hP2OutTgt : parentTx2.outputs[u2.outpoint.vout.toNat]? = some out2)
    (hP2OutLenLt : parentTx2.outputs.length < 2 ^ 64)
    (hP2ScrsWF : ∀ o ∈ parentTx2.outputs.take (u2.outpoint.vout.toNat + 1),
      253 ≤ o.lockingScript.size ∧ o.lockingScript.size < 65536)
    (hP2Scr : out2.lockingScript = codePart ++ ByteArray.mk #[0x6a] ++ st2)
    (hP2Ser : ANF.Eval.serializeAddOutputValsChecked [.vBytes u2.owner, .vBigint u2.balance, .vBigint u2.mergeBalance]
      ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) ByteArray.empty = .ok st2)
    (hU2Bal0 : 0 ≤ u2.balance) (hU2BalLt : u2.balance < (2 ^ 63 : Nat))
    (hU2Mrg0 : 0 ≤ u2.mergeBalance) (hU2MrgLt : u2.mergeBalance < (2 ^ 63 : Nat))
    (hOut0 : tx.outputs[0]? = some {
      satoshis := UInt64.ofNat outputSatoshis.toNat
      lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stMerged })
    (hOutDec : ANF.Eval.splitFixedStateFields
      ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) stMerged =
      .ok [("owner", .vBytes u1.owner), ("balance", .vBigint slot1), ("mergeBalance", .vBigint slot2)])
    (hOutLt : outputSatoshis < (2 ^ 63 : Nat))
    (hChgNonNeg : 0 ≤ changeAmount) (hChgLt : changeAmount < (2 ^ 63 : Nat)) (hPkh20 : changePkh.size = 20)
    (hCodeLt : codePart.size + 50 < 2 ^ 63)
    (hTxOutLt : ∀ o ∈ tx.outputs, o.lockingScript.size < 2 ^ 64)
    (hOutCF : ∀ a, Hash256CollisionFreeAt a (serializeOutputs tx.outputs)) :
    u2.outpoint.vout.toNat ≤ 1 ∧
    otherBalance = u2.balance + u2.mergeBalance ∧
    ((slot1 = u1.balance + u1.mergeBalance ∧ slot2 = u2.balance + u2.mergeBalance) ∨
     (slot1 = u2.balance + u2.mergeBalance ∧ slot2 = u1.balance + u1.mergeBalance)) := by
  have hInpTxid : inp.prevTxid.size = 32 := by
    rcases hLink with ⟨rfl, _, _⟩ | ⟨rfl, _, _⟩ <;> assumption
  have hU1Tx32 : u1.outpoint.txid.size = 32 := by
    rcases hLink with ⟨_, h0, _⟩ | ⟨_, _, h1⟩
    · rw [← h0]; exact hTx0
    · rw [← h1]; exact hTx1
  have hU2Tx32 : u2.outpoint.txid.size = 32 := by
    rcases hLink with ⟨_, _, h1⟩ | ⟨_, h0, _⟩
    · rw [← h1]; exact hTx1
    · rw [← h0]; exact hTx0
  have hValid := validTxContext_of_spendingTx hash256_size_32_unconditional tx inputIdx scriptCode 0x41 inp ctx hInp hInpTxid hCtx
  have hPrevHash := txContextOfSpendingTx_hashPrevouts_all tx inputIdx scriptCode inp ctx hInp hCtx
  have hExtPrev := extractHashPrevouts_buildPreimage ctx hValid
  have hOutHash := txContextOfSpendingTx_hashOutputs_all tx inputIdx scriptCode inp ctx hInp hCtx
  have hExtOut := extractOutputHash_buildPreimage ctx hValid
  have hExtOp := extractOutpoint_buildPreimage ctx hValid
  have hCtxOp : ctx.outpoint = serializeOutpoint inp := by
    unfold txContextOfSpendingTx at hCtx; rw [hInp] at hCtx
    exact congrArg TxContext.outpoint (Option.some.inj hCtx).symm
  obtain ⟨_, _, _, hSatsGe, _, _, hHP, _, oldOwner, oldBal, oldMerge, spSlot1, spSlot2, stSpec, outSpec, chgBytes,
    hDec, _, _, hVoutLe1, hOtherHash, hCompSpec, hSlotBranch, _, hSerSpec, hCsoSpec, hChgSpec, hHashOut⟩ := hSpec
  -- Match `oldOwner, oldBal, oldMerge` with `u1`
  rw [hMatchIn] at hDec
  simp only [Except.ok.injEq, List.cons.injEq, Prod.mk.injEq, Value.vBytes.injEq,
    Value.vBigint.injEq, and_true, true_and] at hDec
  obtain ⟨hOwEq, hBalEq, hMrgEq⟩ := hDec
  subst hOwEq; subst hBalEq; subst hMrgEq
  -- Recover `allPrevouts = serializeAllPrevouts [i0, i1]`
  rw [hExtPrev, hPrevHash] at hHP
  have hAllEq : allPrevouts = serializeAllPrevouts tx.inputs := hPrevCF hHP
  rw [hAllEq, hInputs] at hVoutLe1 hOtherHash hCompSpec hSlotBranch
  obtain ⟨hEx0, hEx1⟩ := serializeAllPrevouts_extract_pair i0 i1 hTx0 hTx1
  -- Identify `companionOutpoint = serializeOutpointStruct u2.outpoint` in BOTH input orderings!
  have hCompOp : (if (TxContext.buildPreimage ctx).extract 68 104 = (serializeAllPrevouts [i0, i1]).extract 0 36
                  then (serializeAllPrevouts [i0, i1]).extract 36 72
                  else (serializeAllPrevouts [i0, i1]).extract 0 36) = serializeOutpointStruct u2.outpoint := by
    rw [hExtOp, hCtxOp, hEx0, hEx1]
    rcases hLink with ⟨rfl, h0, h1⟩ | ⟨rfl, h0, h1⟩
    · rw [if_pos rfl, serializeOutpoint_eq_struct, h1]
    · have hNe : serializeOutpoint inp ≠ serializeOutpoint i0 := by
        intro hEq
        have hOpEq := serializeOutpoint_inj hTx1 hTx0 hEq
        rw [h1, h0] at hOpEq; exact hDist hOpEq
      rw [if_neg hNe, serializeOutpoint_eq_struct, h0]
  have hCompOpExt := serializeOutpointStruct_extracts u2.outpoint hU2Tx32
  -- 1. Derive `u2.outpoint.vout.toNat ≤ 1`
  have hVoutNatLe1 : u2.outpoint.vout.toNat ≤ 1 := by
    rw [hCompOp, hCompOpExt.2, decodeMinimalLE_encodeUInt32LE_append_zero] at hVoutLe1
    simp only [Int.ofNat_eq_natCast] at hVoutLe1; omega
  -- 2. Derive `otherBalance = u2.balance + u2.mergeBalance` via `companionParentOutput_derives_otherBalance`!
  rw [hCompOp, hCompOpExt.1, hParentTxid] at hOtherHash
  rw [hCompOp, hCompOpExt.2, decodeMinimalLE_encodeUInt32LE_append_zero] at hCompSpec
  have hCompSpec' : CompanionParentOutputSpec (TxContext.buildPreimage ctx) otherParentTx u2.outpoint.vout.toNat otherBalance := hCompSpec
  have hOtherBalEq : otherBalance = u2.balance + u2.mergeBalance :=
    companionParentOutput_derives_otherBalance tokenId codePart (TxContext.buildPreimage ctx) otherParentTx
      u2.owner st2 u2.outpoint.vout.toNat otherBalance u2.balance u2.mergeBalance parentTx2 out2
      hVoutNatLe1 hCompSpec' hOtherHash hParentCF hP2InGe1 hP2InLe3 hP2InWF hP2OutTgt hP2OutLenLt
      hP2ScrsWF hP2Scr hP2Ser hU2Bal0 hU2BalLt hU2Mrg0 hU2MrgLt
  -- 3. Derive `stMerged = stSpec` and therefore `(slot1, slot2) = (spSlot1, spSlot2)` from `tx.outputs[0]`!
  rw [hExtOut, hOutHash] at hHashOut
  have hStSpecSizeAndDec := ftState_size_and_roundtrip_mt tokenId u1.owner stSpec spSlot1 spSlot2 hSerSpec
  have hScrLt : (codePart ++ ByteArray.mk #[0x6a] ++ stSpec).size < 2 ^ 63 := by
    simp only [ByteArray.size_append, hStSpecSizeAndDec.1]; change codePart.size + 1 + 49 < 2 ^ 63; omega
  have hOutEq := computeStateOutputChecked_eq_serializeOutput codePart stSpec outSpec outputSatoshis
    (by omega) hOutLt hScrLt hCsoSpec
  have hBytesEq := hOutCF (outSpec ++ chgBytes) hHashOut
  have hOut0Spec : tx.outputs[0]? = some {
      satoshis := UInt64.ofNat outputSatoshis.toNat
      lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stSpec } := by
    by_cases hPos : changeAmount > 0
    · have hChgOk : buildChangeOutputChecked changePkh changeAmount = .ok chgBytes := by
        rcases hChgSpec with ⟨h0, _⟩ | ⟨_, hOk⟩
        · omega
        · exact hOk
      have hChgEq := buildChangeOutputChecked_eq_serializeOutput changePkh chgBytes changeAmount hPkh20 (by omega) hChgLt hChgOk
      have hSer2 : outSpec ++ chgBytes = serializeOutputs
          [{ satoshis := UInt64.ofNat outputSatoshis.toNat, lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stSpec },
           { satoshis := UInt64.ofNat changeAmount.toNat,
             lockingScript := ByteArray.mk #[0x76, 0xa9, 0x14] ++ changePkh ++ ByteArray.mk #[0x88, 0xac] }] := by
        rw [hOutEq, hChgEq]; simp only [serializeOutputs, byteArray_append_empty_mt]; rfl
      rw [hSer2] at hBytesEq
      have hP2pkhSz : (ByteArray.mk #[0x76, 0xa9, 0x14] ++ changePkh ++ ByteArray.mk #[0x88, 0xac]).size = 25 := by
        simp only [ByteArray.size_append, hPkh20]; rfl
      have hTxOuts := (serializeOutputs_inj _ tx.outputs (fun o ho => by
        simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
        rcases ho with rfl | rfl
        · dsimp only; omega
        · dsimp only; rw [hP2pkhSz]; decide) hTxOutLt hBytesEq).symm
      rw [hTxOuts]; rfl
    · have hChgEmpty : chgBytes = ByteArray.empty := by
        rcases hChgSpec with ⟨_, hE⟩ | ⟨hNe, _⟩
        · exact hE
        · omega
      have hSer1 : outSpec ++ chgBytes = serializeOutputs
          [{ satoshis := UInt64.ofNat outputSatoshis.toNat, lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stSpec }] := by
        rw [hOutEq, hChgEmpty]; simp only [serializeOutputs]
      rw [hSer1] at hBytesEq
      have hTxOuts := (serializeOutputs_inj _ tx.outputs (fun o ho => by
        simp only [List.mem_cons, List.not_mem_nil, or_false] at ho; subst ho; dsimp only; omega) hTxOutLt hBytesEq).symm
      rw [hTxOuts]; rfl
  rw [hOut0] at hOut0Spec
  injection hOut0Spec with hTxOutEq
  have hScrEq : codePart ++ ByteArray.mk #[0x6a] ++ stMerged = codePart ++ ByteArray.mk #[0x6a] ++ stSpec :=
    congrArg TxOutput.lockingScript hTxOutEq
  have hStEq : stMerged = stSpec := (byteArray_append_eq_of_size_eq_mt rfl hScrEq).2
  rw [hStEq, hStSpecSizeAndDec.2] at hOutDec
  simp only [Except.ok.injEq, List.cons.injEq, Prod.mk.injEq,
    Value.vBigint.injEq, and_true, true_and] at hOutDec
  obtain ⟨hS1Eq, hS2Eq⟩ := hOutDec
  subst hS1Eq; subst hS2Eq
  refine ⟨hVoutNatLe1, hOtherBalEq, ?_⟩
  rcases hSlotBranch with ⟨_, h1, h2⟩ | ⟨_, _, h1, h2⟩
  · left; exact ⟨h1, by rw [h2, hOtherBalEq]⟩
  · right; exact ⟨by rw [h1, hOtherBalEq], h2⟩

/-- Every single outpoint-linked compiled `FungibleToken` pool step preserves exact total circulating supply! -/
theorem ftPoolStep_supply_conserved
    {tokenId codePart : ByteArray} {pool1 pool2 : List FtUtxo}
    (hStep : FtPoolStep tokenId codePart pool1 pool2) :
    poolTotalSupply pool2 = poolTotalSupply pool1 := by
  cases hStep with
  | send pL pR u _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ =>
      simp only [poolTotalSupply_append, poolTotalSupply_singleton, FtUtxo.total]
      omega
  | transferFull pL pR u _ _ _ _ _ _ _ _ _ amount _ _ _ _ _ _ _ _ hFull _ _ =>
      simp only [poolTotalSupply_append, poolTotalSupply_singleton, FtUtxo.total]
      omega
  | transferSplit pL pR u _ _ _ _ _ _ _ _ _ _ amount _ _ _ _ _ _ _ _ _ _ _ _ _ =>
      simp only [poolTotalSupply_append, poolTotalSupply, FtUtxo.total]
      omega
  | merge pL pM pR u1 u2 tx inputIdx scriptCode i0 i1 inp ctx sig allPrevouts otherParentTx changePkh stMerged
      otherBalance outputSatoshis changeAmount slot1 slot2 parentTx2 out2 st2
      hInputs hInp hTx0 hTx1 hDist hLink hCtx hSpec hMatchIn hPrevCF
      hParentTxid hParentCF hP2InGe1 hP2InLe3 hP2InWF hP2OutTgt hP2OutLenLt
      hP2ScrsWF hP2Scr hP2Ser hU2Bal0 hU2BalLt hU2Mrg0 hU2MrgLt
      hOut0 hOutDec hOutLt hChgNonNeg hChgLt hPkh20 hCodeLt hTxOutLt hOutCF =>
      have ⟨_, _, hSlots⟩ := ftMergeSpec_derives_slots_and_otherBalance tokenId codePart u1 u2
        tx inputIdx scriptCode i0 i1 inp ctx sig allPrevouts otherParentTx changePkh stMerged
        otherBalance outputSatoshis changeAmount slot1 slot2 parentTx2 out2 st2
        hInputs hInp hTx0 hTx1 hDist hLink hCtx hSpec hMatchIn hPrevCF
        hParentTxid hParentCF hP2InGe1 hP2InLe3 hP2InWF hP2OutTgt hP2OutLenLt
        hP2ScrsWF hP2Scr hP2Ser hU2Bal0 hU2BalLt hU2Mrg0 hU2MrgLt
        hOut0 hOutDec hOutLt hChgNonNeg hChgLt hPkh20 hCodeLt hTxOutLt hOutCF
      simp only [poolTotalSupply_append, poolTotalSupply_singleton, FtUtxo.total]
      rcases hSlots with ⟨h1, h2⟩ | ⟨h1, h2⟩ <;> omega

/-- Every single outpoint-linked compiled `FungibleToken` pool step preserves non-negative UTXO balances! -/
theorem ftPoolStep_preserves_nonNeg
    {tokenId codePart : ByteArray} {pool1 pool2 : List FtUtxo}
    (hStep : FtPoolStep tokenId codePart pool1 pool2)
    (hNN : PoolAllNonNeg pool1) :
    PoolAllNonNeg pool2 := by
  cases hStep with
  | send pL pR u _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ =>
      intro x hx
      have ⟨huB, huM⟩ := hNN u (by simp)
      simp only [List.mem_append, List.mem_singleton] at hx
      rcases hx with (hL | rfl) | hR
      · exact hNN x (by simp [hL])
      · dsimp only; exact ⟨by omega, Int.le_refl 0⟩
      · exact hNN x (by simp [hR])
  | transferFull pL pR u _ _ _ _ _ _ _ _ _ amount _ _ _ _ _ _ hSpec _ _ _ _ =>
      intro x hx
      have hPos : amount > 0 := hSpec.2.2.2.2.1
      simp only [List.mem_append, List.mem_singleton] at hx
      rcases hx with (hL | rfl) | hR
      · exact hNN x (by simp [hL])
      · dsimp only; exact ⟨by omega, Int.le_refl 0⟩
      · exact hNN x (by simp [hR])
  | transferSplit pL pR u _ _ _ _ _ _ _ _ _ _ amount _ _ _ _ _ _ hSpec _ hSplit _ _ _ _ =>
      intro x hx
      have hPos : amount > 0 := hSpec.2.2.2.2.1
      simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hx
      rcases hx with (hL | (rfl | rfl)) | hR
      · exact hNN x (by simp [hL])
      · dsimp only; exact ⟨by omega, Int.le_refl 0⟩
      · dsimp only; exact ⟨by omega, Int.le_refl 0⟩
      · exact hNN x (by simp [hR])
  | merge pL pM pR u1 u2 tx inputIdx scriptCode i0 i1 inp ctx sig allPrevouts otherParentTx changePkh stMerged
      otherBalance outputSatoshis changeAmount slot1 slot2 parentTx2 out2 st2
      hInputs hInp hTx0 hTx1 hDist hLink hCtx hSpec hMatchIn hPrevCF
      hParentTxid hParentCF hP2InGe1 hP2InLe3 hP2InWF hP2OutTgt hP2OutLenLt
      hP2ScrsWF hP2Scr hP2Ser hU2Bal0 hU2BalLt hU2Mrg0 hU2MrgLt
      hOut0 hOutDec hOutLt hChgNonNeg hChgLt hPkh20 hCodeLt hTxOutLt hOutCF =>
      have ⟨_, _, hSlots⟩ := ftMergeSpec_derives_slots_and_otherBalance tokenId codePart u1 u2
        tx inputIdx scriptCode i0 i1 inp ctx sig allPrevouts otherParentTx changePkh stMerged
        otherBalance outputSatoshis changeAmount slot1 slot2 parentTx2 out2 st2
        hInputs hInp hTx0 hTx1 hDist hLink hCtx hSpec hMatchIn hPrevCF
        hParentTxid hParentCF hP2InGe1 hP2InLe3 hP2InWF hP2OutTgt hP2OutLenLt
        hP2ScrsWF hP2Scr hP2Ser hU2Bal0 hU2BalLt hU2Mrg0 hU2MrgLt
        hOut0 hOutDec hOutLt hChgNonNeg hChgLt hPkh20 hCodeLt hTxOutLt hOutCF
      intro x hx
      have ⟨hu1B, hu1M⟩ := hNN u1 (by simp)
      have ⟨hu2B, hu2M⟩ := hNN u2 (by simp)
      simp only [List.mem_append, List.mem_singleton] at hx
      rcases hx with ((hL | rfl) | hM) | hR
      · exact hNN x (by simp [hL])
      · dsimp only; rcases hSlots with ⟨h1, h2⟩ | ⟨h1, h2⟩ <;> exact ⟨by omega, by omega⟩
      · exact hNN x (by simp [hM])
      · exact hNN x (by simp [hR])

/-- Arbitrary `k`-step chain of outpoint-linked compiled `FungibleToken` transactions. -/
inductive FtPoolTrace (tokenId codePart : ByteArray) : Nat → List FtUtxo → List FtUtxo → Prop where
  | refl (pool : List FtUtxo) : FtPoolTrace tokenId codePart 0 pool pool
  | step {k : Nat} {p0 p1 p2 : List FtUtxo}
      (hTrace : FtPoolTrace tokenId codePart k p0 p1)
      (hStep : FtPoolStep tokenId codePart p1 p2) :
      FtPoolTrace tokenId codePart (k + 1) p0 p2

/-- **Wave 69 Headline Theorem 1 (`FungibleToken` Arbitrary `k`-Step Outpoint-Linked Total-Supply Conservation):**
For ANY `k : Nat` and ANY sequence of `k` outpoint-linked consensus-accepted compiled `FungibleToken`
transactions (`send`, 1-output `transfer`, 2-output split `transfer`, or 2-input `merge`) evolving
`pool₀` to `poolₖ`:
1. `poolTotalSupply poolₖ = poolTotalSupply pool₀` (exact global token conservation), AND
2. `PoolAllNonNeg pool₀ → PoolAllNonNeg poolₖ` (no negative balances can ever be created)! -/
theorem ftPoolTrace_supply_conserved
    {tokenId codePart : ByteArray} {k : Nat} {pool0 poolK : List FtUtxo}
    (hTrace : FtPoolTrace tokenId codePart k pool0 poolK) :
    poolTotalSupply poolK = poolTotalSupply pool0 ∧
    (PoolAllNonNeg pool0 → PoolAllNonNeg poolK) := by
  induction hTrace with
  | refl pool => exact ⟨rfl, fun h => h⟩
  | step _ hStep ih =>
      exact ⟨(ftPoolStep_supply_conserved hStep).trans ih.1,
             fun hNN => ftPoolStep_preserves_nonNeg hStep (ih.2 hNN)⟩

/-- **Compiled-Script Constructor Helper 1 (`FtPoolStep.send`, Multi-Tx `AuthBackendTxBound`, Zero Legacy `PushTxOracleConsistent`):**
Directly lifts an accepted compiled `FungibleToken.send` spend (`sel = 1`) + concrete `SpendingTx`
into an outpoint-linked, per-transaction `encodeTxAuthKey`-bound `FtPoolStep.send` transition! -/
theorem ftPoolStep_send_of_compiled_accept
    (tokenId codePart bytes : ByteArray) (sp : StatefulBodySplit)
    (sig to changePkh : ByteArray) (outputSatoshis changeAmount : Int)
    (initProps : List (String × Value)) (initialStack : StackState)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray) (inp : TxInput) (ctx : TxContext)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (pL pR : List FtUtxo) (u : FtUtxo)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hOutp : inp.outpoint = u.outpoint)
    (hTxid : inp.prevTxid.size = 32)
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx)
    (hWF : checkSContractASTWF (shippedFungibleTokenContract tokenId) = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract (shippedFungibleTokenContract tokenId)) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract (shippedFungibleTokenContract tokenId)) = .ok bytes)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtSendMethod).body = some sp)
    (hUses : methodUsesCodePart (lowerStatefulContract (shippedFungibleTokenContract tokenId)).methods
      (shippedFungibleTokenContract tokenId).properties
      (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtSendMethod) = true)
    (hFlag : pushTxFlagByte sp.flag = 65)
    (hEcdsa : EcdsaVerifySoundForTxHash ecdsaVerify 0x41 (ANF.Eval.Crypto.hash256 (TxContext.buildPreimage ctx)))
    (hTxBound : AuthBackendTxBound ecdsaVerify)
    (hEntry : StatefulEntryInv (lowerStatefulContract (shippedFungibleTokenContract tokenId))
      (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtSendMethod) true codePart
      [("sig", .tBytes), ("to", .tBytes), ("outputSatoshis", .tInt),
       ("_changePKH", .tBytes), ("_changeAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("to", .vBytes to), ("outputSatoshis", .vBigint outputSatoshis),
                   ("_changePKH", .vBytes changePkh), ("_changeAmount", .vBigint changeAmount),
                   ("txPreimage", .vBytes (TxContext.buildPreimage ctx))],
        props := initProps, txCtx := encodeTxAuthKey tx inputIdx scriptCode 0x41 }
      initialStack)
    (hAccept : scriptAccepts (Pipeline.Soundness.runParsedBytes bytes
      { initialStack with stack := .vBigint 1 :: initialStack.stack }) = true)
    (hMatchIn : deserializeStateChecked (shippedFungibleTokenContract tokenId).properties true codePart
      (TxContext.buildPreimage ctx) =
      .ok [("owner", .vBytes u.owner), ("balance", .vBigint u.balance), ("mergeBalance", .vBigint u.mergeBalance)])
    (hOutLt : outputSatoshis < (2 ^ 63 : Nat))
    (hChgNonNeg : 0 ≤ changeAmount) (hChgLt : changeAmount < (2 ^ 63 : Nat)) (hPkh20 : changePkh.size = 20)
    (hCodeLt : codePart.size + 50 < 2 ^ 63)
    (hTxOutLt : ∀ o ∈ tx.outputs, o.lockingScript.size < 2 ^ 64)
    (hCF : ∀ a, Hash256CollisionFreeAt a (serializeOutputs tx.outputs)) :
    FtPoolStep tokenId codePart
      (pL ++ [u] ++ pR)
      (pL ++ [{ outpoint := { txid := txidOf tx, vout := 0 }, owner := to,
                balance := u.balance + u.mergeBalance, mergeBalance := 0, satoshis := outputSatoshis }] ++ pR) := by
  have hRealPre : serializeBip143Preimage tx inputIdx scriptCode 0x41 = some (TxContext.buildPreimage ctx) := by
    unfold serializeBip143Preimage; rw [hCtx]; rfl
  have hOracle : PushTxOracleConsistentFor (encodeTxAuthKey tx inputIdx scriptCode 0x41) 65 :=
    (pushTxOracleConsistentFor_of_txBound ecdsaVerify tx inputIdx scriptCode 0x41
      (TxContext.buildPreimage ctx) (by decide) hEcdsa hTxBound hRealPre).1
  have hSpec := shippedFt_send_compiled_accept_implies_spec tokenId codePart bytes sp
    sig to changePkh (TxContext.buildPreimage ctx) outputSatoshis changeAmount initProps initialStack
    (encodeTxAuthKey tx inputIdx scriptCode 0x41)
    hWF hVer hComp hSplit hUses hFlag hOracle hEntry hAccept
  obtain ⟨oldOwner, oldBal, oldMerge, stOut, hDec, hOutDec, hOuts⟩ :=
    shippedFt_send_txOutputs_exact tokenId codePart sig to changePkh outputSatoshis changeAmount
      tx inputIdx scriptCode inp ctx (encodeTxAuthKey tx inputIdx scriptCode 0x41)
      hInp hTxid hCtx hSpec hOutLt hChgNonNeg hChgLt hPkh20 hCodeLt hTxOutLt hCF
  rw [hMatchIn] at hDec
  simp only [Except.ok.injEq, List.cons.injEq, Prod.mk.injEq, Value.vBytes.injEq,
    Value.vBigint.injEq, and_true, true_and] at hDec
  obtain ⟨hOw, hBal, hMrg⟩ := hDec
  subst hOw; subst hBal; subst hMrg
  have hOut0 : tx.outputs[0]? = some {
      satoshis := UInt64.ofNat outputSatoshis.toNat
      lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stOut } := by
    by_cases hPos : changeAmount > 0
    · rw [if_pos hPos] at hOuts; rw [hOuts]; rfl
    · rw [if_neg hPos] at hOuts; rw [hOuts]; rfl
  exact FtPoolStep.send pL pR u tx inputIdx scriptCode inp ctx sig to changePkh stOut outputSatoshis changeAmount
    hInp hOutp hTxid hCtx hSpec hMatchIn hOut0 hOutDec

/-- **Compiled-Script Constructor Helper 2 (`FtPoolStep.transferFull`, Multi-Tx `AuthBackendTxBound`):**
Directly lifts an accepted compiled 1-output `FungibleToken.transfer` spend (`sel = 0`) + concrete `SpendingTx`
into an outpoint-linked, per-transaction `encodeTxAuthKey`-bound `FtPoolStep.transferFull` transition! -/
theorem ftPoolStep_transferFull_of_compiled_accept
    (tokenId codePart bytes : ByteArray) (sp : StatefulBodySplit)
    (sig to changePkh : ByteArray) (amount outputSatoshis changeAmount : Int)
    (initProps : List (String × Value)) (initialStack : StackState)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray) (inp : TxInput) (ctx : TxContext)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (pL pR : List FtUtxo) (u : FtUtxo)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hOutp : inp.outpoint = u.outpoint)
    (hTxid : inp.prevTxid.size = 32)
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx)
    (hWF : checkSContractASTWF (shippedFungibleTokenContract tokenId) = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract (shippedFungibleTokenContract tokenId)) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract (shippedFungibleTokenContract tokenId)) = .ok bytes)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtTransferMethod).body = some sp)
    (hUses : methodUsesCodePart (lowerStatefulContract (shippedFungibleTokenContract tokenId)).methods
      (shippedFungibleTokenContract tokenId).properties
      (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtTransferMethod) = true)
    (hFlag : pushTxFlagByte sp.flag = 65)
    (hEcdsa : EcdsaVerifySoundForTxHash ecdsaVerify 0x41 (ANF.Eval.Crypto.hash256 (TxContext.buildPreimage ctx)))
    (hTxBound : AuthBackendTxBound ecdsaVerify)
    (hEntry : StatefulEntryInv (lowerStatefulContract (shippedFungibleTokenContract tokenId))
      (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtTransferMethod) true codePart
      [("sig", .tBytes), ("to", .tBytes), ("amount", .tInt), ("outputSatoshis", .tInt),
       ("_changePKH", .tBytes), ("_changeAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("to", .vBytes to), ("amount", .vBigint amount),
                   ("outputSatoshis", .vBigint outputSatoshis),
                   ("_changePKH", .vBytes changePkh), ("_changeAmount", .vBigint changeAmount),
                   ("txPreimage", .vBytes (TxContext.buildPreimage ctx))],
        props := initProps, txCtx := encodeTxAuthKey tx inputIdx scriptCode 0x41 }
      initialStack)
    (hAccept : scriptAccepts (Pipeline.Soundness.runParsedBytes bytes
      { initialStack with stack := .vBigint 0 :: initialStack.stack }) = true)
    (hMatchIn : deserializeStateChecked (shippedFungibleTokenContract tokenId).properties true codePart
      (TxContext.buildPreimage ctx) =
      .ok [("owner", .vBytes u.owner), ("balance", .vBigint u.balance), ("mergeBalance", .vBigint u.mergeBalance)])
    (hFull : amount = u.balance + u.mergeBalance)
    (hOutLt : outputSatoshis < (2 ^ 63 : Nat))
    (hChgNonNeg : 0 ≤ changeAmount) (hChgLt : changeAmount < (2 ^ 63 : Nat)) (hPkh20 : changePkh.size = 20)
    (hCodeLt : codePart.size + 50 < 2 ^ 63)
    (hTxOutLt : ∀ o ∈ tx.outputs, o.lockingScript.size < 2 ^ 64)
    (hCF : ∀ a, Hash256CollisionFreeAt a (serializeOutputs tx.outputs)) :
    FtPoolStep tokenId codePart
      (pL ++ [u] ++ pR)
      (pL ++ [{ outpoint := { txid := txidOf tx, vout := 0 }, owner := to,
                balance := amount, mergeBalance := 0, satoshis := outputSatoshis }] ++ pR) := by
  have hRealPre : serializeBip143Preimage tx inputIdx scriptCode 0x41 = some (TxContext.buildPreimage ctx) := by
    unfold serializeBip143Preimage; rw [hCtx]; rfl
  have hOracle : PushTxOracleConsistentFor (encodeTxAuthKey tx inputIdx scriptCode 0x41) 65 :=
    (pushTxOracleConsistentFor_of_txBound ecdsaVerify tx inputIdx scriptCode 0x41
      (TxContext.buildPreimage ctx) (by decide) hEcdsa hTxBound hRealPre).1
  have hSpec := shippedFt_transfer_compiled_accept_implies_spec tokenId codePart bytes sp
    sig to changePkh (TxContext.buildPreimage ctx) amount outputSatoshis changeAmount initProps initialStack
    (encodeTxAuthKey tx inputIdx scriptCode 0x41)
    hWF hVer hComp hSplit hUses hFlag hOracle hEntry hAccept
  obtain ⟨oldOwner, oldBal, oldMerge, hDec, _, _, hBranch⟩ :=
    shippedFt_transfer_txOutputs_exact tokenId codePart sig to changePkh amount outputSatoshis changeAmount
      tx inputIdx scriptCode inp ctx (encodeTxAuthKey tx inputIdx scriptCode 0x41)
      hInp hTxid hCtx hSpec hOutLt hChgNonNeg hChgLt hPkh20 hCodeLt hTxOutLt hCF
  rw [hMatchIn] at hDec
  simp only [Except.ok.injEq, List.cons.injEq, Prod.mk.injEq, Value.vBytes.injEq,
    Value.vBigint.injEq, and_true, true_and] at hDec
  obtain ⟨hOw, hBal, hMrg⟩ := hDec
  subst hOw; subst hBal; subst hMrg
  rcases hBranch with ⟨_, stOut, hOutDec, hOuts⟩ | ⟨hLt, _⟩
  · have hOut0 : tx.outputs[0]? = some {
        satoshis := UInt64.ofNat outputSatoshis.toNat
        lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stOut } := by
      by_cases hPos : changeAmount > 0
      · rw [if_pos hPos] at hOuts; rw [hOuts]; rfl
      · rw [if_neg hPos] at hOuts; rw [hOuts]; rfl
    exact FtPoolStep.transferFull pL pR u tx inputIdx scriptCode inp ctx sig to changePkh stOut
      amount outputSatoshis changeAmount hInp hOutp hTxid hCtx hSpec hMatchIn hFull hOut0 hOutDec
  · omega

/-- **Compiled-Script Constructor Helper 3 (`FtPoolStep.transferSplit`, Multi-Tx `AuthBackendTxBound`):**
Directly lifts an accepted compiled 2-output partial-split `FungibleToken.transfer` spend (`sel = 0`)
+ concrete `SpendingTx` into an outpoint-linked, per-transaction `encodeTxAuthKey`-bound `FtPoolStep.transferSplit` transition! -/
theorem ftPoolStep_transferSplit_of_compiled_accept
    (tokenId codePart bytes : ByteArray) (sp : StatefulBodySplit)
    (sig to changePkh : ByteArray) (amount outputSatoshis changeAmount : Int)
    (initProps : List (String × Value)) (initialStack : StackState)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray) (inp : TxInput) (ctx : TxContext)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (pL pR : List FtUtxo) (u : FtUtxo)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hOutp : inp.outpoint = u.outpoint)
    (hTxid : inp.prevTxid.size = 32)
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx)
    (hWF : checkSContractASTWF (shippedFungibleTokenContract tokenId) = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract (shippedFungibleTokenContract tokenId)) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract (shippedFungibleTokenContract tokenId)) = .ok bytes)
    (hSplitBody : splitStatefulBody (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtTransferMethod).body = some sp)
    (hUses : methodUsesCodePart (lowerStatefulContract (shippedFungibleTokenContract tokenId)).methods
      (shippedFungibleTokenContract tokenId).properties
      (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtTransferMethod) = true)
    (hFlag : pushTxFlagByte sp.flag = 65)
    (hEcdsa : EcdsaVerifySoundForTxHash ecdsaVerify 0x41 (ANF.Eval.Crypto.hash256 (TxContext.buildPreimage ctx)))
    (hTxBound : AuthBackendTxBound ecdsaVerify)
    (hEntry : StatefulEntryInv (lowerStatefulContract (shippedFungibleTokenContract tokenId))
      (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtTransferMethod) true codePart
      [("sig", .tBytes), ("to", .tBytes), ("amount", .tInt), ("outputSatoshis", .tInt),
       ("_changePKH", .tBytes), ("_changeAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("to", .vBytes to), ("amount", .vBigint amount),
                   ("outputSatoshis", .vBigint outputSatoshis),
                   ("_changePKH", .vBytes changePkh), ("_changeAmount", .vBigint changeAmount),
                   ("txPreimage", .vBytes (TxContext.buildPreimage ctx))],
        props := initProps, txCtx := encodeTxAuthKey tx inputIdx scriptCode 0x41 }
      initialStack)
    (hAccept : scriptAccepts (Pipeline.Soundness.runParsedBytes bytes
      { initialStack with stack := .vBigint 0 :: initialStack.stack }) = true)
    (hMatchIn : deserializeStateChecked (shippedFungibleTokenContract tokenId).properties true codePart
      (TxContext.buildPreimage ctx) =
      .ok [("owner", .vBytes u.owner), ("balance", .vBigint u.balance), ("mergeBalance", .vBigint u.mergeBalance)])
    (hSplit : amount < u.balance + u.mergeBalance)
    (hOutLt : outputSatoshis < (2 ^ 63 : Nat))
    (hChgNonNeg : 0 ≤ changeAmount) (hChgLt : changeAmount < (2 ^ 63 : Nat)) (hPkh20 : changePkh.size = 20)
    (hCodeLt : codePart.size + 50 < 2 ^ 63)
    (hTxOutLt : ∀ o ∈ tx.outputs, o.lockingScript.size < 2 ^ 64)
    (hCF : ∀ a, Hash256CollisionFreeAt a (serializeOutputs tx.outputs)) :
    FtPoolStep tokenId codePart
      (pL ++ [u] ++ pR)
      (pL ++
        [ { outpoint := { txid := txidOf tx, vout := 0 }, owner := to,
            balance := amount, mergeBalance := 0, satoshis := outputSatoshis }
        , { outpoint := { txid := txidOf tx, vout := 1 }, owner := u.owner,
            balance := u.balance + u.mergeBalance - amount, mergeBalance := 0, satoshis := outputSatoshis } ] ++
        pR) := by
  have hRealPre : serializeBip143Preimage tx inputIdx scriptCode 0x41 = some (TxContext.buildPreimage ctx) := by
    unfold serializeBip143Preimage; rw [hCtx]; rfl
  have hOracle : PushTxOracleConsistentFor (encodeTxAuthKey tx inputIdx scriptCode 0x41) 65 :=
    (pushTxOracleConsistentFor_of_txBound ecdsaVerify tx inputIdx scriptCode 0x41
      (TxContext.buildPreimage ctx) (by decide) hEcdsa hTxBound hRealPre).1
  have hSpec := shippedFt_transfer_compiled_accept_implies_spec tokenId codePart bytes sp
    sig to changePkh (TxContext.buildPreimage ctx) amount outputSatoshis changeAmount initProps initialStack
    (encodeTxAuthKey tx inputIdx scriptCode 0x41)
    hWF hVer hComp hSplitBody hUses hFlag hOracle hEntry hAccept
  obtain ⟨oldOwner, oldBal, oldMerge, hDec, _, _, hBranch⟩ :=
    shippedFt_transfer_txOutputs_exact tokenId codePart sig to changePkh amount outputSatoshis changeAmount
      tx inputIdx scriptCode inp ctx (encodeTxAuthKey tx inputIdx scriptCode 0x41)
      hInp hTxid hCtx hSpec hOutLt hChgNonNeg hChgLt hPkh20 hCodeLt hTxOutLt hCF
  rw [hMatchIn] at hDec
  simp only [Except.ok.injEq, List.cons.injEq, Prod.mk.injEq, Value.vBytes.injEq,
    Value.vBigint.injEq, and_true, true_and] at hDec
  obtain ⟨hOw, hBal, hMrg⟩ := hDec
  subst hOw; subst hBal; subst hMrg
  rcases hBranch with ⟨hEq, _⟩ | ⟨_, stRecip, stRem, hDec0, hDec1, hOuts⟩
  · omega
  · have hOut0 : tx.outputs[0]? = some {
        satoshis := UInt64.ofNat outputSatoshis.toNat
        lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stRecip } := by
      by_cases hPos : changeAmount > 0
      · rw [if_pos hPos] at hOuts; rw [hOuts]; rfl
      · rw [if_neg hPos] at hOuts; rw [hOuts]; rfl
    have hOut1 : tx.outputs[1]? = some {
        satoshis := UInt64.ofNat outputSatoshis.toNat
        lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stRem } := by
      by_cases hPos : changeAmount > 0
      · rw [if_pos hPos] at hOuts; rw [hOuts]; rfl
      · rw [if_neg hPos] at hOuts; rw [hOuts]; rfl
    exact FtPoolStep.transferSplit pL pR u tx inputIdx scriptCode inp ctx sig to changePkh stRecip stRem
      amount outputSatoshis changeAmount hInp hOutp hTxid hCtx hSpec hMatchIn hSplit hOut0 hOut1 hDec0 hDec1

/-- **Compiled-Script Constructor Helper 4 (`FtPoolStep.merge` via `compileHexSafe` + `scriptAcceptsClean`, Multi-Tx `AuthBackendTxBound`):**
Directly lifts a clean-stack accepted `compileHexSafe` `FungibleToken.merge` spend (`sel = 2`) +
2-input `SpendingTx` + companion `parentTx2` (with arbitrary `scriptSig.size < 65536` and
`vout ∈ {0, 1}`) into an outpoint-linked, per-transaction `encodeTxAuthKey`-bound
`FtPoolStep.merge` transition, **deriving** `slot1`, `slot2`, `otherBalance = u2.total`, and
`u2.outpoint.vout.toNat ≤ 1`! -/
theorem ftPoolStep_merge_of_compileHexSafe_accept
    (tokenId codePart : ByteArray) (hex : String) (sp : StatefulBodySplit)
    (sig allPrevouts otherParentTx changePkh : ByteArray)
    (otherBalance outputSatoshis changeAmount : Int)
    (initProps : List (String × Value)) (initialStack : StackState)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray) (i0 i1 inp : TxInput) (ctx : TxContext)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (pL pM pR : List FtUtxo) (u1 u2 : FtUtxo)
    (parentTx2 : SpendingTx) (out2 : TxOutput) (st2 : ByteArray)
    (hInputs : tx.inputs = [i0, i1])
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hTx0 : i0.prevTxid.size = 32) (hTx1 : i1.prevTxid.size = 32)
    (hDist : u1.outpoint ≠ u2.outpoint)
    (hLink : (inp = i0 ∧ i0.outpoint = u1.outpoint ∧ i1.outpoint = u2.outpoint) ∨
             (inp = i1 ∧ i0.outpoint = u2.outpoint ∧ i1.outpoint = u1.outpoint))
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx)
    (hWF : checkSContractASTWF (shippedFungibleTokenContract tokenId) = true)
    (hVer : checkCompileHexCompleteStatefulDispatch (lowerStatefulContract (shippedFungibleTokenContract tokenId)) = true)
    (hCompileHex : Pipeline.compileHexSafe (lowerStatefulContract (shippedFungibleTokenContract tokenId)) = .ok hex)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtMergeMethod).body = some sp)
    (hUses : methodUsesCodePart (lowerStatefulContract (shippedFungibleTokenContract tokenId)).methods
      (shippedFungibleTokenContract tokenId).properties
      (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtMergeMethod) = true)
    (hFlag : pushTxFlagByte sp.flag = 65)
    (hEcdsa : EcdsaVerifySoundForTxHash ecdsaVerify 0x41 (ANF.Eval.Crypto.hash256 (TxContext.buildPreimage ctx)))
    (hTxBound : AuthBackendTxBound ecdsaVerify)
    (hEntry : StatefulEntryInv (lowerStatefulContract (shippedFungibleTokenContract tokenId))
      (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtMergeMethod) true codePart
      [("sig", .tBytes), ("otherBalance", .tInt), ("allPrevouts", .tBytes),
       ("otherParentTx", .tBytes), ("outputSatoshis", .tInt),
       ("_changePKH", .tBytes), ("_changeAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("otherBalance", .vBigint otherBalance),
                   ("allPrevouts", .vBytes allPrevouts), ("otherParentTx", .vBytes otherParentTx),
                   ("outputSatoshis", .vBigint outputSatoshis),
                   ("_changePKH", .vBytes changePkh), ("_changeAmount", .vBigint changeAmount),
                   ("txPreimage", .vBytes (TxContext.buildPreimage ctx))],
        props := initProps, txCtx := encodeTxAuthKey tx inputIdx scriptCode 0x41 }
      initialStack)
    (hGates : ParamsSatisfyGates (lowerStatefulContract (shippedFungibleTokenContract tokenId))
      (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtMergeMethod) initialStack)
    (hCodeLen : codePart.size = compileHexPinLen (lowerStatefulContract (shippedFungibleTokenContract tokenId)))
    (hPinTop : ∀ sm uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid,
      (Emit.publicMethodsOf (compileHexStackOf (lowerStatefulContract (shippedFungibleTokenContract tokenId))))[2]? = some sm →
      peelParamGates (lowerStatefulContract (shippedFungibleTokenContract tokenId))
        (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtMergeMethod) sm.ops = some uBody →
      splitAtRawBytes uBody = some (uPre, uBlob, uPost) →
      structureFlatIfs uPre = some uPreS →
      structureFlatIfs uPost = some uPostS →
      splitFlatAtActivePin uPostS = some (beforePin, afterPin) →
      runOps uPreS initialStack = .ok s1 →
      runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 = .ok sMid →
      PinTopIsCodePartLen beforePin codePart sMid)
    (hPropsBound : ∀ p ∈ (shippedFungibleTokenContract tokenId).properties,
      (ANF.Eval.State.lookupProp
        { params := [("sig", .vBytes sig), ("otherBalance", .vBigint otherBalance),
            ("allPrevouts", .vBytes allPrevouts), ("otherParentTx", .vBytes otherParentTx),
            ("outputSatoshis", .vBigint outputSatoshis), ("_changePKH", .vBytes changePkh),
            ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes (TxContext.buildPreimage ctx))],
          props := initProps, txCtx := encodeTxAuthKey tx inputIdx scriptCode 0x41 } p.name).isSome = true)
    (hTokProp : (initProps.find? (·.1 == "tokenId")).map Prod.snd = some (.vBytes tokenId))
    (hMatchIn : deserializeStateChecked (shippedFungibleTokenContract tokenId).properties true codePart
      (TxContext.buildPreimage ctx) =
      .ok [("owner", .vBytes u1.owner), ("balance", .vBigint u1.balance), ("mergeBalance", .vBigint u1.mergeBalance)])
    (hPrevCF : Hash256CollisionFreeAt allPrevouts (serializeAllPrevouts tx.inputs))
    (hParentTxid : u2.outpoint.txid = txidOf parentTx2)
    (hParentCF : Hash256CollisionFreeAt otherParentTx (serializeSpendingTx parentTx2))
    (hP2InGe1 : 1 ≤ parentTx2.inputs.length) (hP2InLe3 : parentTx2.inputs.length ≤ 3)
    (hP2InWF : ∀ pi ∈ parentTx2.inputs, pi.prevTxid.size = 32 ∧ pi.scriptSig.size < 65536)
    (hP2OutTgt : parentTx2.outputs[u2.outpoint.vout.toNat]? = some out2)
    (hP2OutLenLt : parentTx2.outputs.length < 2 ^ 64)
    (hP2ScrsWF : ∀ o ∈ parentTx2.outputs.take (u2.outpoint.vout.toNat + 1),
      253 ≤ o.lockingScript.size ∧ o.lockingScript.size < 65536)
    (hP2Scr : out2.lockingScript = codePart ++ ByteArray.mk #[0x6a] ++ st2)
    (hP2Ser : ANF.Eval.serializeAddOutputValsChecked [.vBytes u2.owner, .vBigint u2.balance, .vBigint u2.mergeBalance]
      ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) ByteArray.empty = .ok st2)
    (hU2Bal0 : 0 ≤ u2.balance) (hU2BalLt : u2.balance < (2 ^ 63 : Nat))
    (hU2Mrg0 : 0 ≤ u2.mergeBalance) (hU2MrgLt : u2.mergeBalance < (2 ^ 63 : Nat))
    (hOutLt : outputSatoshis < (2 ^ 63 : Nat))
    (hChgNonNeg : 0 ≤ changeAmount) (hChgLt : changeAmount < (2 ^ 63 : Nat)) (hPkh20 : changePkh.size = 20)
    (hCodeLt : codePart.size + 50 < 2 ^ 63)
    (hTxOutLt : ∀ o ∈ tx.outputs, o.lockingScript.size < 2 ^ 64)
    (hOutCF : ∀ a, Hash256CollisionFreeAt a (serializeOutputs tx.outputs)) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      (scriptAcceptsClean
        (Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint 2 :: initialStack.stack }) = true →
        ∃ slot1 slot2 : Int,
          u2.outpoint.vout.toNat ≤ 1 ∧
          otherBalance = u2.balance + u2.mergeBalance ∧
          slot1 + slot2 = (u1.balance + u1.mergeBalance) + (u2.balance + u2.mergeBalance) ∧
          FtPoolStep tokenId codePart
            (pL ++ [u1] ++ pM ++ [u2] ++ pR)
            (pL ++ [{ outpoint := { txid := txidOf tx, vout := 0 }, owner := u1.owner,
                      balance := slot1, mergeBalance := slot2, satoshis := outputSatoshis }] ++ pM ++ pR)) := by
  have hInpTxid : inp.prevTxid.size = 32 := by
    rcases hLink with ⟨rfl, _, _⟩ | ⟨rfl, _, _⟩ <;> assumption
  have hRealPre : serializeBip143Preimage tx inputIdx scriptCode 0x41 = some (TxContext.buildPreimage ctx) := by
    unfold serializeBip143Preimage; rw [hCtx]; rfl
  have hOracle : PushTxOracleConsistentFor (encodeTxAuthKey tx inputIdx scriptCode 0x41) 65 :=
    (pushTxOracleConsistentFor_of_txBound ecdsaVerify tx inputIdx scriptCode 0x41
      (TxContext.buildPreimage ctx) (by decide) hEcdsa hTxBound hRealPre).1
  obtain ⟨bytes, hHex, _, hSpecImp⟩ :=
    shippedFt_merge_compileHexSafe_clean_implies_spec tokenId codePart hex sp
      sig allPrevouts otherParentTx changePkh (TxContext.buildPreimage ctx)
      otherBalance outputSatoshis changeAmount initProps initialStack
      (encodeTxAuthKey tx inputIdx scriptCode 0x41)
      hWF hVer hCompileHex hSplit hUses hFlag hOracle hEntry hGates hCodeLen hPinTop hPropsBound hTokProp
  obtain ⟨bytes2, hHex2, _, hExactImp⟩ :=
    shippedFt_merge_compileHexSafe_txOutputs_exact tokenId codePart hex sp
      sig allPrevouts otherParentTx changePkh otherBalance outputSatoshis changeAmount initProps initialStack
      tx inputIdx scriptCode inp ctx (encodeTxAuthKey tx inputIdx scriptCode 0x41) hInp hInpTxid hCtx
      hWF hVer hCompileHex hSplit hUses hFlag hOracle hEntry hGates hCodeLen hPinTop hPropsBound hTokProp
      hOutLt hChgNonNeg hChgLt hPkh20 hCodeLt hTxOutLt hOutCF
  rw [hHex] at hHex2; injection hHex2 with hBEq; subst hBEq
  refine ⟨bytes, hHex, fun hAcc => ?_⟩
  have hSpec := hSpecImp hAcc
  obtain ⟨_, oldOwner, oldBal, oldMerge, slot1, slot2, stMerged, hDec, _, hOutDec, hOuts⟩ := hExactImp hAcc
  rw [hMatchIn] at hDec
  simp only [Except.ok.injEq, List.cons.injEq, Prod.mk.injEq, Value.vBytes.injEq,
    Value.vBigint.injEq, and_true, true_and] at hDec
  obtain ⟨hOw, hBal, hMrg⟩ := hDec
  subst hOw; subst hBal; subst hMrg
  have hOut0 : tx.outputs[0]? = some {
      satoshis := UInt64.ofNat outputSatoshis.toNat
      lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stMerged } := by
    by_cases hPos : changeAmount > 0
    · rw [if_pos hPos] at hOuts; rw [hOuts]; rfl
    · rw [if_neg hPos] at hOuts; rw [hOuts]; rfl
  have ⟨hVoutLe1, hOBEq, hSlots⟩ := ftMergeSpec_derives_slots_and_otherBalance tokenId codePart u1 u2
    tx inputIdx scriptCode i0 i1 inp ctx sig allPrevouts otherParentTx changePkh stMerged
    otherBalance outputSatoshis changeAmount slot1 slot2 parentTx2 out2 st2
    hInputs hInp hTx0 hTx1 hDist hLink hCtx hSpec hMatchIn hPrevCF
    hParentTxid hParentCF hP2InGe1 hP2InLe3 hP2InWF hP2OutTgt hP2OutLenLt
    hP2ScrsWF hP2Scr hP2Ser hU2Bal0 hU2BalLt hU2Mrg0 hU2MrgLt
    hOut0 hOutDec hOutLt hChgNonNeg hChgLt hPkh20 hCodeLt hTxOutLt hOutCF
  refine ⟨slot1, slot2, hVoutLe1, hOBEq, by rcases hSlots with ⟨h1, h2⟩ | ⟨h1, h2⟩ <;> omega, ?_⟩
  exact FtPoolStep.merge pL pM pR u1 u2 tx inputIdx scriptCode i0 i1 inp ctx
    sig allPrevouts otherParentTx changePkh stMerged otherBalance outputSatoshis changeAmount slot1 slot2
    parentTx2 out2 st2 hInputs hInp hTx0 hTx1 hDist hLink hCtx hSpec hMatchIn hPrevCF
    hParentTxid hParentCF hP2InGe1 hP2InLe3 hP2InWF hP2OutTgt hP2OutLenLt
    hP2ScrsWF hP2Scr hP2Ser hU2Bal0 hU2BalLt hU2Mrg0 hU2MrgLt
    hOut0 hOutDec hOutLt hChgNonNeg hChgLt hPkh20 hCodeLt hTxOutLt hOutCF

/-! ## Part 2: Outpoint-Linked `Auction` Arbitrary `k`-Step Monotonic Bidding & Terminal `close` -/

/-- Live on-chain state of a shipped `Auction` UTXO, identified by its unique `outpoint`
alongside `(highestBidder, highestBid, potSatoshis)`. -/
structure AuctionState where
  outpoint : Outpoint
  highestBidder : ByteArray
  highestBid : Int
  potSatoshis : Int
  deriving DecidableEq

/-- **Wave 69 Outpoint-Linked `AuctionBidStep`:**
A single verified `Auction.bid` transition grounded directly in a concrete `SpendingTx`:
- `tx.inputs[inputIdx]` spends `s.outpoint` with `inp.prevSatoshis.toNat = s.potSatoshis.toNat`,
- `s'.outpoint = ⟨txidOf tx, inputIdx⟩`,
- `tx.outputs[inputIdx]` carries exact `satoshis = UInt64.ofNat s'.potSatoshis.toNat` and
  `lockingScript = codePart ++ #[0x6a] ++ stNew` decoding to `(s'.highestBidder, s'.highestBid)`, AND
- `ShippedAuctionBidSpec` enforces strictly higher bid (`s'.highestBid > s.highestBid`),
  N-027 pot growth (`s'.potSatoshis ≥ s.potSatoshis + s'.highestBid`), and bidder authorization! -/
inductive AuctionBidStep (auctioneer : ByteArray) (deadline : Int) (codePart : ByteArray)
    (s s' : AuctionState) : Prop where
  | mk
      (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray) (inp : TxInput) (ctx : TxContext)
      (out : TxOutput) (sig stNew : ByteArray)
      (hInp : tx.inputs[inputIdx]? = some inp)
      (hOutpIn : inp.outpoint = s.outpoint)
      (hTxid : inp.prevTxid.size = 32)
      (hPrevPot : inp.prevSatoshis.toNat = s.potSatoshis.toNat)
      (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x43 = some ctx)
      (hSpec : ShippedAuctionBidSpec (shippedAuctionContract auctioneer deadline).properties
        codePart (TxContext.buildPreimage ctx) sig s'.highestBidder s'.highestBid s'.potSatoshis
        (encodeTxAuthKey tx inputIdx scriptCode 0x43))
      (hMatchState : deserializeStateChecked (shippedAuctionContract auctioneer deadline).properties true codePart
        (TxContext.buildPreimage ctx) =
        .ok [("highestBidder", .vBytes s.highestBidder), ("highestBid", .vBigint s.highestBid)])
      (hMatchPot : decodeMinimalLE ((TxContext.buildPreimage ctx).extract
        ((TxContext.buildPreimage ctx).size - 52) ((TxContext.buildPreimage ctx).size - 44)) = s.potSatoshis)
      (hOutpOut : s'.outpoint = { txid := txidOf tx, vout := UInt32.ofNat inputIdx })
      (hOut : tx.outputs[inputIdx]? = some out)
      (hOutSats : out.satoshis.toNat = s'.potSatoshis.toNat)
      (hOutScr : out.lockingScript = codePart ++ ByteArray.mk #[0x6a] ++ stNew)
      (hOutDec : ANF.Eval.splitFixedStateFields
        ((shippedAuctionContract auctioneer deadline).properties.filter (fun p => !p.readonly)) stNew =
        .ok [("highestBidder", .vBytes s'.highestBidder), ("highestBid", .vBigint s'.highestBid)]) :
      AuctionBidStep auctioneer deadline codePart s s'

/-- Every outpoint-linked verified `Auction.bid` step strictly increases `highestBid` (`≥ +1`) AND
increases `potSatoshis` by at least `s'.highestBid` (N-027), authorized by the new bidder under
that exact transaction's `encodeTxAuthKey`! -/
theorem auctionBidStep_monotone
    {auctioneer : ByteArray} {deadline : Int} {codePart : ByteArray} {s s' : AuctionState}
    (hStep : AuctionBidStep auctioneer deadline codePart s s') :
    s'.highestBid ≥ s.highestBid + 1 ∧
    s'.potSatoshis ≥ s.potSatoshis + s'.highestBid ∧
    ∃ (tx : SpendingTx) (inputIdx : Nat) (scriptCode sig : ByteArray),
      Crypto.checkSigTx (encodeTxAuthKey tx inputIdx scriptCode 0x43) sig s'.highestBidder = true := by
  rcases hStep with ⟨tx, inputIdx, scriptCode, _, _, _, sig, _, _, _, _, _, _, hSpec, hMatchState, hMatchPot, _, _, _, _, _⟩
  obtain ⟨_, _, _, hSig, hPot, _, oldBidder, oldBid, _, _, hDec, hGt, _, _, _⟩ := hSpec
  rw [hMatchState] at hDec
  simp only [Except.ok.injEq, List.cons.injEq, Prod.mk.injEq, Value.vBytes.injEq,
    Value.vBigint.injEq, and_true, true_and] at hDec
  obtain ⟨_, hBidEq⟩ := hDec
  subst hBidEq
  rw [hMatchPot] at hPot
  exact ⟨by omega, hPot, tx, inputIdx, scriptCode, sig, hSig⟩

/-- Construct an outpoint-linked `AuctionBidStep` directly from an accepted compiled `Auction`
Bitcoin Script spend (`sel = 0`) + concrete `SpendingTx` under multi-tx `AuthBackendTxBound`
(ZERO legacy single-tx `PushTxOracleConsistent`)! -/
theorem auctionBidStep_of_compiled_accept
    (auctioneer : ByteArray) (deadline : Int) (codePart bytes : ByteArray) (sp : StatefulBodySplit)
    (sig : ByteArray) (s s' : AuctionState)
    (initProps : List (String × Value)) (initialStack : StackState)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray) (inp : TxInput) (ctx : TxContext) (out : TxOutput)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hOutpIn : inp.outpoint = s.outpoint)
    (hTxid : inp.prevTxid.size = 32)
    (hPrevPot : inp.prevSatoshis.toNat = s.potSatoshis.toNat)
    (hPrevLt : inp.prevSatoshis.toNat < 2 ^ 63)
    (hOut : tx.outputs[inputIdx]? = some out)
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x43 = some ctx)
    (hWF : checkSContractASTWF (shippedAuctionContract auctioneer deadline) = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract (shippedAuctionContract auctioneer deadline)) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract (shippedAuctionContract auctioneer deadline)) = .ok bytes)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionBidMethod).body = some sp)
    (hUses : methodUsesCodePart (lowerStatefulContract (shippedAuctionContract auctioneer deadline)).methods
      (shippedAuctionContract auctioneer deadline).properties
      (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionBidMethod) = true)
    (hFlag : pushTxFlagByte sp.flag = 67)
    (hEcdsa : EcdsaVerifySoundForTxHash ecdsaVerify 0x43 (ANF.Eval.Crypto.hash256 (TxContext.buildPreimage ctx)))
    (hTxBound : AuthBackendTxBound ecdsaVerify)
    (hEntry : StatefulEntryInv (lowerStatefulContract (shippedAuctionContract auctioneer deadline))
      (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionBidMethod) true codePart
      [("sig", .tBytes), ("bidder", .tBytes), ("bidAmount", .tInt), ("_newAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("bidder", .vBytes s'.highestBidder),
                   ("bidAmount", .vBigint s'.highestBid), ("_newAmount", .vBigint s'.potSatoshis),
                   ("txPreimage", .vBytes (TxContext.buildPreimage ctx))],
        props := initProps, txCtx := encodeTxAuthKey tx inputIdx scriptCode 0x43 }
      initialStack)
    (hAccept : scriptAccepts (Pipeline.Soundness.runParsedBytes bytes
      { initialStack with stack := .vBigint 0 :: initialStack.stack }) = true)
    (hMatchState : deserializeStateChecked (shippedAuctionContract auctioneer deadline).properties true codePart
      (TxContext.buildPreimage ctx) =
      .ok [("highestBidder", .vBytes s.highestBidder), ("highestBid", .vBigint s.highestBid)])
    (hMatchPot : decodeMinimalLE ((TxContext.buildPreimage ctx).extract
      ((TxContext.buildPreimage ctx).size - 52) ((TxContext.buildPreimage ctx).size - 44)) = s.potSatoshis)
    (hOutpOut : s'.outpoint = { txid := txidOf tx, vout := UInt32.ofNat inputIdx })
    (hAmtNonNeg : 0 ≤ s'.potSatoshis) (hAmtLt : s'.potSatoshis < (2 ^ 63 : Nat))
    (hBidNonNeg : 0 ≤ s'.highestBid)
    (hCodeLt : codePart.size + 42 < 2 ^ 63) (hOutScrLt : out.lockingScript.size < 2 ^ 64)
    (hCF : ∀ a, Hash256CollisionFreeAt a (serializeOutput out)) :
    AuctionBidStep auctioneer deadline codePart s s' := by
  have hRealPre : serializeBip143Preimage tx inputIdx scriptCode 0x43 = some (TxContext.buildPreimage ctx) := by
    unfold serializeBip143Preimage; rw [hCtx]; rfl
  have hOracle : PushTxOracleConsistentFor (encodeTxAuthKey tx inputIdx scriptCode 0x43) 67 :=
    (pushTxOracleConsistentFor_of_txBound ecdsaVerify tx inputIdx scriptCode 0x43
      (TxContext.buildPreimage ctx) (by decide) hEcdsa hTxBound hRealPre).1
  have hSpec := shippedAuction_bid_compiled_accept_implies_spec auctioneer deadline codePart bytes sp
    sig s'.highestBidder (TxContext.buildPreimage ctx) s'.highestBid s'.potSatoshis initProps initialStack
    (encodeTxAuthKey tx inputIdx scriptCode 0x43)
    hWF hVer hComp hSplit hUses hFlag hOracle hEntry hAccept
  obtain ⟨hSatsEq, _, _, _, stNew, _, _, hOutScr, hOutDec⟩ :=
    shippedAuction_bid_txOutput_exact auctioneer codePart sig s'.highestBidder deadline s'.highestBid s'.potSatoshis
      tx inputIdx scriptCode inp out ctx (encodeTxAuthKey tx inputIdx scriptCode 0x43)
      hInp hOut hTxid hCtx hSpec
      hAmtNonNeg hAmtLt hBidNonNeg hPrevLt hOutScrLt hCodeLt hCF
  exact AuctionBidStep.mk tx inputIdx scriptCode inp ctx out sig stNew
    hInp hOutpIn hTxid hPrevPot hCtx hSpec hMatchState hMatchPot hOutpOut hOut hSatsEq hOutScr hOutDec

/-- Arbitrary `k`-step outpoint-linked bidding chain of verified compiled `Auction.bid` transactions. -/
inductive AuctionBidTrace (auctioneer : ByteArray) (deadline : Int) (codePart : ByteArray) :
    Nat → AuctionState → AuctionState → Prop where
  | refl (s : AuctionState) : AuctionBidTrace auctioneer deadline codePart 0 s s
  | step {k : Nat} {s0 s1 s2 : AuctionState}
      (hTrace : AuctionBidTrace auctioneer deadline codePart k s0 s1)
      (hStep : AuctionBidStep auctioneer deadline codePart s1 s2) :
      AuctionBidTrace auctioneer deadline codePart (k + 1) s0 s2

/-- **Wave 69 Headline Theorem 2a (`Auction` Arbitrary `k`-Step Outpoint-Linked Monotonic Bidding & Pot Growth):**
After ANY `k`-step chain of outpoint-linked accepted compiled `Auction.bid` transactions from `s₀` to `sₖ`:
1. `sₖ.highestBid ≥ s₀.highestBid + k` (strict monotonicity across arbitrary chain length `k`), AND
2. `sₖ.potSatoshis ≥ s₀.potSatoshis + k * (s₀.highestBid + 1)` (cumulative N-027 pot growth)! -/
theorem auctionBidTrace_strictly_increasing
    {auctioneer : ByteArray} {deadline : Int} {codePart : ByteArray}
    {k : Nat} {s0 sK : AuctionState}
    (hTrace : AuctionBidTrace auctioneer deadline codePart k s0 sK) :
    sK.highestBid ≥ s0.highestBid + (k : Int) ∧
    sK.potSatoshis ≥ s0.potSatoshis + (k : Int) * (s0.highestBid + 1) := by
  induction hTrace with
  | refl s =>
      simp
  | @step m s0 s1 s2 _ hStep ih =>
      obtain ⟨hBid, hPot, _⟩ := auctionBidStep_monotone hStep
      obtain ⟨ihBid, ihPot⟩ := ih
      have hSucc : ((m + 1 : Nat) : Int) = (m : Int) + 1 := Int.natCast_succ m
      have hNextBid : s2.highestBid ≥ s0.highestBid + ((m + 1 : Nat) : Int) := by omega
      have hS2Ge : s2.highestBid ≥ s0.highestBid + 1 := by omega
      have hMul : ((m + 1 : Nat) : Int) * (s0.highestBid + 1) =
          (m : Int) * (s0.highestBid + 1) + (s0.highestBid + 1) := by
        rw [hSucc, Int.add_mul, Int.one_mul]
      refine ⟨hNextBid, ?_⟩
      omega

/-- **Wave 69/71 Headline Theorem 2b (`Auction` Full Outpoint-Linked `k`-Bid + Terminal `close` Lifecycle Invariant, Multi-Tx `AuthBackendTxBound`):**
Composes ANY `k`-step outpoint-linked compiled `Auction.bid` chain (`s₀ →* sₖ`, including `k = 0`)
with an accepted compiled terminal `Auction.close` transaction `closeTx` whose input
`closeTx.inputs[closeInputIdx]` **literally spends `sK.outpoint`** with `closeInp.prevSatoshis.toNat = sK.potSatoshis.toNat`:
1. The final winning bid is strictly at least `s₀.highestBid + k` and the pot grew by at least
   `k * (s₀.highestBid + 1)`,
2. `closeTx.inputs[closeInputIdx]` spends `sK.outpoint` carrying `sK.potSatoshis`,
3. Terminal `close` is authorized by `auctioneer` directly under `txBoundVerifySigAt ecdsaVerify closeTx closeInputIdx closeScriptCode closeSig auctioneer = true`
   (NO legacy global single-tx `PushTxOracleConsistent`!), AND
4. Block-height timelock is enforced (`deadline ≤ locktime < 500000000 ∧ sequence ≠ 0xffffffff`)! -/
theorem auctionLifecycle_close_after_k_bids
    {auctioneer : ByteArray} {deadline : Int} {codePart bytes : ByteArray}
    {k : Nat} {s0 sK : AuctionState}
    (hBids : AuctionBidTrace auctioneer deadline codePart k s0 sK)
    (closeTx : SpendingTx) (closeInputIdx : Nat) (closeScriptCode : ByteArray)
    (closeInp : TxInput) (closeCtx : TxContext)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (spClose : StatefulBodySplit) (closeSig : ByteArray)
    (initProps : List (String × Value)) (closeStack : StackState)
    (hCloseInp : closeTx.inputs[closeInputIdx]? = some closeInp)
    (hCloseOutp : closeInp.outpoint = sK.outpoint)
    (hClosePot : closeInp.prevSatoshis.toNat = sK.potSatoshis.toNat)
    (hCloseCtx : txContextOfSpendingTx closeTx closeInputIdx closeScriptCode 0x41 = some closeCtx)
    (hWF : checkSContractASTWF (shippedAuctionContract auctioneer deadline) = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract (shippedAuctionContract auctioneer deadline)) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract (shippedAuctionContract auctioneer deadline)) = .ok bytes)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionCloseMethod).body = some spClose)
    (hUses : methodUsesCodePart (lowerStatefulContract (shippedAuctionContract auctioneer deadline)).methods
      (shippedAuctionContract auctioneer deadline).properties
      (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionCloseMethod) = false)
    (hFlag : pushTxFlagByte spClose.flag = 65)
    (hEcdsa : EcdsaVerifySoundForTxHash ecdsaVerify 0x41 (ANF.Eval.Crypto.hash256 (TxContext.buildPreimage closeCtx)))
    (hTxBound : AuthBackendTxBound ecdsaVerify)
    (hEntry : StatefulEntryInv (lowerStatefulContract (shippedAuctionContract auctioneer deadline))
      (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionCloseMethod) false codePart
      [("sig", .tBytes), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes closeSig), ("txPreimage", .vBytes (TxContext.buildPreimage closeCtx))],
        props := initProps, txCtx := encodeTxAuthKey closeTx closeInputIdx closeScriptCode 0x41 }
      closeStack)
    (hAuctProp : (initProps.find? (·.1 == "auctioneer")).map Prod.snd = some (.vBytes auctioneer))
    (hDeadProp : (initProps.find? (·.1 == "deadline")).map Prod.snd = some (.vBigint deadline))
    (hCloseAccept : scriptAccepts (Pipeline.Soundness.runParsedBytes bytes
      { closeStack with stack := .vBigint 1 :: closeStack.stack }) = true) :
    sK.highestBid ≥ s0.highestBid + (k : Int) ∧
    sK.potSatoshis ≥ s0.potSatoshis + (k : Int) * (s0.highestBid + 1) ∧
    closeTx.inputs[closeInputIdx]? = some closeInp ∧
    txContextOfSpendingTx closeTx closeInputIdx closeScriptCode 0x41 = some closeCtx ∧
    closeInp.outpoint = sK.outpoint ∧
    closeInp.prevSatoshis.toNat = sK.potSatoshis.toNat ∧
    txBoundVerifySigAt ecdsaVerify closeTx closeInputIdx closeScriptCode closeSig auctioneer = true ∧
    ShippedAuctionCloseSpec auctioneer deadline (TxContext.buildPreimage closeCtx) closeSig
      (encodeTxAuthKey closeTx closeInputIdx closeScriptCode 0x41) := by
  have hRealPre : serializeBip143Preimage closeTx closeInputIdx closeScriptCode 0x41 =
      some (TxContext.buildPreimage closeCtx) := by
    unfold serializeBip143Preimage; rw [hCloseCtx]; rfl
  have hOracle : PushTxOracleConsistentFor (encodeTxAuthKey closeTx closeInputIdx closeScriptCode 0x41) 65 :=
    (pushTxOracleConsistentFor_of_txBound ecdsaVerify closeTx closeInputIdx closeScriptCode 0x41
      (TxContext.buildPreimage closeCtx) (by decide) hEcdsa hTxBound hRealPre).1
  let ⟨hBid, hPot⟩ := auctionBidTrace_strictly_increasing hBids
  let hClose := shippedAuction_close_compiled_accept_implies_spec auctioneer deadline codePart bytes
    spClose closeSig (TxContext.buildPreimage closeCtx) initProps closeStack
    (encodeTxAuthKey closeTx closeInputIdx closeScriptCode 0x41)
    hWF hVer hComp hSplit hUses hFlag hOracle hEntry hAuctProp hDeadProp hCloseAccept
  have hSigTx : txBoundVerifySigAt ecdsaVerify closeTx closeInputIdx closeScriptCode closeSig auctioneer = true := by
    have hSig := hClose.2.2.2.1
    rw [hTxBound.checkSigTx_eq, decodeTxAuthKey?_encodeTxAuthKey] at hSig
    exact hSig
  exact ⟨hBid, hPot, hCloseInp, hCloseCtx, hCloseOutp, hClosePot, hSigTx, hClose⟩

/-- **Wave 69/71 Explicit `k = 0` Corollary (`auctionLifecycle_close_at_zero_bids`, Multi-Tx `AuthBackendTxBound`):**
An auction with zero bids (`k = 0`, closing the initial UTXO `s0.outpoint` directly after `deadline`)
is authorized by `auctioneer` directly under `txBoundVerifySigAt ecdsaVerify` with block-height timelock
enforced and spends `s0.outpoint` directly! -/
theorem auctionLifecycle_close_at_zero_bids
    {auctioneer : ByteArray} {deadline : Int} {codePart bytes : ByteArray}
    (s0 : AuctionState)
    (closeTx : SpendingTx) (closeInputIdx : Nat) (closeScriptCode : ByteArray)
    (closeInp : TxInput) (closeCtx : TxContext)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (spClose : StatefulBodySplit) (closeSig : ByteArray)
    (initProps : List (String × Value)) (closeStack : StackState)
    (hCloseInp : closeTx.inputs[closeInputIdx]? = some closeInp)
    (hCloseOutp : closeInp.outpoint = s0.outpoint)
    (hClosePot : closeInp.prevSatoshis.toNat = s0.potSatoshis.toNat)
    (hCloseCtx : txContextOfSpendingTx closeTx closeInputIdx closeScriptCode 0x41 = some closeCtx)
    (hWF : checkSContractASTWF (shippedAuctionContract auctioneer deadline) = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract (shippedAuctionContract auctioneer deadline)) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract (shippedAuctionContract auctioneer deadline)) = .ok bytes)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionCloseMethod).body = some spClose)
    (hUses : methodUsesCodePart (lowerStatefulContract (shippedAuctionContract auctioneer deadline)).methods
      (shippedAuctionContract auctioneer deadline).properties
      (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionCloseMethod) = false)
    (hFlag : pushTxFlagByte spClose.flag = 65)
    (hEcdsa : EcdsaVerifySoundForTxHash ecdsaVerify 0x41 (ANF.Eval.Crypto.hash256 (TxContext.buildPreimage closeCtx)))
    (hTxBound : AuthBackendTxBound ecdsaVerify)
    (hEntry : StatefulEntryInv (lowerStatefulContract (shippedAuctionContract auctioneer deadline))
      (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionCloseMethod) false codePart
      [("sig", .tBytes), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes closeSig), ("txPreimage", .vBytes (TxContext.buildPreimage closeCtx))],
        props := initProps, txCtx := encodeTxAuthKey closeTx closeInputIdx closeScriptCode 0x41 }
      closeStack)
    (hAuctProp : (initProps.find? (·.1 == "auctioneer")).map Prod.snd = some (.vBytes auctioneer))
    (hDeadProp : (initProps.find? (·.1 == "deadline")).map Prod.snd = some (.vBigint deadline))
    (hCloseAccept : scriptAccepts (Pipeline.Soundness.runParsedBytes bytes
      { closeStack with stack := .vBigint 1 :: closeStack.stack }) = true) :
    closeTx.inputs[closeInputIdx]? = some closeInp ∧
    txContextOfSpendingTx closeTx closeInputIdx closeScriptCode 0x41 = some closeCtx ∧
    closeInp.outpoint = s0.outpoint ∧
    closeInp.prevSatoshis.toNat = s0.potSatoshis.toNat ∧
    txBoundVerifySigAt ecdsaVerify closeTx closeInputIdx closeScriptCode closeSig auctioneer = true ∧
    ShippedAuctionCloseSpec auctioneer deadline (TxContext.buildPreimage closeCtx) closeSig
      (encodeTxAuthKey closeTx closeInputIdx closeScriptCode 0x41) :=
  let ⟨_, _, hIn, hCx, hOp, hPot, hSigTx, hClose⟩ :=
    auctionLifecycle_close_after_k_bids (AuctionBidTrace.refl s0)
      closeTx closeInputIdx closeScriptCode closeInp closeCtx ecdsaVerify spClose closeSig initProps closeStack
      hCloseInp hCloseOutp hClosePot hCloseCtx hWF hVer hComp hSplit hUses hFlag hEcdsa hTxBound
      hEntry hAuctProp hDeadProp hCloseAccept
  ⟨hIn, hCx, hOp, hPot, hSigTx, hClose⟩

/-! ## Part 2b (Wave 108, Audit F9): Ledger-Aware Disjointness & Multi-Input Merge with Fee Inputs

Closes Audit F9's two FungibleToken protocol gaps:
1. **`PoolUntouchedByTx`:** Explicitly guarantees that NO other input in `tx.inputs` spends any
   untouched token UTXO in `pL`, `pM`, or `pR`.
2. **Arbitrary extra fee inputs in `merge` (`tx.inputs = i0 :: i1 :: feeInputs`):** Generalizes
   `ftMergeSpec_derives_slots_and_otherBalance` and `FtPoolStep.merge` from exactly 2 inputs
   `[i0, i1]` to `i0 :: i1 :: feeInputs` (matching shipped `FungibleTokenExample.merge`'s
   `len(allPrevouts) >= 72` guard!) and proves `ftLedgerTrace_supply_conserved`. -/

/-- Wave 108 (F9): No transaction input outside `spent` spends any untouched token UTXO in `untouched`. -/
def PoolUntouchedByTx (tx : SpendingTx) (spent : List Outpoint) (untouched : List FtUtxo) : Prop :=
  ∀ inp ∈ tx.inputs, inp.outpoint ∉ spent → ∀ w ∈ untouched, inp.outpoint ≠ w.outpoint

/-- Wave 108 (F9): Extraction of the first two 36-byte outpoints from `serializeAllPrevouts`
even when arbitrary trailing fee inputs `feeInputs` are appended! -/
theorem serializeAllPrevouts_extract_pair_with_fees
    (i0 i1 : TxInput) (feeInputs : List TxInput)
    (h0 : i0.prevTxid.size = 32) (h1 : i1.prevTxid.size = 32) :
    (serializeAllPrevouts (i0 :: i1 :: feeInputs)).extract 0 36 = serializeOutpoint i0 ∧
    (serializeAllPrevouts (i0 :: i1 :: feeInputs)).extract 36 72 = serializeOutpoint i1 := by
  have hSz0 : (serializeOutpoint i0).size = 36 := by
    unfold serializeOutpoint; rw [ByteArray.size_append, h0, encodeUInt32LE_size_mt]
  have hSz1 : (serializeOutpoint i1).size = 36 := by
    unfold serializeOutpoint; rw [ByteArray.size_append, h1, encodeUInt32LE_size_mt]
  have hSer : serializeAllPrevouts (i0 :: i1 :: feeInputs) =
      serializeOutpoint i0 ++ serializeOutpoint i1 ++ serializeAllPrevouts feeInputs := by
    simp [serializeAllPrevouts, ByteArray.append_assoc]
  constructor
  · have hEq : serializeAllPrevouts (i0 :: i1 :: feeInputs) =
        ByteArray.empty ++ serializeOutpoint i0 ++ (serializeOutpoint i1 ++ serializeAllPrevouts feeInputs) := by
      rw [hSer]; simp [ByteArray.append_assoc]
    rw [hEq]
    have hA : (0 : Nat) = ByteArray.empty.size := rfl
    have hB : (36 : Nat) = ByteArray.empty.size + (serializeOutpoint i0).size := by rw [hSz0]; rfl
    rw [hA, hB]
    exact byteArray_extract_mid_mt ByteArray.empty (serializeOutpoint i0) _
  · rw [hSer]
    have hA : (36 : Nat) = (serializeOutpoint i0).size := hSz0.symm
    have hB : (72 : Nat) = (serializeOutpoint i0).size + (serializeOutpoint i1).size := by rw [hSz0, hSz1]
    rw [hA, hB]
    exact byteArray_extract_mid_mt (serializeOutpoint i0) (serializeOutpoint i1) (serializeAllPrevouts feeInputs)

/-- **Wave 108 (Audit F9) Merge Derivation with Arbitrary Extra Fee Inputs (`tx.inputs = i0 :: i1 :: feeInputs`):**
Generalizes `ftMergeSpec_derives_slots_and_otherBalance` to arbitrary fee-paying merge transactions
with `feeInputs : List TxInput` (matching shipped `FungibleTokenExample.merge`'s `len(allPrevouts) >= 72`). -/
theorem ftMergeSpec_with_feeInputs_derives_slots_and_otherBalance
    (tokenId codePart : ByteArray) (u1 u2 : FtUtxo)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray)
    (i0 i1 inp : TxInput) (feeInputs : List TxInput) (ctx : TxContext)
    (sig allPrevouts otherParentTx changePkh stMerged : ByteArray)
    (otherBalance outputSatoshis changeAmount slot1 slot2 : Int)
    (parentTx2 : SpendingTx) (out2 : TxOutput) (st2 : ByteArray)
    (hInputs : tx.inputs = i0 :: i1 :: feeInputs)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hTx0 : i0.prevTxid.size = 32) (hTx1 : i1.prevTxid.size = 32)
    (hDist : u1.outpoint ≠ u2.outpoint)
    (hLink : (inp = i0 ∧ i0.outpoint = u1.outpoint ∧ i1.outpoint = u2.outpoint) ∨
             (inp = i1 ∧ i0.outpoint = u2.outpoint ∧ i1.outpoint = u1.outpoint))
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx)
    (hSpec : ShippedFtMergeSpec (shippedFungibleTokenContract tokenId).properties
      tokenId codePart (TxContext.buildPreimage ctx) sig allPrevouts otherParentTx changePkh
      otherBalance outputSatoshis changeAmount
      (encodeTxAuthKey tx inputIdx scriptCode 0x41))
    (hMatchIn : deserializeStateChecked (shippedFungibleTokenContract tokenId).properties true codePart
      (TxContext.buildPreimage ctx) =
      .ok [("owner", .vBytes u1.owner), ("balance", .vBigint u1.balance), ("mergeBalance", .vBigint u1.mergeBalance)])
    (hPrevCF : Hash256CollisionFreeAt allPrevouts (serializeAllPrevouts tx.inputs))
    (hParentTxid : u2.outpoint.txid = txidOf parentTx2)
    (hParentCF : Hash256CollisionFreeAt otherParentTx (serializeSpendingTx parentTx2))
    (hP2InGe1 : 1 ≤ parentTx2.inputs.length) (hP2InLe3 : parentTx2.inputs.length ≤ 3)
    (hP2InWF : ∀ pi ∈ parentTx2.inputs, pi.prevTxid.size = 32 ∧ pi.scriptSig.size < 65536)
    (hP2OutTgt : parentTx2.outputs[u2.outpoint.vout.toNat]? = some out2)
    (hP2OutLenLt : parentTx2.outputs.length < 2 ^ 64)
    (hP2ScrsWF : ∀ o ∈ parentTx2.outputs.take (u2.outpoint.vout.toNat + 1),
      253 ≤ o.lockingScript.size ∧ o.lockingScript.size < 65536)
    (hP2Scr : out2.lockingScript = codePart ++ ByteArray.mk #[0x6a] ++ st2)
    (hP2Ser : ANF.Eval.serializeAddOutputValsChecked [.vBytes u2.owner, .vBigint u2.balance, .vBigint u2.mergeBalance]
      ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) ByteArray.empty = .ok st2)
    (hU2Bal0 : 0 ≤ u2.balance) (hU2BalLt : u2.balance < (2 ^ 63 : Nat))
    (hU2Mrg0 : 0 ≤ u2.mergeBalance) (hU2MrgLt : u2.mergeBalance < (2 ^ 63 : Nat))
    (hOut0 : tx.outputs[0]? = some {
      satoshis := UInt64.ofNat outputSatoshis.toNat
      lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stMerged })
    (hOutDec : ANF.Eval.splitFixedStateFields
      ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) stMerged =
      .ok [("owner", .vBytes u1.owner), ("balance", .vBigint slot1), ("mergeBalance", .vBigint slot2)])
    (hOutLt : outputSatoshis < (2 ^ 63 : Nat))
    (hChgNonNeg : 0 ≤ changeAmount) (hChgLt : changeAmount < (2 ^ 63 : Nat)) (hPkh20 : changePkh.size = 20)
    (hCodeLt : codePart.size + 50 < 2 ^ 63)
    (hTxOutLt : ∀ o ∈ tx.outputs, o.lockingScript.size < 2 ^ 64)
    (hOutCF : ∀ a, Hash256CollisionFreeAt a (serializeOutputs tx.outputs)) :
    u2.outpoint.vout.toNat ≤ 1 ∧
    otherBalance = u2.balance + u2.mergeBalance ∧
    ((slot1 = u1.balance + u1.mergeBalance ∧ slot2 = u2.balance + u2.mergeBalance) ∨
     (slot1 = u2.balance + u2.mergeBalance ∧ slot2 = u1.balance + u1.mergeBalance)) := by
  have hInpTxid : inp.prevTxid.size = 32 := by
    rcases hLink with ⟨rfl, _, _⟩ | ⟨rfl, _, _⟩ <;> assumption
  have hU2Tx32 : u2.outpoint.txid.size = 32 := by
    rcases hLink with ⟨_, _, h1⟩ | ⟨_, h0, _⟩
    · rw [← h1]; exact hTx1
    · rw [← h0]; exact hTx0
  have hValid := validTxContext_of_spendingTx hash256_size_32_unconditional tx inputIdx scriptCode 0x41 inp ctx hInp hInpTxid hCtx
  have hPrevHash := txContextOfSpendingTx_hashPrevouts_all tx inputIdx scriptCode inp ctx hInp hCtx
  have hExtPrev := extractHashPrevouts_buildPreimage ctx hValid
  have hOutHash := txContextOfSpendingTx_hashOutputs_all tx inputIdx scriptCode inp ctx hInp hCtx
  have hExtOut := extractOutputHash_buildPreimage ctx hValid
  have hExtOp := extractOutpoint_buildPreimage ctx hValid
  have hCtxOp : ctx.outpoint = serializeOutpoint inp := by
    unfold txContextOfSpendingTx at hCtx; rw [hInp] at hCtx
    exact congrArg TxContext.outpoint (Option.some.inj hCtx).symm
  obtain ⟨_, _, _, hSatsGe, _, _, hHP, _, oldOwner, oldBal, oldMerge, spSlot1, spSlot2, stSpec, outSpec, chgBytes,
    hDec, _, _, hVoutLe1, hOtherHash, hCompSpec, hSlotBranch, _, hSerSpec, hCsoSpec, hChgSpec, hHashOut⟩ := hSpec
  rw [hMatchIn] at hDec
  simp only [Except.ok.injEq, List.cons.injEq, Prod.mk.injEq, Value.vBytes.injEq,
    Value.vBigint.injEq, and_true, true_and] at hDec
  obtain ⟨hOwEq, hBalEq, hMrgEq⟩ := hDec
  subst hOwEq; subst hBalEq; subst hMrgEq
  rw [hExtPrev, hPrevHash] at hHP
  have hAllEq : allPrevouts = serializeAllPrevouts tx.inputs := hPrevCF hHP
  rw [hAllEq, hInputs] at hVoutLe1 hOtherHash hCompSpec hSlotBranch
  obtain ⟨hEx0, hEx1⟩ := serializeAllPrevouts_extract_pair_with_fees i0 i1 feeInputs hTx0 hTx1
  have hCompOp : (if (TxContext.buildPreimage ctx).extract 68 104 = (serializeAllPrevouts (i0 :: i1 :: feeInputs)).extract 0 36
                  then (serializeAllPrevouts (i0 :: i1 :: feeInputs)).extract 36 72
                  else (serializeAllPrevouts (i0 :: i1 :: feeInputs)).extract 0 36) = serializeOutpointStruct u2.outpoint := by
    rw [hExtOp, hCtxOp, hEx0, hEx1]
    rcases hLink with ⟨rfl, h0, h1⟩ | ⟨rfl, h0, h1⟩
    · rw [if_pos rfl, serializeOutpoint_eq_struct, h1]
    · have hNe : serializeOutpoint inp ≠ serializeOutpoint i0 := by
        intro hEq
        have hOpEq := serializeOutpoint_inj hTx1 hTx0 hEq
        rw [h1, h0] at hOpEq; exact hDist hOpEq
      rw [if_neg hNe, serializeOutpoint_eq_struct, h0]
  have hCompOpExt := serializeOutpointStruct_extracts u2.outpoint hU2Tx32
  have hVoutNatLe1 : u2.outpoint.vout.toNat ≤ 1 := by
    rw [hCompOp, hCompOpExt.2, decodeMinimalLE_encodeUInt32LE_append_zero] at hVoutLe1
    simp only [Int.ofNat_eq_natCast] at hVoutLe1; omega
  rw [hCompOp, hCompOpExt.1, hParentTxid] at hOtherHash
  rw [hCompOp, hCompOpExt.2, decodeMinimalLE_encodeUInt32LE_append_zero] at hCompSpec
  have hCompSpec' : CompanionParentOutputSpec (TxContext.buildPreimage ctx) otherParentTx u2.outpoint.vout.toNat otherBalance := hCompSpec
  have hOtherBalEq : otherBalance = u2.balance + u2.mergeBalance :=
    companionParentOutput_derives_otherBalance tokenId codePart (TxContext.buildPreimage ctx) otherParentTx
      u2.owner st2 u2.outpoint.vout.toNat otherBalance u2.balance u2.mergeBalance parentTx2 out2
      hVoutNatLe1 hCompSpec' hOtherHash hParentCF hP2InGe1 hP2InLe3 hP2InWF hP2OutTgt hP2OutLenLt
      hP2ScrsWF hP2Scr hP2Ser hU2Bal0 hU2BalLt hU2Mrg0 hU2MrgLt
  rw [hExtOut, hOutHash] at hHashOut
  have hStSpecSizeAndDec := ftState_size_and_roundtrip_mt tokenId u1.owner stSpec spSlot1 spSlot2 hSerSpec
  have hScrLt : (codePart ++ ByteArray.mk #[0x6a] ++ stSpec).size < 2 ^ 63 := by
    simp only [ByteArray.size_append, hStSpecSizeAndDec.1]; change codePart.size + 1 + 49 < 2 ^ 63; omega
  have hOutEq := computeStateOutputChecked_eq_serializeOutput codePart stSpec outSpec outputSatoshis
    (by omega) hOutLt hScrLt hCsoSpec
  have hBytesEq := hOutCF (outSpec ++ chgBytes) hHashOut
  have hOut0Spec : tx.outputs[0]? = some {
      satoshis := UInt64.ofNat outputSatoshis.toNat
      lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stSpec } := by
    by_cases hPos : changeAmount > 0
    · have hChgOk : buildChangeOutputChecked changePkh changeAmount = .ok chgBytes := by
        rcases hChgSpec with ⟨h0, _⟩ | ⟨_, hOk⟩
        · omega
        · exact hOk
      have hChgEq := buildChangeOutputChecked_eq_serializeOutput changePkh chgBytes changeAmount hPkh20 (by omega) hChgLt hChgOk
      have hSer2 : outSpec ++ chgBytes = serializeOutputs
          [{ satoshis := UInt64.ofNat outputSatoshis.toNat, lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stSpec },
           { satoshis := UInt64.ofNat changeAmount.toNat,
             lockingScript := ByteArray.mk #[0x76, 0xa9, 0x14] ++ changePkh ++ ByteArray.mk #[0x88, 0xac] }] := by
        rw [hOutEq, hChgEq]; simp only [serializeOutputs, byteArray_append_empty_mt]; rfl
      rw [hSer2] at hBytesEq
      have hP2pkhSz : (ByteArray.mk #[0x76, 0xa9, 0x14] ++ changePkh ++ ByteArray.mk #[0x88, 0xac]).size = 25 := by
        simp only [ByteArray.size_append, hPkh20]; rfl
      have hTxOuts := (serializeOutputs_inj _ tx.outputs (fun o ho => by
        simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
        rcases ho with rfl | rfl
        · dsimp only; omega
        · dsimp only; rw [hP2pkhSz]; decide) hTxOutLt hBytesEq).symm
      rw [hTxOuts]; rfl
    · have hChgE : chgBytes = ByteArray.empty := by
        rcases hChgSpec with ⟨_, hE⟩ | ⟨hGt, _⟩
        · exact hE
        · omega
      have hSer1 : outSpec ++ chgBytes = serializeOutputs
          [{ satoshis := UInt64.ofNat outputSatoshis.toNat, lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stSpec }] := by
        rw [hChgE, byteArray_append_empty_mt, hOutEq]; simp only [serializeOutputs, byteArray_append_empty_mt]
      rw [hSer1] at hBytesEq
      have hTxOuts := (serializeOutputs_inj _ tx.outputs (fun o ho => by
        simp only [List.mem_singleton] at ho; subst ho; dsimp only; omega) hTxOutLt hBytesEq).symm
      rw [hTxOuts]; rfl
  rw [hOut0] at hOut0Spec
  have hScrEq : codePart ++ ByteArray.mk #[0x6a] ++ stMerged = codePart ++ ByteArray.mk #[0x6a] ++ stSpec :=
    congrArg TxOutput.lockingScript (Option.some.inj hOut0Spec)
  have hStEq : stMerged = stSpec :=
    (byteArray_append_eq_of_size_eq_mt (rfl : (codePart ++ ByteArray.mk #[0x6a]).size = (codePart ++ ByteArray.mk #[0x6a]).size) hScrEq).2
  subst hStEq
  rw [hStSpecSizeAndDec.2] at hOutDec
  simp only [Except.ok.injEq, List.cons.injEq, Prod.mk.injEq,
    Value.vBigint.injEq, and_true, true_and] at hOutDec
  obtain ⟨hS1Eq, hS2Eq⟩ := hOutDec
  subst hS1Eq; subst hS2Eq
  rw [hOtherBalEq] at hSlotBranch
  refine ⟨hVoutNatLe1, hOtherBalEq, ?_⟩
  rcases hSlotBranch with ⟨_, h1, h2⟩ | ⟨_, _, h1, h2⟩
  · exact Or.inl ⟨h1, h2⟩
  · exact Or.inr ⟨h1, h2⟩

/-- **Wave 111B (Audit F9 — Unique-Outpoint Pool Invariant):**
Every live UTXO in the pool has a pairwise distinct outpoint (ruling out duplicate-outpoint
double-spend illusions in the pool representation). -/
def PoolUniqueOutpoints (pool : List FtUtxo) : Prop :=
  pool.Pairwise (fun a b => a.outpoint ≠ b.outpoint)

/-- **Wave 111B Ledger-Aware Transaction-Indexed `FtLedgerStep` (Audit F9):**
Eliminates the legacy unlinked `poolStep` wrapper completely! Every single pool transition is
directly indexed by its concrete `SpendingTx` (`tx`), mandates `PoolUntouchedByTx tx spent untouched`
directly over the EXACT untouched pool slice (`pL ++ pR` or `pL ++ pM ++ pR`) and spent outpoint(s),
enforces fresh `txidOf tx` disjointness from all surviving pool outpoints (`hFresh`), and supports
arbitrary trailing fee inputs `tx.inputs = i0 :: i1 :: feeInputs` in `mergeWithFees`! -/
inductive FtLedgerStep (tokenId codePart : ByteArray) :
    SpendingTx → List FtUtxo → List FtUtxo → Prop where
  | send
      (pL pR : List FtUtxo) (u : FtUtxo)
      (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray) (inp : TxInput) (ctx : TxContext)
      (sig to changePkh stOut : ByteArray) (outputSatoshis changeAmount : Int)
      (hInp : tx.inputs[inputIdx]? = some inp)
      (hOutp : inp.outpoint = u.outpoint)
      (hDisj : PoolUntouchedByTx tx [u.outpoint] (pL ++ pR))
      (hFresh : ∀ w ∈ pL ++ pR, w.outpoint.txid ≠ txidOf tx)
      (hTxid : inp.prevTxid.size = 32)
      (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx)
      (hSpec : ShippedFtSendSpec (shippedFungibleTokenContract tokenId).properties
        codePart (TxContext.buildPreimage ctx) sig to changePkh outputSatoshis changeAmount
        (encodeTxAuthKey tx inputIdx scriptCode 0x41))
      (hMatchIn : deserializeStateChecked (shippedFungibleTokenContract tokenId).properties true codePart
        (TxContext.buildPreimage ctx) =
        .ok [("owner", .vBytes u.owner), ("balance", .vBigint u.balance), ("mergeBalance", .vBigint u.mergeBalance)])
      (hOut0 : tx.outputs[0]? = some {
        satoshis := UInt64.ofNat outputSatoshis.toNat
        lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stOut })
      (hOutDec : ANF.Eval.splitFixedStateFields
        ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) stOut =
        .ok [("owner", .vBytes to), ("balance", .vBigint (u.balance + u.mergeBalance)), ("mergeBalance", .vBigint 0)]) :
      FtLedgerStep tokenId codePart tx
        (pL ++ [u] ++ pR)
        (pL ++ [{ outpoint := { txid := txidOf tx, vout := 0 }, owner := to,
                  balance := u.balance + u.mergeBalance, mergeBalance := 0, satoshis := outputSatoshis }] ++ pR)
  | transferFull
      (pL pR : List FtUtxo) (u : FtUtxo)
      (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray) (inp : TxInput) (ctx : TxContext)
      (sig to changePkh stOut : ByteArray) (amount outputSatoshis changeAmount : Int)
      (hInp : tx.inputs[inputIdx]? = some inp)
      (hOutp : inp.outpoint = u.outpoint)
      (hDisj : PoolUntouchedByTx tx [u.outpoint] (pL ++ pR))
      (hFresh : ∀ w ∈ pL ++ pR, w.outpoint.txid ≠ txidOf tx)
      (hTxid : inp.prevTxid.size = 32)
      (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx)
      (hSpec : ShippedFtTransferSpec (shippedFungibleTokenContract tokenId).properties
        codePart (TxContext.buildPreimage ctx) sig to changePkh amount outputSatoshis changeAmount
        (encodeTxAuthKey tx inputIdx scriptCode 0x41))
      (hMatchIn : deserializeStateChecked (shippedFungibleTokenContract tokenId).properties true codePart
        (TxContext.buildPreimage ctx) =
        .ok [("owner", .vBytes u.owner), ("balance", .vBigint u.balance), ("mergeBalance", .vBigint u.mergeBalance)])
      (hFull : amount = u.balance + u.mergeBalance)
      (hOut0 : tx.outputs[0]? = some {
        satoshis := UInt64.ofNat outputSatoshis.toNat
        lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stOut })
      (hOutDec : ANF.Eval.splitFixedStateFields
        ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) stOut =
        .ok [("owner", .vBytes to), ("balance", .vBigint amount), ("mergeBalance", .vBigint 0)]) :
      FtLedgerStep tokenId codePart tx
        (pL ++ [u] ++ pR)
        (pL ++ [{ outpoint := { txid := txidOf tx, vout := 0 }, owner := to,
                  balance := amount, mergeBalance := 0, satoshis := outputSatoshis }] ++ pR)
  | transferSplit
      (pL pR : List FtUtxo) (u : FtUtxo)
      (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray) (inp : TxInput) (ctx : TxContext)
      (sig to changePkh stRecip stRem : ByteArray) (amount outputSatoshis changeAmount : Int)
      (hInp : tx.inputs[inputIdx]? = some inp)
      (hOutp : inp.outpoint = u.outpoint)
      (hDisj : PoolUntouchedByTx tx [u.outpoint] (pL ++ pR))
      (hFresh : ∀ w ∈ pL ++ pR, w.outpoint.txid ≠ txidOf tx)
      (hTxid : inp.prevTxid.size = 32)
      (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx)
      (hSpec : ShippedFtTransferSpec (shippedFungibleTokenContract tokenId).properties
        codePart (TxContext.buildPreimage ctx) sig to changePkh amount outputSatoshis changeAmount
        (encodeTxAuthKey tx inputIdx scriptCode 0x41))
      (hMatchIn : deserializeStateChecked (shippedFungibleTokenContract tokenId).properties true codePart
        (TxContext.buildPreimage ctx) =
        .ok [("owner", .vBytes u.owner), ("balance", .vBigint u.balance), ("mergeBalance", .vBigint u.mergeBalance)])
      (hSplit : amount < u.balance + u.mergeBalance)
      (hOut0 : tx.outputs[0]? = some {
        satoshis := UInt64.ofNat outputSatoshis.toNat
        lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stRecip })
      (hOut1 : tx.outputs[1]? = some {
        satoshis := UInt64.ofNat outputSatoshis.toNat
        lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stRem })
      (hDec0 : ANF.Eval.splitFixedStateFields
        ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) stRecip =
        .ok [("owner", .vBytes to), ("balance", .vBigint amount), ("mergeBalance", .vBigint 0)])
      (hDec1 : ANF.Eval.splitFixedStateFields
        ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) stRem =
        .ok [("owner", .vBytes u.owner), ("balance", .vBigint (u.balance + u.mergeBalance - amount)), ("mergeBalance", .vBigint 0)]) :
      FtLedgerStep tokenId codePart tx
        (pL ++ [u] ++ pR)
        (pL ++
          [ { outpoint := { txid := txidOf tx, vout := 0 }, owner := to,
              balance := amount, mergeBalance := 0, satoshis := outputSatoshis }
          , { outpoint := { txid := txidOf tx, vout := 1 }, owner := u.owner,
              balance := u.balance + u.mergeBalance - amount, mergeBalance := 0, satoshis := outputSatoshis } ] ++
          pR)
  | mergeWithFees
      (pL pM pR : List FtUtxo) (u1 u2 : FtUtxo)
      (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray)
      (i0 i1 inp : TxInput) (feeInputs : List TxInput) (ctx : TxContext)
      (sig allPrevouts otherParentTx changePkh stMerged : ByteArray)
      (otherBalance outputSatoshis changeAmount slot1 slot2 : Int)
      (parentTx2 : SpendingTx) (out2 : TxOutput) (st2 : ByteArray)
      (hInputs : tx.inputs = i0 :: i1 :: feeInputs)
      (hDisj : PoolUntouchedByTx tx [u1.outpoint, u2.outpoint] (pL ++ pM ++ pR))
      (hFresh : ∀ w ∈ pL ++ pM ++ pR, w.outpoint.txid ≠ txidOf tx)
      (hInp : tx.inputs[inputIdx]? = some inp)
      (hTx0 : i0.prevTxid.size = 32) (hTx1 : i1.prevTxid.size = 32)
      (hDist : u1.outpoint ≠ u2.outpoint)
      (hLink : (inp = i0 ∧ i0.outpoint = u1.outpoint ∧ i1.outpoint = u2.outpoint) ∨
               (inp = i1 ∧ i0.outpoint = u2.outpoint ∧ i1.outpoint = u1.outpoint))
      (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx)
      (hSpec : ShippedFtMergeSpec (shippedFungibleTokenContract tokenId).properties
        tokenId codePart (TxContext.buildPreimage ctx) sig allPrevouts otherParentTx changePkh
        otherBalance outputSatoshis changeAmount
        (encodeTxAuthKey tx inputIdx scriptCode 0x41))
      (hMatchIn : deserializeStateChecked (shippedFungibleTokenContract tokenId).properties true codePart
        (TxContext.buildPreimage ctx) =
        .ok [("owner", .vBytes u1.owner), ("balance", .vBigint u1.balance), ("mergeBalance", .vBigint u1.mergeBalance)])
      (hPrevCF : Hash256CollisionFreeAt allPrevouts (serializeAllPrevouts tx.inputs))
      (hParentTxid : u2.outpoint.txid = txidOf parentTx2)
      (hParentCF : Hash256CollisionFreeAt otherParentTx (serializeSpendingTx parentTx2))
      (hP2InGe1 : 1 ≤ parentTx2.inputs.length) (hP2InLe3 : parentTx2.inputs.length ≤ 3)
      (hP2InWF : ∀ pi ∈ parentTx2.inputs, pi.prevTxid.size = 32 ∧ pi.scriptSig.size < 65536)
      (hP2OutTgt : parentTx2.outputs[u2.outpoint.vout.toNat]? = some out2)
      (hP2OutLenLt : parentTx2.outputs.length < 2 ^ 64)
      (hP2ScrsWF : ∀ o ∈ parentTx2.outputs.take (u2.outpoint.vout.toNat + 1),
        253 ≤ o.lockingScript.size ∧ o.lockingScript.size < 65536)
      (hP2Scr : out2.lockingScript = codePart ++ ByteArray.mk #[0x6a] ++ st2)
      (hP2Ser : ANF.Eval.serializeAddOutputValsChecked [.vBytes u2.owner, .vBigint u2.balance, .vBigint u2.mergeBalance]
        ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) ByteArray.empty = .ok st2)
      (hU2Bal0 : 0 ≤ u2.balance) (hU2BalLt : u2.balance < (2 ^ 63 : Nat))
      (hU2Mrg0 : 0 ≤ u2.mergeBalance) (hU2MrgLt : u2.mergeBalance < (2 ^ 63 : Nat))
      (hOut0 : tx.outputs[0]? = some {
        satoshis := UInt64.ofNat outputSatoshis.toNat
        lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stMerged })
      (hOutDec : ANF.Eval.splitFixedStateFields
        ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) stMerged =
        .ok [("owner", .vBytes u1.owner), ("balance", .vBigint slot1), ("mergeBalance", .vBigint slot2)])
      (hOutLt : outputSatoshis < (2 ^ 63 : Nat))
      (hChgNonNeg : 0 ≤ changeAmount) (hChgLt : changeAmount < (2 ^ 63 : Nat)) (hPkh20 : changePkh.size = 20)
      (hCodeLt : codePart.size + 50 < 2 ^ 63)
      (hTxOutLt : ∀ o ∈ tx.outputs, o.lockingScript.size < 2 ^ 64)
      (hOutCF : ∀ a, Hash256CollisionFreeAt a (serializeOutputs tx.outputs)) :
      FtLedgerStep tokenId codePart tx
        (pL ++ [u1] ++ pM ++ [u2] ++ pR)
        (pL ++ [{ outpoint := { txid := txidOf tx, vout := 0 }, owner := u1.owner,
                  balance := slot1, mergeBalance := slot2, satoshis := outputSatoshis }] ++ pM ++ pR)

theorem ftLedgerStep_supply_conserved {tokenId codePart : ByteArray} {tx : SpendingTx} {p1 p2 : List FtUtxo}
    (hStep : FtLedgerStep tokenId codePart tx p1 p2) :
    poolTotalSupply p2 = poolTotalSupply p1 := by
  cases hStep with
  | send pL pR u _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ =>
      simp only [poolTotalSupply_append, poolTotalSupply_singleton, FtUtxo.total]
      omega
  | transferFull pL pR u _ _ _ _ _ _ _ _ _ _ amount _ _ _ _ _ _ _ _ _ hFull _ _ =>
      simp only [poolTotalSupply_append, poolTotalSupply_singleton, FtUtxo.total]
      omega
  | transferSplit pL pR u _ _ _ _ _ _ _ _ _ _ _ amount _ _ _ _ _ _ _ _ _ _ _ _ _ _ =>
      simp only [poolTotalSupply_append, poolTotalSupply, FtUtxo.total]
      omega
  | mergeWithFees pL pM pR u1 u2 tx inputIdx scriptCode i0 i1 inp feeInputs ctx
      sig allPrevouts otherParentTx changePkh stMerged
      otherBalance outputSatoshis changeAmount slot1 slot2 parentTx2 out2 st2
      hInputs _ _ hInp hTx0 hTx1 hDist hLink hCtx hSpec hMatchIn hPrevCF
      hParentTxid hParentCF hP2InGe1 hP2InLe3 hP2InWF hP2OutTgt hP2OutLenLt
      hP2ScrsWF hP2Scr hP2Ser hU2Bal0 hU2BalLt hU2Mrg0 hU2MrgLt
      hOut0 hOutDec hOutLt hChgNonNeg hChgLt hPkh20 hCodeLt hTxOutLt hOutCF =>
      have ⟨_, _, hSlots⟩ := ftMergeSpec_with_feeInputs_derives_slots_and_otherBalance tokenId codePart u1 u2
        tx inputIdx scriptCode i0 i1 inp feeInputs ctx sig allPrevouts otherParentTx changePkh stMerged
        otherBalance outputSatoshis changeAmount slot1 slot2 parentTx2 out2 st2
        hInputs hInp hTx0 hTx1 hDist hLink hCtx hSpec hMatchIn hPrevCF
        hParentTxid hParentCF hP2InGe1 hP2InLe3 hP2InWF hP2OutTgt hP2OutLenLt
        hP2ScrsWF hP2Scr hP2Ser hU2Bal0 hU2BalLt hU2Mrg0 hU2MrgLt
        hOut0 hOutDec hOutLt hChgNonNeg hChgLt hPkh20 hCodeLt hTxOutLt hOutCF
      simp only [poolTotalSupply_append, poolTotalSupply_singleton, FtUtxo.total]
      rcases hSlots with ⟨h1, h2⟩ | ⟨h1, h2⟩ <;> omega

theorem ftLedgerStep_preserves_nonNeg {tokenId codePart : ByteArray} {tx : SpendingTx} {p1 p2 : List FtUtxo}
    (hStep : FtLedgerStep tokenId codePart tx p1 p2) (hNN : PoolAllNonNeg p1) :
    PoolAllNonNeg p2 := by
  cases hStep with
  | send pL pR u _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ =>
      intro x hx
      have ⟨huB, huM⟩ := hNN u (by simp)
      simp only [List.mem_append, List.mem_singleton] at hx
      rcases hx with (hL | rfl) | hR
      · exact hNN x (by simp [hL])
      · dsimp only; exact ⟨by omega, Int.le_refl 0⟩
      · exact hNN x (by simp [hR])
  | transferFull pL pR u _ _ _ _ _ _ _ _ _ amount _ _ _ _ _ _ _ _ hSpec _ _ _ _ =>
      intro x hx
      have hPos : amount > 0 := hSpec.2.2.2.2.1
      simp only [List.mem_append, List.mem_singleton] at hx
      rcases hx with (hL | rfl) | hR
      · exact hNN x (by simp [hL])
      · dsimp only; exact ⟨by omega, Int.le_refl 0⟩
      · exact hNN x (by simp [hR])
  | transferSplit pL pR u _ _ _ _ _ _ _ _ _ _ amount _ _ _ _ _ _ _ _ hSpec _ hSplit _ _ _ _ =>
      intro x hx
      have hPos : amount > 0 := hSpec.2.2.2.2.1
      simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hx
      rcases hx with (hL | (rfl | rfl)) | hR
      · exact hNN x (by simp [hL])
      · dsimp only; exact ⟨by omega, Int.le_refl 0⟩
      · dsimp only; exact ⟨by omega, Int.le_refl 0⟩
      · exact hNN x (by simp [hR])
  | mergeWithFees pL pM pR u1 u2 tx inputIdx scriptCode i0 i1 inp feeInputs ctx
      sig allPrevouts otherParentTx changePkh stMerged
      otherBalance outputSatoshis changeAmount slot1 slot2 parentTx2 out2 st2
      hInputs _ _ hInp hTx0 hTx1 hDist hLink hCtx hSpec hMatchIn hPrevCF
      hParentTxid hParentCF hP2InGe1 hP2InLe3 hP2InWF hP2OutTgt hP2OutLenLt
      hP2ScrsWF hP2Scr hP2Ser hU2Bal0 hU2BalLt hU2Mrg0 hU2MrgLt
      hOut0 hOutDec hOutLt hChgNonNeg hChgLt hPkh20 hCodeLt hTxOutLt hOutCF =>
      have ⟨_, _, hSlots⟩ := ftMergeSpec_with_feeInputs_derives_slots_and_otherBalance tokenId codePart u1 u2
        tx inputIdx scriptCode i0 i1 inp feeInputs ctx sig allPrevouts otherParentTx changePkh stMerged
        otherBalance outputSatoshis changeAmount slot1 slot2 parentTx2 out2 st2
        hInputs hInp hTx0 hTx1 hDist hLink hCtx hSpec hMatchIn hPrevCF
        hParentTxid hParentCF hP2InGe1 hP2InLe3 hP2InWF hP2OutTgt hP2OutLenLt
        hP2ScrsWF hP2Scr hP2Ser hU2Bal0 hU2BalLt hU2Mrg0 hU2MrgLt
        hOut0 hOutDec hOutLt hChgNonNeg hChgLt hPkh20 hCodeLt hTxOutLt hOutCF
      intro x hx
      have ⟨hu1B, hu1M⟩ := hNN u1 (by simp)
      have ⟨hu2B, hu2M⟩ := hNN u2 (by simp)
      simp only [List.mem_append, List.mem_singleton] at hx
      rcases hx with ((hL | rfl) | hM) | hR
      · exact hNN x (by simp [hL])
      · dsimp only; rcases hSlots with ⟨h1, h2⟩ | ⟨h1, h2⟩ <;> exact ⟨by omega, by omega⟩
      · exact hNN x (by simp [hM])
      · exact hNN x (by simp [hR])

private theorem pairwise_replace_one {pL pR : List FtUtxo} {u v : FtUtxo}
    (hP : PoolUniqueOutpoints (pL ++ [u] ++ pR))
    (hFresh : ∀ w ∈ pL ++ pR, w.outpoint ≠ v.outpoint) :
    PoolUniqueOutpoints (pL ++ [v] ++ pR) := by
  unfold PoolUniqueOutpoints at hP ⊢
  rw [List.pairwise_append] at hP ⊢
  rw [List.pairwise_append] at hP ⊢
  rcases hP with ⟨⟨hPL, _, hLU⟩, hPR, hLUR⟩
  refine ⟨⟨hPL, List.pairwise_singleton _ _, ?_⟩, hPR, ?_⟩
  · intro a ha b hb
    simp only [List.mem_singleton] at hb; subst hb
    exact hFresh a (List.mem_append_left _ ha)
  · intro a ha b hb
    simp only [List.mem_append, List.mem_singleton] at ha
    rcases ha with hA | rfl
    · exact hLUR a (List.mem_append_left _ hA) b hb
    · intro hEq
      exact hFresh b (List.mem_append_right _ hb) hEq.symm

/-- **Wave 111B (Audit F9 — Outpoint-Uniqueness / No-Double-Spend Preservation):**
Every transaction-indexed `FtLedgerStep` preserves `PoolUniqueOutpoints` (no duplicate outpoints
can ever enter the live UTXO pool)! -/
theorem ftLedgerStep_preserves_uniqueOutpoints
    {tokenId codePart : ByteArray} {tx : SpendingTx} {p1 p2 : List FtUtxo}
    (hStep : FtLedgerStep tokenId codePart tx p1 p2)
    (hUniq : PoolUniqueOutpoints p1) :
    PoolUniqueOutpoints p2 := by
  cases hStep with
  | send pL pR u tx _ _ _ _ _ _ _ _ _ _ _ _ _ hFresh _ _ _ _ _ _ =>
      exact pairwise_replace_one hUniq (fun w hw hEq => hFresh w hw (congrArg Outpoint.txid hEq))
  | transferFull pL pR u tx _ _ _ _ _ _ _ _ _ _ _ _ _ _ hFresh _ _ _ _ _ _ _ =>
      exact pairwise_replace_one hUniq (fun w hw hEq => hFresh w hw (congrArg Outpoint.txid hEq))
  | transferSplit pL pR u tx _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ hFresh _ _ _ _ _ _ _ _ _ =>
      unfold PoolUniqueOutpoints at hUniq ⊢
      rw [List.pairwise_append] at hUniq ⊢
      rw [List.pairwise_append] at hUniq ⊢
      rcases hUniq with ⟨⟨hPL, _, _⟩, hPR, hLUR⟩
      refine ⟨⟨hPL, ?_, ?_⟩, hPR, ?_⟩
      · refine List.Pairwise.cons (fun b hb => ?_) (List.pairwise_singleton _ _)
        simp only [List.mem_singleton] at hb; subst hb
        intro hEq; have hv := congrArg Outpoint.vout hEq; dsimp only at hv; exact absurd hv (by decide)
      · intro a ha b hb
        simp only [List.mem_cons, List.not_mem_nil, or_false] at hb
        rcases hb with rfl | rfl <;>
          exact fun hEq => hFresh a (List.mem_append_left _ ha) (congrArg Outpoint.txid hEq)
      · intro a ha b hb
        simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at ha
        rcases ha with hA | (rfl | rfl)
        · exact hLUR a (List.mem_append_left _ hA) b hb
        · exact fun hEq => hFresh b (List.mem_append_right _ hb) (congrArg Outpoint.txid hEq.symm)
        · exact fun hEq => hFresh b (List.mem_append_right _ hb) (congrArg Outpoint.txid hEq.symm)
  | mergeWithFees pL pM pR u1 u2 tx _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _
      _ _ hFresh _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ =>
      unfold PoolUniqueOutpoints at hUniq ⊢
      -- `pL ++ [u1] ++ pM ++ [u2] ++ pR` → extract pairwise disjointness on `pL, pM, pR`
      simp only [List.append_assoc, List.pairwise_append] at hUniq ⊢
      rcases hUniq with ⟨hPL, ⟨_, ⟨hPM, ⟨_, hPR, _⟩, hM_u2R⟩, _⟩, hL_rest⟩
      have hM_R : ∀ a ∈ pM, ∀ b ∈ pR, a.outpoint ≠ b.outpoint :=
        fun a ha b hb => hM_u2R a ha b (by simp [hb])
      have hL_M : ∀ a ∈ pL, ∀ b ∈ pM, a.outpoint ≠ b.outpoint :=
        fun a ha b hb => hL_rest a ha b (by simp [hb])
      have hL_R : ∀ a ∈ pL, ∀ b ∈ pR, a.outpoint ≠ b.outpoint :=
        fun a ha b hb => hL_rest a ha b (by simp [hb])
      refine ⟨hPL, ⟨List.pairwise_singleton _ _, ⟨hPM, hPR, hM_R⟩, ?_⟩, ?_⟩
      · intro a ha b hb
        simp only [List.mem_singleton] at ha; subst ha
        simp only [List.mem_append] at hb
        intro hEq
        rcases hb with hBM | hBR
        · exact hFresh b (by simp [hBM]) (congrArg Outpoint.txid hEq.symm)
        · exact hFresh b (by simp [hBR]) (congrArg Outpoint.txid hEq.symm)
      · intro a ha b hb
        simp only [List.mem_append, List.mem_singleton] at hb
        rcases hb with rfl | (hBM | hBR)
        · intro hEq; exact hFresh a (by simp [ha]) (congrArg Outpoint.txid hEq)
        · exact hL_M a ha b hBM
        · exact hL_R a ha b hBR

/-- Transaction-indexed arbitrary `k`-step ledger-aware chain of `FungibleToken` transactions
recording the exact sequence `txs : List SpendingTx`, enforcing `PoolUntouchedByTx` and fresh
`txidOf tx` on EVERY step (including fee-paying `mergeWithFees`). -/
inductive FtLedgerTrace (tokenId codePart : ByteArray) :
    List SpendingTx → List FtUtxo → List FtUtxo → Prop where
  | refl (pool : List FtUtxo) : FtLedgerTrace tokenId codePart [] pool pool
  | step {txs : List SpendingTx} {tx : SpendingTx} {p0 p1 p2 : List FtUtxo}
      (hTrace : FtLedgerTrace tokenId codePart txs p0 p1)
      (hStep : FtLedgerStep tokenId codePart tx p1 p2) :
      FtLedgerTrace tokenId codePart (txs ++ [tx]) p0 p2

/-- **Wave 111B Headline Theorem (Audit F9 — Transaction-Indexed Disjoint `FungibleToken` Ledger Conservation):**
For ANY sequence of transactions `txs : List SpendingTx` evolving `pool0` to `poolK` via
`FtLedgerTrace`:
1. `poolTotalSupply poolK = poolTotalSupply pool0` (exact supply conservation),
2. `PoolAllNonNeg pool0 → PoolAllNonNeg poolK` (no negative balances), AND
3. `PoolUniqueOutpoints pool0 → PoolUniqueOutpoints poolK` (unique live outpoints preserved)! -/
theorem ftLedgerTrace_supply_conserved
    {tokenId codePart : ByteArray} {txs : List SpendingTx} {pool0 poolK : List FtUtxo}
    (hTrace : FtLedgerTrace tokenId codePart txs pool0 poolK) :
    poolTotalSupply poolK = poolTotalSupply pool0 ∧
    (PoolAllNonNeg pool0 → PoolAllNonNeg poolK) ∧
    (PoolUniqueOutpoints pool0 → PoolUniqueOutpoints poolK) := by
  induction hTrace with
  | refl pool => exact ⟨rfl, fun h => h, fun h => h⟩
  | step _ hStep ih =>
      exact ⟨(ftLedgerStep_supply_conserved hStep).trans ih.1,
             fun hNN => ftLedgerStep_preserves_nonNeg hStep (ih.2.1 hNN),
             fun hU => ftLedgerStep_preserves_uniqueOutpoints hStep (ih.2.2 hU)⟩

/-! ## Part 3: Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms decodeMinimalLE_append_zero_eq_leNat
#audit_axioms parseCompanionParentTxOutput_serializeSpendingTx
#audit_axioms parseCompanionParentTxOutput0_serializeSpendingTx
#audit_axioms parseCompanionParentTxOutput1_serializeSpendingTx
#audit_axioms companionParentOutput_derives_otherBalance
#audit_axioms companionParent_derives_otherBalance
#audit_axioms ftMergeSpec_derives_slots_and_otherBalance
#audit_axioms ftPoolStep_supply_conserved
#audit_axioms ftPoolStep_preserves_nonNeg
#audit_axioms ftPoolTrace_supply_conserved
#audit_axioms ftPoolStep_send_of_compiled_accept
#audit_axioms ftPoolStep_transferFull_of_compiled_accept
#audit_axioms ftPoolStep_transferSplit_of_compiled_accept
#audit_axioms ftPoolStep_merge_of_compileHexSafe_accept
#audit_axioms auctionBidStep_monotone
#audit_axioms auctionBidStep_of_compiled_accept
#audit_axioms auctionBidTrace_strictly_increasing
#audit_axioms auctionLifecycle_close_after_k_bids
#audit_axioms auctionLifecycle_close_at_zero_bids
-- Wave 111B (Audit F9) zero-axiom audits:
#audit_axioms serializeAllPrevouts_extract_pair_with_fees
#audit_axioms ftMergeSpec_with_feeInputs_derives_slots_and_otherBalance
#audit_axioms ftLedgerStep_supply_conserved
#audit_axioms ftLedgerStep_preserves_nonNeg
#audit_axioms ftLedgerStep_preserves_uniqueOutpoints
#audit_axioms ftLedgerTrace_supply_conserved

end MultiTxProtocolInvariants
end CompSim
end RunarVerification.Stack
