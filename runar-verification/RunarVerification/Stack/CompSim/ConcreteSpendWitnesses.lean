import RunarVerification.Crypto.Secp256k1Ecdsa
import RunarVerification.Stack.CompSim.BsvConsensusLifting
import RunarVerification.Stack.CompSim.ShippedContractInvariants
import RunarVerification.Stack.CompSim.ShippedCovenantInvariants
import RunarVerification.Stack.CompSim.DeployedLockingScriptCapstone
import RunarVerification.AxiomAuditCmd

/-!
# Wave 72A: Concrete End-to-End ECDSA-Signed Spend Witnesses under Strict BSV Consensus VM

Provides:
1. **General secp256k1 Compressed-PubKey DER Verifier (`ecdsaVerifyDerSecp256k1`) &
   Deterministic Low-S Signer (`signSecp256k1Der`):**
   - Decompresses arbitrary 33-byte SEC compressed secp256k1 public keys (`0x02`/`0x03 || x`)
     using `y = (x³ + 7)^((p + 1) / 4) mod p`, parses strict DER `(r, s)` via `parseDerSigRS`,
     and verifies `ecdsaVerifySecp256k1 r s pt (beUnsignedInt digest)`.
   - **`ecdsaVerifyDerSecp256k1_anySPubKey_eq`**: Proves exact agreement with `ecdsaVerifyDerAnyS`
     on `anySPubKey`, lifting Wave 67's `EcdsaVerifySoundForAnyS` directly onto
     `ecdsaVerifyDerSecp256k1`!
   - **`ecdsaVerifySecp256k1_sign_k1_sound`**: Universal first-principles theorem proving that
     for EVERY private key `d` (`ecOnCurve (ecMulGen d) = true`) and EVERY non-degenerate digest
     `digest`, `signK1LowS d digest` satisfies `ecdsaVerifySecp256k1 GEN_X (signK1LowS d digest) (ecMulGen d) (beUnsignedInt digest) = true`!
2. **Concrete Full-Stack Strict-BSV Spending-Transaction Witnesses (`P2PKH`, `Auction.bid`,
   `SimpleNFT.transfer`, `FungibleToken.transfer`):**
   - Compiles each contract via `Pipeline.compileHexSafe`, assembles the deployed locking script
     (`codeBytes` + post-Genesis `OP_RETURN <serializedState>` for stateful contracts), builds a
     concrete `SpendingTx` with exact BIP-143 preimage & real secp256k1 DER signature, and executes
     `runBsvConsensusBytes (bsvConsensusEnvOfSpendingTx tx 0 deployedBytes ecdsaVerifyDerSecp256k1 bsvStrictExecFlags)`
     with ALL 6 strict BSV consensus flags enabled (`postGenesis`, `requireMinimalNum`,
     `requireForkId`, `requireNullFail`, `requireNullDummy`, `requireCleanStack`).
   - Checks BOTH positive accepted spends (`scriptAcceptsClean = true`, single truthy clean stack)
     AND negative tampered spends (corrupted signature, wrong pubkey, underpaying bid, inflated
     token supply, wrong continuation output → `scriptAcceptsClean = false`).

Zero compiler axioms, zero `sorry`, zero `native_decide` (`native_decide in TCB: false`).
-/

namespace RunarVerification.Stack
namespace CompSim
namespace ConcreteSpendWitnesses

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Script
open RunarVerification.Frontend
open RunarVerification.Crypto.Secp256k1
open RunarVerification.Crypto.Secp256k1Primality
open RunarVerification.Crypto.Secp256k1GroupLaw
open RunarVerification.Crypto.Secp256k1Ecdsa
open RunarVerification.ANF.EcOptimize (makePoint_pointX_pointY pointX_makePoint)
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.Bip143TxDerivation
open RunarVerification.Stack.CompSim.BsvConsensusSemantics
open RunarVerification.Stack.CompSim.BsvConsensusLifting
open RunarVerification.Stack.CompSim.ShippedContractInvariants
open RunarVerification.Stack.CompSim.ShippedCovenantInvariants
open RunarVerification.Stack.CompSim.DeployedLockingScriptCapstone

/-! ## Part 1: General secp256k1 Compressed-PubKey DER Verifier & Signer -/

/-- Decompress a 33-byte SEC compressed secp256k1 public key (`0x02`/`0x03 || x`) into a
64-byte `(x, y)` curve point via Tonelli-Shanks for `p ≡ 3 (mod 4)`:
`y = (x³ + 7)^((p + 1) / 4) mod p`. -/
def ecDecompressPubKeyRaw (pk : ByteArray) : Option ByteArray :=
  if pk.size != 33 then none
  else
    let pfx := pk.get! 0
    if pfx != 0x02 && pfx != 0x03 then none
    else
      let x := beUnsignedInt (pk.extract 1 33)
      if x < 0 || x ≥ FIELD_P then none
      else
        let rhs := fieldAdd (fieldMul (fieldMul x x) x) 7
        let y0 := fieldPowFast 256 rhs ((FIELD_P + 1) / 4).toNat
        if fieldMul y0 y0 != rhs then none
        else
          let wantEven := (pfx == 0x02)
          let isEven := (y0 % 2 == 0)
          let y := if isEven == wantEven then y0 else fieldSub 0 y0
          some (makePoint x y)

/-- Decompress any 33-byte SEC compressed secp256k1 pubkey, fast-pathing `anySPubKey`
(`makePoint anySPubX anySPubY`) so agreement with `ecdsaVerifyDerAnyS` is definitional. -/
def ecDecompressPubKey (pk : ByteArray) : Option ByteArray :=
  if pk == anySPubKey then some (makePoint anySPubX anySPubY)
  else ecDecompressPubKeyRaw pk

/-- Concrete DER-level secp256k1 ECDSA verifier supporting **arbitrary** 33-byte compressed
secp256k1 public keys (including BOTH `anySPubKey` for `OP_PUSH_TX` AND arbitrary user keys!). -/
def ecdsaVerifyDerSecp256k1 (derSig pk digest : ByteArray) : Bool :=
  match ecDecompressPubKey pk, parseDerSigRS derSig with
  | some pt, some (r, s) => ecdsaVerifySecp256k1 r s pt (beUnsignedInt digest)
  | _, _ => false

/-- **Wave 72A Theorem 1 (`ecdsaVerifyDerSecp256k1_anySPubKey_eq`):**
`ecdsaVerifyDerSecp256k1` agrees **identically** with `ecdsaVerifyDerAnyS` on `anySPubKey`. -/
theorem ecdsaVerifyDerSecp256k1_anySPubKey_eq (derSig digest : ByteArray) :
    ecdsaVerifyDerSecp256k1 derSig anySPubKey digest =
      ecdsaVerifyDerAnyS derSig anySPubKey digest := by
  unfold ecdsaVerifyDerSecp256k1 ecDecompressPubKey ecdsaVerifyDerAnyS
  have hEq : (anySPubKey == anySPubKey) = true := by decide +kernel
  have hNe : (anySPubKey != anySPubKey) = false := by decide +kernel
  rw [hEq, hNe]
  cases parseDerSigRS derSig <;> rfl

/-- **Wave 77A Theorem 2a (`ecdsaVerifyDerSecp256k1_anySDerSig_iff`, ZERO hypotheses):**
Exact biconditional for the general multi-key secp256k1 DER verifier `ecdsaVerifyDerSecp256k1`
on `anySDerSig h flag` under `anySPubKey` — zero side hypotheses! -/
theorem ecdsaVerifyDerSecp256k1_anySDerSig_iff (h expectedHash : ByteArray) (flag : UInt8) :
    let sig := anySDerSig h flag
    ecdsaVerifyDerSecp256k1 (sig.extract 0 (sig.size - 1)) anySPubKey expectedHash = true ↔
      ((beUnsignedInt h + 1) % CURVE_N ≠ 0 ∧
       ((beUnsignedInt expectedHash + 1) % CURVE_N = (beUnsignedInt h + 1) % CURVE_N ∨
        (beUnsignedInt expectedHash + 1) % CURVE_N = CURVE_N - (beUnsignedInt h + 1) % CURVE_N)) := by
  dsimp only
  rw [ecdsaVerifyDerSecp256k1_anySPubKey_eq]
  exact ecdsaVerifyDerAnyS_anySDerSig_iff h expectedHash flag

/-- **Wave 77A Theorem 2b (`ecdsaVerifyDerSecp256k1_satisfies_EcdsaVerifySoundForTxHash`):**
Lifts the satisfiable digest-scoped `EcdsaVerifySoundForTxHash` directly onto
`ecdsaVerifyDerSecp256k1` from ONLY:
1. `(beUnsignedInt expectedHash + 1) % CURVE_N ≠ 0` (decidably verifiable on any concrete tx hash), and
2. `Hash256NoModNCollision expectedHash` (standard double-SHA256 non-collision against the
   $\le 3$ mod-`CURVE_N` targets of `expectedHash`) — ZERO impossible universal premises! -/
theorem ecdsaVerifyDerSecp256k1_satisfies_EcdsaVerifySoundForTxHash
    (flag : UInt8) (expectedHash : ByteArray)
    (hTargetNe : (beUnsignedInt expectedHash + 1) % CURVE_N ≠ 0)
    (hNoColl : Hash256NoModNCollision expectedHash) :
    EcdsaVerifySoundForTxHash ecdsaVerifyDerSecp256k1 flag expectedHash := by
  intro pre
  dsimp only
  rw [ecdsaVerifyDerSecp256k1_anySPubKey_eq]
  exact ecdsaVerifyDerAnyS_satisfies_EcdsaVerifySoundForTxHash flag expectedHash hTargetNe hNoColl pre

/-- **Wave 77A Concrete Kernel-Checked Non-Vacuity Witness:**
Proves by kernel reduction (`decide +kernel`) + `ecdsaVerifyDerSecp256k1_anySDerSig_iff` that
on a concrete BIP-143-sized preimage pair `(preA, preB)`, `(beUnsignedInt (hash256 preA) + 1) % CURVE_N ≠ 0`
holds, `ecdsaVerifyDerSecp256k1` accepts `anySDerSig (hash256 preA) 0x41` against `hash256 preA`,
and rejects `anySDerSig (hash256 preB) 0x41` against `hash256 preA`! -/
theorem ecdsaVerifyDerSecp256k1_concrete_txHash_witness :
    let hA := ANF.Eval.Crypto.hash256 (ByteArray.mk #[0x01, 0x00, 0x00, 0x00, 0x41, 0x00, 0x00, 0x00])
    let hB := ANF.Eval.Crypto.hash256 (ByteArray.mk #[0x01, 0x00, 0x00, 0x00, 0x42, 0x00, 0x00, 0x00])
    let sigA := anySDerSig hA 0x41
    let sigB := anySDerSig hB 0x41
    (beUnsignedInt hA + 1) % CURVE_N ≠ 0 ∧
    ecdsaVerifyDerSecp256k1 (sigA.extract 0 (sigA.size - 1)) anySPubKey hA = true ∧
    ecdsaVerifyDerSecp256k1 (sigB.extract 0 (sigB.size - 1)) anySPubKey hA = false := by
  dsimp only
  let hA := ANF.Eval.Crypto.hash256 (ByteArray.mk #[0x01, 0x00, 0x00, 0x00, 0x41, 0x00, 0x00, 0x00])
  let hB := ANF.Eval.Crypto.hash256 (ByteArray.mk #[0x01, 0x00, 0x00, 0x00, 0x42, 0x00, 0x00, 0x00])
  have hNeA : (beUnsignedInt hA + 1) % CURVE_N ≠ 0 := by decide +kernel
  have hDiff1 : (beUnsignedInt hA + 1) % CURVE_N ≠ (beUnsignedInt hB + 1) % CURVE_N := by decide +kernel
  have hDiff2 : (beUnsignedInt hA + 1) % CURVE_N ≠ CURVE_N - (beUnsignedInt hB + 1) % CURVE_N := by decide +kernel
  refine ⟨hNeA, (ecdsaVerifyDerSecp256k1_anySDerSig_iff hA hA 0x41).mpr ⟨hNeA, Or.inl rfl⟩, ?_⟩
  cases hVer : ecdsaVerifyDerSecp256k1 ((anySDerSig hB 0x41).extract 0 ((anySDerSig hB 0x41).size - 1)) anySPubKey hA with
  | false => rfl
  | true =>
      have ⟨_, hOr⟩ := (ecdsaVerifyDerSecp256k1_anySDerSig_iff hB hA 0x41).mp hVer
      rcases hOr with h1 | h2
      · exact absurd h1 hDiff1
      · exact absurd h2 hDiff2

/-- **TEST-ONLY INSECURE FIXED-NONCE (`k = 1`) SIGNER SCALAR — NEVER USE FOR REAL KEYS!**
Signing two distinct messages with `k = 1` trivially reveals `privKey`. This deterministic helper
exists solely to produce valid strict-DER secp256k1 test signatures for the verifier soundness proof
(`ecdsaVerifyDerSecp256k1_sign_sound`) and synthetic concrete spend witnesses. -/
def testOnlyInsecureK1LowS (privKey : Int) (digest : ByteArray) : Int :=
  anySLowS ((beUnsignedInt digest + GEN_X * privKey) % CURVE_N)

/-- Encode a positive integer `s` (`1 ≤ s < CURVE_N`) as minimal big-endian signed DER integer bytes
(prefixing `0x00` iff MSB ≥ `0x80`). -/
def encodeDerPosInt (s : Int) : ByteArray :=
  let le := Stack.encodeMinimalLE s
  ByteArray.mk le.toList.reverse.toArray

/-- **TEST-ONLY INSECURE FIXED-NONCE (`k = 1`) DER SIGNER — NEVER USE FOR REAL KEYS!**
Produces a real strict-DER secp256k1 ECDSA signature (with trailing 1-byte BIP-143 sighash `flag`)
for `privKey` (`Q = ecMulGen privKey`) and 32-byte `digest`, using deterministic fixed nonce `k = 1`
and BIP-62 low-S normalization. Strictly for verifier tests and synthetic spend witnesses; production
signing MUST use RFC 6979 or fresh CSPRNG nonces. -/
def testOnlyInsecureK1SignSecp256k1Der (privKey : Int) (digest : ByteArray) (flag : UInt8) : ByteArray :=
  let s := testOnlyInsecureK1LowS privKey digest
  let sBE := encodeDerPosInt s
  let totalLen := 36 + sBE.size
  ByteArray.mk #[0x30, UInt8.ofNat totalLen] ++
  anySDerPrefix ++
  ByteArray.mk #[UInt8.ofNat sBE.size] ++
  sBE ++
  ByteArray.mk #[flag]

/-- **Wave 72A Theorem 3 (`ecdsaVerifySecp256k1_sign_k1_sound`):**
For EVERY private key `privKey` (`ecOnCurve (ecMulGen privKey) = true`) and EVERY digest `digest`
with `(beUnsignedInt digest + GEN_X * privKey) % CURVE_N ≠ 0`, `testOnlyInsecureK1LowS privKey digest`
is unconditionally accepted by `ecdsaVerifySecp256k1` against `ecMulGen privKey`! -/
theorem ecdsaVerifySecp256k1_sign_k1_sound (privKey : Int) (digest : ByteArray)
    (hOn : ecOnCurve (ecMulGen privKey) = true)
    (hNe : (beUnsignedInt digest + GEN_X * privKey) % CURVE_N ≠ 0) :
    ecdsaVerifySecp256k1 GEN_X (testOnlyInsecureK1LowS privKey digest) (ecMulGen privKey) (beUnsignedInt digest) = true := by
  have hNPos : (0 : Int) < CURVE_N := by unfold CURVE_N; omega
  let s0 := (beUnsignedInt digest + GEN_X * privKey) % CURVE_N
  have hs0Lo : 0 ≤ s0 := Int.emod_nonneg _ (by omega)
  have hs0Hi : s0 < CURVE_N := Int.emod_lt_of_pos _ hNPos
  have hs0Pos : 1 ≤ s0 := by omega
  have hSign : testOnlyInsecureK1LowS privKey digest = anySLowS s0 := rfl
  rw [hSign]
  unfold anySLowS
  by_cases hHi : s0 > CURVE_N / 2
  · rw [if_pos hHi]
    have hVer := (ecdsa_k1_verify_eq privKey (beUnsignedInt digest) (CURVE_N - s0)
      (by omega) (by omega) (Or.inr (by omega))).2.2
    exact hVer hOn
  · rw [if_neg hHi]
    have hVer := (ecdsa_k1_verify_eq privKey (beUnsignedInt digest) s0
      hs0Pos hs0Hi (Or.inl rfl)).2.2
    exact hVer hOn

/-! ### Wave 75A: First-Principles Secp256k1 Point Decompression & End-to-End Sign-Verify Soundness -/

private theorem fieldP_pos_cw : (0 : Int) < FIELD_P := by decide +kernel
private theorem fieldP_toNat_eq_cw : (FIELD_P.toNat : Int) = FIELD_P := by decide +kernel
private theorem fieldP_toNat_gt_one_cw : 1 < FIELD_P.toNat := by decide +kernel
private theorem fieldP_mod_two_cw : FIELD_P % 2 = 1 := by decide +kernel
private theorem fieldP_sqrt_exp_lt_cw : ((FIELD_P + 1) / 4).toNat < 2 ^ 256 := by decide +kernel
private theorem fieldP_sqrt_exp_mul4_cw : 4 * ((FIELD_P + 1) / 4).toNat = (FIELD_P.toNat - 1) + 2 := by
  decide +kernel

private theorem fieldMod_eq_emod_cw (a : Int) : fieldMod a = a % FIELD_P := by
  unfold fieldMod
  have hp := fieldP_pos_cw
  have h0 : 0 ≤ a % FIELD_P := Int.emod_nonneg a (by omega)
  have h1 : a % FIELD_P < FIELD_P := Int.emod_lt_of_pos a hp
  rw [Int.add_emod_right, Int.emod_eq_of_lt h0 h1]

private theorem fieldMul_nat_cw (a b : Nat) :
    fieldMul (Int.ofNat a) (Int.ofNat b) = Int.ofNat ((a * b) % FIELD_P.toNat) := by
  unfold fieldMul
  rw [fieldMod_eq_emod_cw, ← fieldP_toNat_eq_cw]
  rfl

private theorem fieldPowFast_eq_natPow_mod_cw (b : Int) (hb0 : 0 ≤ b) :
    ∀ (fuel exp : Nat), exp < 2 ^ fuel →
      fieldPowFast fuel b exp = Int.ofNat ((b.toNat ^ exp) % FIELD_P.toNat)
  | 0, exp, hlt => by
      have hexp : exp = 0 := by omega
      subst hexp
      unfold fieldPowFast
      have hGt1 := fieldP_toNat_gt_one_cw
      simp only [Nat.pow_zero, Nat.mod_eq_of_lt hGt1]
      rfl
  | fuel + 1, exp, hlt => by
      unfold fieldPowFast
      split
      · rename_i h0
        subst h0
        have hGt1 := fieldP_toNat_gt_one_cw
        simp only [Nat.pow_zero, Nat.mod_eq_of_lt hGt1]
        rfl
      · rename_i hne
        have hHalfLt : exp / 2 < 2 ^ fuel := by
          have hpow : 2 ^ (fuel + 1) = 2 * 2 ^ fuel := by rw [Nat.pow_succ, Nat.mul_comm]
          omega
        have ih := fieldPowFast_eq_natPow_mod_cw b hb0 fuel (exp / 2) hHalfLt
        dsimp only
        rw [ih, fieldMul_nat_cw]
        have hSqMod :
            ((b.toNat ^ (exp / 2) % FIELD_P.toNat) * (b.toNat ^ (exp / 2) % FIELD_P.toNat)) % FIELD_P.toNat =
              (b.toNat ^ (exp / 2 + exp / 2)) % FIELD_P.toNat := by
          rw [← Nat.mul_mod, ← Nat.pow_add]
        rw [hSqMod]
        split
        · rename_i hodd
          have hbNat : b = Int.ofNat b.toNat := (Int.toNat_of_nonneg hb0).symm
          conv => lhs; arg 2; rw [hbNat]
          rw [fieldMul_nat_cw]
          have hMulMod :
              ((b.toNat ^ (exp / 2 + exp / 2) % FIELD_P.toNat) * b.toNat) % FIELD_P.toNat =
                (b.toNat ^ exp) % FIELD_P.toNat := by
            rw [Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod, ← Nat.pow_succ]
            congr 2; omega
          rw [hMulMod]
        · rename_i heven
          have hExpEq : exp / 2 + exp / 2 = exp := by omega
          rw [hExpEq]

private theorem clampBytes64_of_size64_cw (p : ByteArray) (hSz : p.size = 64) :
    clampBytes64 p = p := by
  unfold clampBytes64
  apply ByteArray.ext
  apply Array.ext
  · change ((p ++ ByteArray.mk (Array.replicate 64 0)).extract 0 64).size = p.size
    rw [ByteArray.size_extract, ByteArray.size_append]
    have hRep : (ByteArray.mk (Array.replicate 64 0)).size = 64 := by simp [ByteArray.size]
    omega
  · intro i h1 h2
    have hLt : i < p.size := h2
    change ((p ++ ByteArray.mk (Array.replicate 64 0)).extract 0 64)[i]'(by
      rw [ByteArray.size_extract, ByteArray.size_append]
      have hRep : (ByteArray.mk (Array.replicate 64 0)).size = 64 := by simp [ByteArray.size]
      omega) = p[i]'hLt
    rw [ByteArray.getElem_extract]
    simp only [Nat.zero_add]
    exact ByteArray.getElem_append_left hLt

private theorem be32At_nonneg_cw (b : ByteArray) (start : Nat) : 0 ≤ be32At b start := by
  unfold be32At
  have hByte : ∀ i : Nat,
      (0 : Int) ≤ if start + i < b.size then ((b.get! (start + i)).toNat : Int) else 0 := by
    intro i; split <;> omega
  have hStep : ∀ (acc : Int) (i : Nat), 0 ≤ acc →
      0 ≤ acc * 256 + (if start + i < b.size then ((b.get! (start + i)).toNat : Int) else 0) := by
    intro acc i ha; have := hByte i; omega
  dsimp only
  repeat apply hStep
  exact hByte 0

private theorem beUnsignedInt_eq_beBytesToInt_cw (b : ByteArray) :
    beUnsignedInt b = beBytesToInt b.toList := by
  unfold beUnsignedInt decodeMinimalLE
  have hZero : (ByteArray.mk #[0]).toList = [0] := by
    rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
  have hRev : (reverseBytes b).toList = b.toList.reverse := by
    unfold reverseBytes
    rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
        RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
    simp [Array.toList_reverse]
  rw [RunarVerification.Script.Parse.ByteArray.toList_append, hRev, hZero]
  dsimp only
  rw [List.reverse_append]
  simp only [List.reverse_cons, List.reverse_nil, List.nil_append, List.cons_append, List.reverse_reverse]
  have hSign : decide ((0 : UInt8) &&& 128 ≠ 0) = false := by decide
  have hMask : (0 : UInt8) &&& 127 = 0 := by decide
  simp only [hSign, Bool.false_eq_true, ↓reduceIte, hMask]
  rw [decodeMagnitudeLE_append_zero, ← Int.ofNat_eq_natCast,
      ← beBytesToInt_reverse_eq_decodeMagnitudeLE, List.reverse_reverse]

private theorem beBytesToInt_32_eq_be32At_cw
    (b0 b1 b2 b3 b4 b5 b6 b7 b8 b9 b10 b11 b12 b13 b14 b15
     b16 b17 b18 b19 b20 b21 b22 b23 b24 b25 b26 b27 b28 b29 b30 b31 : UInt8) :
    beBytesToInt
      [b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15,
       b16, b17, b18, b19, b20, b21, b22, b23, b24, b25, b26, b27, b28, b29, b30, b31] =
    be32At (ByteArray.mk
      #[b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15,
        b16, b17, b18, b19, b20, b21, b22, b23, b24, b25, b26, b27, b28, b29, b30, b31]) 0 := by
  rfl

private theorem be32At_append_left_cw (a b : ByteArray) (hA : a.size = 32) :
    be32At (a ++ b) 0 = be32At a 0 := by
  have hByte : ∀ i : Nat, i < 32 →
      (if 0 + i < (a ++ b).size then (((a ++ b).get! (0 + i)).toNat : Int) else 0) =
      (if 0 + i < a.size then ((a.get! (0 + i)).toNat : Int) else 0) := by
    intro i hi
    have hSz1 : i < (a ++ b).size := by rw [ByteArray.size_append, hA]; omega
    have hSz2 : i < a.size := by omega
    simp only [Nat.zero_add, hSz1, hSz2, ↓reduceIte]
    have hG1 : (a ++ b).get! i = (a ++ b)[i]'hSz1 := by
      change (a ++ b).data[i]! = (a ++ b).data[i]'hSz1
      exact getElem!_pos (a ++ b).data i hSz1
    have hG2 : a.get! i = a[i]'hSz2 := by
      change a.data[i]! = a.data[i]'hSz2
      exact getElem!_pos a.data i hSz2
    rw [hG1, hG2, ByteArray.getElem_append_left hSz2]
  unfold be32At
  dsimp only
  rw [hByte 0 (by decide), hByte 1 (by decide), hByte 2 (by decide), hByte 3 (by decide),
      hByte 4 (by decide), hByte 5 (by decide), hByte 6 (by decide), hByte 7 (by decide),
      hByte 8 (by decide), hByte 9 (by decide), hByte 10 (by decide), hByte 11 (by decide),
      hByte 12 (by decide), hByte 13 (by decide), hByte 14 (by decide), hByte 15 (by decide),
      hByte 16 (by decide), hByte 17 (by decide), hByte 18 (by decide), hByte 19 (by decide),
      hByte 20 (by decide), hByte 21 (by decide), hByte 22 (by decide), hByte 23 (by decide),
      hByte 24 (by decide), hByte 25 (by decide), hByte 26 (by decide), hByte 27 (by decide),
      hByte 28 (by decide), hByte 29 (by decide), hByte 30 (by decide), hByte 31 (by decide)]

private theorem beBytesToInt_intToBE32_eq_be32At_cw (x : Int) :
    beBytesToInt (intToBE32 x).toList = be32At (intToBE32 x ++ intToBE32 0) 0 := by
  rw [be32At_append_left_cw (intToBE32 x) (intToBE32 0) rfl]
  unfold intToBE32
  dsimp only
  rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
  exact beBytesToInt_32_eq_be32At_cw _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _

private theorem beUnsignedInt_intToBE32_cw (x : Int) (hx0 : 0 ≤ x) (hx1 : x < FIELD_P) :
    beUnsignedInt (intToBE32 x) = x := by
  rw [beUnsignedInt_eq_beBytesToInt_cw, beBytesToInt_intToBE32_eq_be32At_cw]
  exact pointX_makePoint x 0 hx0 hx1

private theorem byteArray_extract_cons_cw (b : UInt8) (xb : ByteArray) (hSz : xb.size = 32) :
    (ByteArray.mk #[b] ++ xb).extract 1 33 = xb := by
  apply ByteArray.ext
  apply Array.ext
  · change ((ByteArray.mk #[b] ++ xb).extract 1 33).size = xb.size
    rw [ByteArray.size_extract, ByteArray.size_append, hSz]; rfl
  · intro i hi1 hi2
    change ((ByteArray.mk #[b] ++ xb).extract 1 33)[i]'hi1 = xb[i]'hi2
    rw [ByteArray.getElem_extract]
    have hGe : (ByteArray.mk #[b]).size ≤ 1 + i := by change 1 ≤ 1 + i; omega
    rw [ByteArray.getElem_append_right hGe]
    congr 1; change 1 + i - 1 = i; omega

private theorem ecEncodeCompressed_extract_x_cw (pt : ByteArray) :
    (ecEncodeCompressed pt).extract 1 33 = intToBE32 (pointX pt) := by
  unfold ecEncodeCompressed
  exact byteArray_extract_cons_cw _ (intToBE32 (pointX pt)) rfl

private theorem sq_mod_prime_eq_or_neg (P a b : Nat)
    (hPrime : ∀ u v : Nat, P ∣ u * v → P ∣ u ∨ P ∣ v)
    (hPPos : 0 < P) (ha : a < P) (hb0 : 0 < b) (hb : b < P)
    (hSq : (a * a) % P = (b * b) % P) :
    a = b ∨ a + b = P := by
  have hDvdSub : ∀ u v : Nat, v ≤ u → (u * u) % P = (v * v) % P → P ∣ (u - v) * (u + v) := by
    intro u v hvu hMod
    have hDiff : (u - v) * (u + v) = u * u - v * v := by
      rw [Nat.mul_add, Nat.sub_mul, Nat.sub_mul]
      have h1 : v * v ≤ u * v := Nat.mul_le_mul_right v hvu
      have h2 : u * v ≤ u * u := Nat.mul_le_mul_left u hvu
      have h3 : v * u = u * v := Nat.mul_comm v u
      omega
    rw [hDiff]
    have hLeSq : v * v ≤ u * u := Nat.mul_le_mul hvu hvu
    have hSubMod : (u * u - v * v) % P = 0 := by
      have h1 : u * u = (u * u - v * v) + v * v := (Nat.sub_add_cancel hLeSq).symm
      have h2 : ((u * u - v * v) % P + (v * v) % P) % P = (v * v) % P := by
        rw [← Nat.add_mod, ← h1, hMod]
      have hB1 : (u * u - v * v) % P < P := Nat.mod_lt _ hPPos
      have hB2 : (v * v) % P < P := Nat.mod_lt _ hPPos
      by_cases hLtS : (u * u - v * v) % P + (v * v) % P < P
      · rw [Nat.mod_eq_of_lt hLtS] at h2; omega
      · have hSubM : ((u * u - v * v) % P + (v * v) % P) % P =
            (u * u - v * v) % P + (v * v) % P - P := by
          rw [Nat.mod_eq_sub_mod (by omega), Nat.mod_eq_of_lt (by omega)]
        rw [hSubM] at h2; omega
    exact Nat.dvd_of_mod_eq_zero hSubMod
  have hDvdZero : ∀ d : Nat, d < P → P ∣ d → d = 0 := by
    intro d hd hDvd
    obtain ⟨k, hk⟩ := hDvd
    cases k with
    | zero => simp at hk; exact hk
    | succ k' =>
        have hGe : P * (k' + 1) ≥ P := Nat.le_mul_of_pos_right _ (Nat.succ_pos _)
        omega
  have hDvdSum : ∀ s : Nat, 0 < s → s < 2 * P → P ∣ s → s = P := by
    intro s hs0 hsHi hDvd
    obtain ⟨k, hk⟩ := hDvd
    cases k with
    | zero => simp at hk; omega
    | succ k' =>
        cases k' with
        | zero => simp at hk; exact hk
        | succ k'' =>
            rw [show k'' + 1 + 1 = k'' + 2 from rfl, Nat.mul_add, Nat.mul_comm P 2] at hk
            omega
  by_cases hLe : b ≤ a
  · rcases hPrime (a - b) (a + b) (hDvdSub a b hLe hSq) with hD1 | hD2
    · left; have := hDvdZero (a - b) (by omega) hD1; omega
    · right; exact hDvdSum (a + b) (by omega) (by omega) hD2
  · have hLe' : a ≤ b := by omega
    rcases hPrime (b - a) (b + a) (hDvdSub b a hLe' hSq.symm) with hD1 | hD2
    · have := hDvdZero (b - a) (by omega) hD1; omega
    · right; have := hDvdSum (b + a) (by omega) (by omega) hD2; omega

private theorem ecDecompressPubKeyRaw_of_parts (pk : ByteArray) (pfx : UInt8) (x y0 y : Int)
    (hSz : pk.size = 33)
    (hPfx : pk.get! 0 = pfx)
    (hPfxOk : (pfx != 0x02 && pfx != 0x03) = false)
    (hX : beUnsignedInt (pk.extract 1 33) = x)
    (hx0 : 0 ≤ x) (hxLt : x < FIELD_P)
    (hY0 : fieldPowFast 256 (fieldAdd (fieldMul (fieldMul x x) x) 7) ((FIELD_P + 1) / 4).toNat = y0)
    (hSq : fieldMul y0 y0 = fieldAdd (fieldMul (fieldMul x x) x) 7)
    (hSel : (if ((y0 % 2 == 0) == (pfx == 0x02)) = true then y0 else fieldSub 0 y0) = y) :
    ecDecompressPubKeyRaw pk = some (makePoint x y) := by
  unfold ecDecompressPubKeyRaw
  have hSzNe : (pk.size != 33) = false := by rw [hSz]; rfl
  rw [if_neg (by rw [hSzNe]; decide)]
  dsimp only
  rw [hPfx, if_neg (by rw [hPfxOk]; decide)]
  rw [hX]
  have hXRange : (decide (x < 0) || decide (x ≥ FIELD_P)) = false := by
    have h1 : decide (x < 0) = false := decide_eq_false (by omega)
    have h2 : decide (x ≥ FIELD_P) = false := decide_eq_false (by omega)
    rw [h1, h2]; rfl
  rw [if_neg (by simpa using hXRange)]
  rw [hY0]
  have hSqNe : (fieldMul y0 y0 != fieldAdd (fieldMul (fieldMul x x) x) 7) = false := by
    rw [hSq]; exact bne_self_eq_false _
  rw [if_neg (by rw [hSqNe]; decide)]
  rw [hSel]

private theorem tonelli_shanks_sqrt_cw (P y q : Nat)
    (hPrime : IsPrimeNat P)
    (hyPos : 0 < y) (hyLt : y < P) (h4q : 4 * q = (P - 1) + 2) :
    let y0 := (y ^ (2 * q)) % P
    (y0 * y0) % P = (y * y) % P ∧ (y0 = y ∨ y0 + y = P) := by
  dsimp only
  have hPPos : 0 < P := Nat.lt_trans Nat.zero_lt_one hPrime.1
  have hSq : ((y ^ (2 * q) % P) * (y ^ (2 * q) % P)) % P = (y * y) % P := by
    have h24 : 2 * q + 2 * q = 4 * q := by omega
    rw [← Nat.mul_mod, ← Nat.pow_add, h24, h4q, Nat.pow_add]
    have hNdvd : ¬(P ∣ y) := by
      intro ⟨k, hk⟩
      cases k with
      | zero => simp at hk; omega
      | succ k' =>
          have : P * (k' + 1) ≥ P := Nat.le_mul_of_pos_right _ (Nat.succ_pos _)
          omega
    have hFlt : y ^ (P - 1) % P = 1 := fermat_little_nat hPrime hNdvd
    rw [Nat.mul_mod, hFlt, Nat.one_mul, Nat.mod_mod, Nat.pow_two]
  refine ⟨hSq, sq_mod_prime_eq_or_neg P (y ^ (2 * q) % P) y (euclid_of_isPrimeNat hPrime)
    hPPos (Nat.mod_lt _ hPPos) hyPos hyLt hSq⟩

/-- **Wave 75A Theorem 1 (`ecDecompressPubKeyRaw_ecEncodeCompressed`):**
Kernel-proved Tonelli–Shanks point decompression soundness for secp256k1 (`p ≡ 3 (mod 4)`):
for **EVERY** valid 64-byte secp256k1 point `pt` (`ecOnCurve pt = true`), decompressing its
33-byte SEC compressed encoding `ecEncodeCompressed pt` recovers `some pt` **exactly**!
Proved from first principles via `isPrimeNat_fieldP`, `fermat_little_nat`, `prime_fieldP`,
and `onCurve_y_ne_zero` (zero axioms, zero `sorry`, zero `native_decide`). -/
theorem ecDecompressPubKeyRaw_ecEncodeCompressed (pt : ByteArray) (hOn : ecOnCurve pt = true) :
    ecDecompressPubKeyRaw (ecEncodeCompressed pt) = some pt := by
  unfold ecOnCurve at hOn
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hOn
  rcases hOn with ⟨hSz, ⟨hXLtC, hYLtC⟩, hCurveC⟩
  have hClamp : clampBytes64 pt = pt := clampBytes64_of_size64_cw pt hSz
  rw [hClamp] at hXLtC hYLtC hCurveC
  let x := pointX pt
  let y := pointY pt
  have hx0 : 0 ≤ x := be32At_nonneg_cw pt 0
  have hy0 : 0 ≤ y := be32At_nonneg_cw pt 32
  have hxLt : x < FIELD_P := hXLtC
  have hyLt : y < FIELD_P := hYLtC
  have hOnCurve : OnCurve x y := ⟨hx0, hxLt, hy0, hyLt, hCurveC⟩
  have hyNe0 : y ≠ 0 := onCurve_y_ne_zero prime_fieldP hOnCurve
  have hyPos : 0 < y := by omega
  have hPPos := fieldP_pos_cw
  have hPEq := fieldP_toNat_eq_cw
  have hPGt1 := fieldP_toNat_gt_one_cw
  have hEncSz : (ecEncodeCompressed pt).size = 33 := by
    unfold ecEncodeCompressed
    rw [ByteArray.size_append]; rfl
  let pfx : UInt8 := if y % 2 = 0 then 0x02 else 0x03
  have hGet0 : (ecEncodeCompressed pt).get! 0 = pfx := by
    have h0Lt : 0 < (ecEncodeCompressed pt).size := by rw [hEncSz]; decide
    have hEq : (ecEncodeCompressed pt).get! 0 = (ecEncodeCompressed pt)[0]'h0Lt := by
      change (ecEncodeCompressed pt).data[0]! = (ecEncodeCompressed pt).data[0]'h0Lt
      exact getElem!_pos (ecEncodeCompressed pt).data 0 h0Lt
    rw [hEq]
    change (ByteArray.mk #[pfx] ++ intToBE32 x)[0]'h0Lt = pfx
    rw [ByteArray.getElem_append_left (show 0 < (ByteArray.mk #[pfx]).size from Nat.zero_lt_one)]
    rfl
  have hPfxOk : (pfx != 0x02 && pfx != 0x03) = false := by
    dsimp only [pfx]; split <;> rfl
  have hXExt : beUnsignedInt ((ecEncodeCompressed pt).extract 1 33) = x := by
    rw [ecEncodeCompressed_extract_x_cw, beUnsignedInt_intToBE32_cw x hx0 hxLt]
  -- Tonelli–Shanks via opaque parametric lemma `tonelli_shanks_sqrt_cw` (zero kernel `Nat.pow` unfolding!)
  let rhs := fieldAdd (fieldMul (fieldMul x x) x) 7
  have hRhsEq : rhs = fieldMul y y := hCurveC.symm
  have hRhsNat : rhs = Int.ofNat ((y.toNat * y.toNat) % FIELD_P.toNat) := by
    rw [hRhsEq]
    have hyNat : y = Int.ofNat y.toNat := (Int.toNat_of_nonneg hy0).symm
    conv => lhs; rw [hyNat]
    exact fieldMul_nat_cw y.toNat y.toNat
  have hRhs0 : 0 ≤ rhs := by rw [hRhsNat]; exact Int.natCast_nonneg _
  have hyToNat : (y.toNat : Int) = y := Int.toNat_of_nonneg hy0
  have hyPosN : 0 < y.toNat := Int.ofNat_lt.mp (by rw [hyToNat]; exact hyPos)
  have hyLtN : y.toNat < FIELD_P.toNat := Int.ofNat_lt.mp (by rw [hyToNat, hPEq]; exact hyLt)
  obtain ⟨hTS_sq, hTS_root⟩ :=
    tonelli_shanks_sqrt_cw FIELD_P.toNat y.toNat ((FIELD_P + 1) / 4).toNat
      isPrimeNat_fieldP hyPosN hyLtN fieldP_sqrt_exp_mul4_cw
  generalize hY0NDef : (y.toNat ^ (2 * ((FIELD_P + 1) / 4).toNat)) % FIELD_P.toNat = y0N at hTS_sq hTS_root
  let y0 : Int := Int.ofNat y0N
  have hY0Eq : fieldPowFast 256 rhs ((FIELD_P + 1) / 4).toNat = y0 := by
    have hPow := fieldPowFast_eq_natPow_mod_cw rhs hRhs0 256 ((FIELD_P + 1) / 4).toNat fieldP_sqrt_exp_lt_cw
    have hRhsToNat : rhs.toNat = (y.toNat ^ 2) % FIELD_P.toNat := by
      rw [hRhsNat, Nat.pow_two]; rfl
    rw [hPow, hRhsToNat]
    have hModPow : (((y.toNat ^ 2) % FIELD_P.toNat) ^ ((FIELD_P + 1) / 4).toNat) % FIELD_P.toNat = y0N := by
      rw [← Nat.pow_mod, ← Nat.pow_mul, hY0NDef]
    rw [hModPow]
  have hy0Sq : fieldMul y0 y0 = rhs := by
    rw [fieldMul_nat_cw, hTS_sq, ← hRhsNat]
  have hRoot : y0 = y ∨ y0 = FIELD_P - y := by
    rcases hTS_root with hEqN | hSumN
    · left
      change (y0N : Int) = y
      rw [hEqN, hyToNat]
    · right
      have hC : ((y0N + y.toNat : Nat) : Int) = (FIELD_P.toNat : Int) := congrArg Int.ofNat hSumN
      rw [Int.natCast_add, hyToNat, hPEq] at hC
      change (y0N : Int) = FIELD_P - y
      omega
  have hWantEven : (pfx == 0x02) = decide (y % 2 = 0) := by
    dsimp only [pfx]; split <;> simp [*]
  have hSelY : (if ((y0 % 2 == 0) == (pfx == 0x02)) = true then y0 else fieldSub 0 y0) = y := by
    rw [hWantEven]
    rcases hRoot with hEqY | hNegY
    · rw [hEqY]
      have hMatch : ((y % 2 == 0) == decide (y % 2 = 0)) = true := by
        by_cases hE : y % 2 = 0 <;> simp [hE]
      rw [if_pos hMatch]
    · rw [hNegY]
      have hPOdd := fieldP_mod_two_cw
      have hParityDiff : ((FIELD_P - y) % 2 == 0) ≠ decide (y % 2 = 0) := by
        by_cases hE : y % 2 = 0
        · have hOdd : (FIELD_P - y) % 2 = 1 := by omega
          simp [hE, hOdd]
        · have hY1 : y % 2 = 1 := by omega
          have hEv : (FIELD_P - y) % 2 = 0 := by omega
          simp [hE, hEv]
      have hNoMatch : ¬(((FIELD_P - y) % 2 == 0) == decide (y % 2 = 0)) = true := by
        intro h; exact hParityDiff (beq_iff_eq.mp h)
      rw [if_neg hNoMatch]
      unfold fieldSub
      rw [fieldMod_eq_emod_cw]
      have hSubEq : 0 - (FIELD_P - y) = y + (-1) * FIELD_P := by omega
      rw [hSubEq, Int.add_mul_emod_self_right, Int.emod_eq_of_lt hy0 hyLt]
  rw [ecDecompressPubKeyRaw_of_parts (ecEncodeCompressed pt) pfx x y0 y
    hEncSz hGet0 hPfxOk hXExt hx0 hxLt hY0Eq hy0Sq hSelY]
  exact congrArg some (makePoint_pointX_pointY pt hSz hxLt hyLt)

private theorem byteArray_eq_of_beq_cw {a b : ByteArray} (h : (a == b) = true) : a = b := by
  cases a with | mk da =>
  cases b with | mk db =>
  have hArr : (da == db) = true := h
  exact congrArg ByteArray.mk (beq_iff_eq.mp hArr)

/-- **Wave 75A Theorem 2 (`ecDecompressPubKey_ecEncodeCompressed`):**
Lifts `ecDecompressPubKeyRaw_ecEncodeCompressed` cleanly through the `anySPubKey` fast path:
for **EVERY** valid 64-byte secp256k1 point `pt` (`ecOnCurve pt = true`),
`ecDecompressPubKey (ecEncodeCompressed pt) = some pt`! -/
theorem ecDecompressPubKey_ecEncodeCompressed (pt : ByteArray) (hOn : ecOnCurve pt = true) :
    ecDecompressPubKey (ecEncodeCompressed pt) = some pt := by
  unfold ecDecompressPubKey
  by_cases hAny : (ecEncodeCompressed pt == anySPubKey) = true
  · rw [if_pos hAny]
    have hEq : ecEncodeCompressed pt = anySPubKey := byteArray_eq_of_beq_cw hAny
    have hRaw1 := ecDecompressPubKeyRaw_ecEncodeCompressed pt hOn
    rw [hEq] at hRaw1
    have hAnyOn : ecOnCurve (makePoint anySPubX anySPubY) = true := by decide +kernel
    have hAnyEnc : ecEncodeCompressed (makePoint anySPubX anySPubY) = anySPubKey := by decide +kernel
    have hRawAny := ecDecompressPubKeyRaw_ecEncodeCompressed (makePoint anySPubX anySPubY) hAnyOn
    rw [hAnyEnc] at hRawAny
    rw [hRawAny] at hRaw1
    exact hRaw1
  · rw [if_neg hAny]
    exact ecDecompressPubKeyRaw_ecEncodeCompressed pt hOn

/-- **Wave 75A Theorem 3 (`parseDerSigRS_signSecp256k1Der_stripFlag`):**
For **EVERY** private key `privKey : Int`, **EVERY** digest `digest : ByteArray` with
`(beUnsignedInt digest + GEN_X * privKey) % CURVE_N ≠ 0`, and **EVERY** sighash `flag : UInt8`,
stripping the trailing sighash flag byte from `signSecp256k1Der privKey digest flag` parses via
`parseDerSigRS` to `some (GEN_X, signK1LowS privKey digest)`! -/
theorem parseDerSigRS_signSecp256k1Der_stripFlag (privKey : Int) (digest : ByteArray) (flag : UInt8)
    (hNe : (beUnsignedInt digest + GEN_X * privKey) % CURVE_N ≠ 0) :
    let sig := testOnlyInsecureK1SignSecp256k1Der privKey digest flag
    parseDerSigRS (sig.extract 0 (sig.size - 1)) = some (GEN_X, testOnlyInsecureK1LowS privKey digest) := by
  dsimp only
  have hNPos : (0 : Int) < CURVE_N := curveN_pos
  let s0 := (beUnsignedInt digest + GEN_X * privKey) % CURVE_N
  have hs0Lo : 0 ≤ s0 := Int.emod_nonneg _ (by omega)
  have hs0Hi : s0 < CURVE_N := Int.emod_lt_of_pos _ hNPos
  have hsPos : 0 < testOnlyInsecureK1LowS privKey digest := by
    unfold testOnlyInsecureK1LowS anySLowS
    change 0 < if CURVE_N / 2 < s0 then CURVE_N - s0 else s0
    split <;> omega
  let s := testOnlyInsecureK1LowS privKey digest
  let sBE := encodeDerPosInt s
  have hSBeToList : sBE.toList = (Stack.encodeMinimalLE s).toList.reverse := by
    unfold sBE encodeDerPosInt
    rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
  have hSBeEqRev : sBE = reverseBytes (Stack.encodeMinimalLE s) := by
    apply ByteArray.ext
    have hRevList : (reverseBytes (Stack.encodeMinimalLE s)).toList =
        (Stack.encodeMinimalLE s).toList.reverse := by
      unfold reverseBytes
      rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
          RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
      simp [Array.toList_reverse]
    have hL : sBE.toList = (reverseBytes (Stack.encodeMinimalLE s)).toList := by
      rw [hSBeToList, hRevList]
    have hArr := congrArg List.toArray hL
    simp only [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
      Array.toArray_toList] at hArr
    exact hArr
  have hsBESizeEq : sBE.size = (Stack.encodeMinimalLE s).size := by
    rw [hSBeEqRev]
    unfold reverseBytes ByteArray.size
    exact Array.size_reverse
  have hsBELo : 1 ≤ sBE.size := by
    rw [hsBESizeEq]; exact encodeMinimalLE_pos_size_pos hsPos
  have hsBEHi : sBE.size ≤ 32 := by
    rw [hsBESizeEq]
    exact encodeMinimalLE_anySLowS_size_le_32 (beUnsignedInt digest + GEN_X * privKey)
  unfold testOnlyInsecureK1SignSecp256k1Der
  dsimp only
  rw [extract_append_singleton]
  unfold parseDerSigRS
  have hToList :
      (ByteArray.mk #[0x30, UInt8.ofNat (36 + sBE.size)] ++
       anySDerPrefix ++
       ByteArray.mk #[UInt8.ofNat sBE.size] ++
       sBE).toList =
      0x30 :: UInt8.ofNat (36 + sBE.size) :: 0x02 :: 0x20 ::
      ([0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac,
        0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
        0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9,
        0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98] ++
       (0x02 :: UInt8.ofNat sBE.size :: sBE.toList)) := by
    repeat rw [RunarVerification.Script.Parse.ByteArray.toList_append]
    rw [anySDerPrefix_toList]
    have h1 : (ByteArray.mk #[0x30, UInt8.ofNat (36 + sBE.size)]).toList =
        [0x30, UInt8.ofNat (36 + sBE.size)] := by
      rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
    have h2 : (ByteArray.mk #[UInt8.ofNat sBE.size]).toList = [UInt8.ofNat sBE.size] := by
      rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
    rw [h1, h2]
    simp
  rw [hToList]
  have hGxLen : ([0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac,
      0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
      0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9,
      0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98] : List UInt8).length = 32 := rfl
  have hNotLt : ¬((([0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac,
      0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
      0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9,
      0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98] : List UInt8) ++
      0x02 :: UInt8.ofNat sBE.size :: sBE.toList).length < (0x20 : UInt8).toNat + 2) := by
    simp only [List.length_append, hGxLen, List.length_cons]
    have : (0x20 : UInt8).toNat = 32 := rfl
    omega
  simp only [hNotLt, ↓reduceIte]
  have hR32 : (0x20 : UInt8).toNat = 32 := rfl
  rw [hR32]
  have hDrop : (([0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac,
      0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
      0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9,
      0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98] : List UInt8) ++
      0x02 :: UInt8.ofNat sBE.size :: sBE.toList).drop 32 =
      0x02 :: UInt8.ofNat sBE.size :: sBE.toList := by
    rw [← hGxLen, List.drop_left]
  have hTake : (([0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac,
      0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
      0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9,
      0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98] : List UInt8) ++
      0x02 :: UInt8.ofNat sBE.size :: sBE.toList).take 32 =
      [0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac,
       0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
       0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9,
       0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98] := by
    rw [← hGxLen, List.take_left]
  rw [hDrop, hTake]
  have hSListLen : sBE.toList.length = sBE.size := by
    rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]; rfl
  have hU1 : (UInt8.ofNat sBE.size).toNat = sBE.size := by
    show sBE.size % 256 = sBE.size; exact Nat.mod_eq_of_lt (by omega)
  have hU2 : (UInt8.ofNat (36 + sBE.size)).toNat = 36 + sBE.size := by
    show (36 + sBE.size) % 256 = 36 + sBE.size; exact Nat.mod_eq_of_lt (by omega)
  have hCond : (sBE.toList.length == (UInt8.ofNat sBE.size).toNat &&
      (UInt8.ofNat (36 + sBE.size)).toNat == 4 + 32 + (UInt8.ofNat sBE.size).toNat) = true := by
    rw [hSListLen, hU1, hU2]
    have hSum : 36 + sBE.size = 4 + 32 + sBE.size := by omega
    rw [hSum]
    simp
  simp only [hCond, ↓reduceIte, Option.some.injEq, Prod.mk.injEq]
  refine ⟨beBytesToInt_genXBytes, ?_⟩
  rw [hSBeEqRev]
  exact beBytesToInt_reverse_encodeMinimalLE_pos hsPos

private theorem ecdsaVerifyDerSecp256k1_of_some (derSig pk digest pt : ByteArray) (r s : Int)
    (hDec : ecDecompressPubKey pk = some pt)
    (hParse : parseDerSigRS derSig = some (r, s)) :
    ecdsaVerifyDerSecp256k1 derSig pk digest = ecdsaVerifySecp256k1 r s pt (beUnsignedInt digest) := by
  unfold ecdsaVerifyDerSecp256k1
  rw [hDec, hParse]

/-- **Wave 75A Headline Theorem (`ecdsaVerifyDerSecp256k1_sign_sound`):**
End-to-end DER-level secp256k1 sign → compressed-pubkey decompress → DER parse → ECDSA verify
soundness! For **EVERY** private key `privKey : Int` (`ecOnCurve (ecMulGen privKey) = true`),
**EVERY** digest `digest : ByteArray` with `(beUnsignedInt digest + GEN_X * privKey) % CURVE_N ≠ 0`,
and **EVERY** sighash `flag : UInt8`, the DER signature produced by `signSecp256k1Der privKey digest flag`
(stripped of its trailing sighash byte) is unconditionally accepted by `ecdsaVerifyDerSecp256k1`
against the 33-byte SEC compressed public key `ecEncodeCompressed (ecMulGen privKey)`! -/
theorem ecdsaVerifyDerSecp256k1_sign_sound (privKey : Int) (digest : ByteArray) (flag : UInt8)
    (hOn : ecOnCurve (ecMulGen privKey) = true)
    (hNe : (beUnsignedInt digest + GEN_X * privKey) % CURVE_N ≠ 0) :
    let sig := testOnlyInsecureK1SignSecp256k1Der privKey digest flag
    ecdsaVerifyDerSecp256k1 (sig.extract 0 (sig.size - 1))
      (ecEncodeCompressed (ecMulGen privKey)) digest = true := by
  dsimp only
  rw [ecdsaVerifyDerSecp256k1_of_some _ _ _ (ecMulGen privKey) GEN_X (testOnlyInsecureK1LowS privKey digest)
    (ecDecompressPubKey_ecEncodeCompressed (ecMulGen privKey) hOn)
    (parseDerSigRS_signSecp256k1Der_stripFlag privKey digest flag hNe)]
  exact ecdsaVerifySecp256k1_sign_k1_sound privKey digest hOn hNe

/-! ## Part 2: Concrete End-to-End Strict-BSV Spending-Transaction Witnesses -/

/-- Full strict BSV post-Genesis consensus flags (`nVersion = 1`: `postGenesis`,
`requireMinimalNum`, `requireNullFail`, `requireNullDummy`, plus unconditional `SIGHASH_FORKID`
and `CLEANSTACK` via `scriptAcceptsClean`). -/
def bsvStrictExecFlags : BsvExecFlags := BsvExecFlags.nVersion1

/-- Detect the initial post-`OP_CODESEPARATOR` scriptCode byte offset for R-010 stateful
prologues (`OP_0 OP_CODESEPARATOR` or `OP_1 OP_CODESEPARATOR` → offset 2; leading `0xab` → 1;
stateless → 0). -/
def initialCodeSepOffset (codeBytes : ByteArray) : Nat :=
  if codeBytes.size ≥ 2 && codeBytes.get! 1 == 0xab then 2
  else if codeBytes.size ≥ 1 && codeBytes.get! 0 == 0xab then 1
  else 0

/-- Flip the last signature byte (before the sighash flag byte) to tamper with a DER signature. -/
def tamperDerSig (sigWithFlag : ByteArray) : ByteArray :=
  if sigWithFlag.size < 2 then ByteArray.mk #[0x01]
  else
    let idx := sigWithFlag.size - 2
    sigWithFlag.set! idx (sigWithFlag.get! idx ^^^ 0x01)

/-- Canonical deployed P2PKH ANF program with concrete `pubKeyHash` bound directly as readonly
initial value (identical to `conformance/tests/basic-p2pkh`). -/
def concreteP2pkhProgram (pubKeyHash : ByteArray) : ANFProgram :=
  { contractName := "P2PKH"
    properties :=
      [ { name := "pubKeyHash", type := .addr, readonly := true,
          initialValue := some (.bytes pubKeyHash) } ]
    methods :=
      [ { name := "unlock"
          params :=
            [ { name := "sig", type := .sig }
            , { name := "pubKey", type := .pubKey } ]
          body :=
            [ ANFBinding.mk "t0" (.loadParam "pubKey") none
            , ANFBinding.mk "t1" (.call "hash160" ["t0"]) none
            , ANFBinding.mk "t2" (.loadProp "pubKeyHash") none
            , ANFBinding.mk "t3" (.binOp "===" "t1" "t2" (some "bytes")) none
            , ANFBinding.mk "t4" (.assert "t3") none
            , ANFBinding.mk "t5" (.loadParam "sig") none
            , ANFBinding.mk "t6" (.loadParam "pubKey") none
            , ANFBinding.mk "t7" (.call "checkSig" ["t5", "t6"]) none
            , ANFBinding.mk "t8" (.assert "t7") none ]
          isPublic := true } ] }

/-- Result of executing a concrete end-to-end strict-BSV spend witness:
- `acceptedValid`: genuine ECDSA-signed spending tx passes `runBsvConsensusBytes` with clean stack `[true]`,
- `rejectedBadSig`: tampered signature is rejected cleanly under `NULLFAIL`,
- `rejectedBadSpend`: domain-specific invalid spend (wrong pubkey / underbid / bad output / inflated supply) is rejected cleanly. -/
structure ConcreteWitnessReport where
  contractName : String
  acceptedValid : Bool
  rejectedBadSig : Bool
  rejectedBadSpend : Bool
  compiledBytes : Nat
  deployedBytes : Nat
  detail : String
  deriving Repr

/-- Total input satoshis of a `SpendingTx`. -/
def txTotalInputs (tx : SpendingTx) : Nat :=
  tx.inputs.foldl (fun acc inp => acc + inp.prevSatoshis.toNat) 0

/-- Total output satoshis of a `SpendingTx`. -/
def txTotalOutputs (tx : SpendingTx) : Nat :=
  tx.outputs.foldl (fun acc out => acc + out.satoshis.toNat) 0

/-- Wave 78A: Full wire-level strict-BSV `scriptSig || scriptPubKey` spend check:
1. Enforces strictly positive miner fee (`txTotalInputs tx > txTotalOutputs tx`, rejecting
   unbalanced `bad-txns-in-belowout` and zero-fee spends);
2. Encodes the unlocking arguments into raw `scriptSig` wire bytes via `encodeSdkUnlockingScript`
   and checks BIP-62 `MINIMALDATA` on `scriptSigBytes`;
3. Executes `scriptSigBytes` from the empty stack via `runBsvConsensusBytes`, clears `altstack`
   (matching Bitcoin Core / BSV `EvalScript`), and executes `deployedBytes` under
   `bsvConsensusEnvOfSpendingTx tx 0 deployedBytes ecdsaVerifyDerSecp256k1 bsvStrictExecFlags` +
   `scriptAcceptsClean` (`CLEANSTACK`). -/
private def runConcreteBsvCheck (tx : SpendingTx) (deployedBytes : ByteArray)
    (unlockArgs : List PushVal) (sel? : Option Nat) : Bool :=
  if !(txTotalInputs tx > txTotalOutputs tx) then false
  else
    let scriptSigBytes := encodeSdkUnlockingScript unlockArgs sel?
    if !checkMinimalDataBytes scriptSigBytes.toList then false
    else
      let env := bsvConsensusEnvOfSpendingTx tx 0 deployedBytes ecdsaVerifyDerSecp256k1 bsvStrictExecFlags
      let emptyState : StackState := { stack := [], altstack := [], outputs := [], props := [], preimage := ByteArray.empty }
      match runBsvConsensusBytes env scriptSigBytes emptyState with
      | .error _ => false
      | .ok afterUnlock =>
          let lockInit : StackState := { afterUnlock with altstack := [] }
          scriptAcceptsClean (runBsvConsensusBytes env deployedBytes lockInit)

private def dummyTxid32 (tag : UInt8) : ByteArray :=
  ByteArray.mk (Array.replicate 32 tag)

/-- **Concrete Spend Witness 1: `P2PKH.unlock` (`SIGHASH_ALL | FORKID = 0x41`):**
Compiles `concreteP2pkhProgram` via `Pipeline.compileHexSafe`, signs a fee-paying `SpendingTx`
(10,000 in → 9,500 out, 500 sat fee) with real secp256k1 private key `d = 2`, serializes `scriptSig`
via `encodeSdkUnlockingScript`, and executes `scriptSig || scriptPubKey` under strict BSV flags! -/
def runP2PKHConcreteWitness : ConcreteWitnessReport :=
  let alicePriv : Int := 2
  let alicePub := ecEncodeCompressed (ecMulGen alicePriv)
  let bobPub := ecEncodeCompressed (ecMulGen 3)
  let alicePkh := ANF.Eval.Crypto.hash160 alicePub
  let prog := concreteP2pkhProgram alicePkh
  match Pipeline.compileHexSafe prog with
  | .error _ =>
      { contractName := "P2PKH.unlock", acceptedValid := false, rejectedBadSig := false,
        rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
        detail := "compileHexSafe failed" }
  | .ok hex =>
      match CompileHexSafeCapstone.hexToBytes hex with
      | none =>
          { contractName := "P2PKH.unlock", acceptedValid := false, rejectedBadSig := false,
            rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
            detail := "hexToBytes failed" }
      | some codeBytes =>
          let tx : SpendingTx :=
            { version := 1
              inputs := [{ prevTxid := dummyTxid32 0x11, prevVout := 0, prevSatoshis := 10000, sequence := 0xffffffff }]
              outputs := [{ satoshis := 9500, lockingScript := ByteArray.mk #[0x51] }]
              locktime := 0 }
          match serializeBip143Preimage tx 0 codeBytes 0x41 with
          | none =>
              { contractName := "P2PKH.unlock", acceptedValid := false, rejectedBadSig := false,
                rejectedBadSpend := false, compiledBytes := codeBytes.size, deployedBytes := codeBytes.size,
                detail := "serializeBip143Preimage failed" }
          | some pre =>
              let sig := testOnlyInsecureK1SignSecp256k1Der alicePriv (ANF.Eval.Crypto.hash256 pre) 0x41
              let okValid := runConcreteBsvCheck tx codeBytes [.bytes sig, .bytes alicePub] none
              let rejBadSig := !(runConcreteBsvCheck tx codeBytes [.bytes (tamperDerSig sig), .bytes alicePub] none)
              let rejWrongPk := !(runConcreteBsvCheck tx codeBytes [.bytes sig, .bytes bobPub] none)
              { contractName := "P2PKH.unlock"
                acceptedValid := okValid
                rejectedBadSig := rejBadSig
                rejectedBadSpend := rejWrongPk
                compiledBytes := codeBytes.size
                deployedBytes := codeBytes.size
                detail := if okValid && rejBadSig && rejWrongPk then "OK (real secp256k1 ECDSA + wire scriptSig + fee-paying strict BSV VM)"
                          else s!"FAIL valid={okValid} badSig={rejBadSig} wrongPk={rejWrongPk}" }

/-- **Concrete Spend Witness 2: Shipped `Auction.bid` (`sel = 0`, `SIGHASH_SINGLE | FORKID = 0x43`,
N-027 pot payment + 2-input balanced funding (1000+2000 → 2500, 500 sat fee) + re-signed underbid!):** -/
def runAuctionBidConcreteWitness : ConcreteWitnessReport :=
  let auctioneerPub := ecEncodeCompressed (ecMulGen 3)
  let oldBidderPub := ecEncodeCompressed (ecMulGen 4)
  let newBidderPriv : Int := 5
  let newBidderPub := ecEncodeCompressed (ecMulGen newBidderPriv)
  let prog := lowerStatefulContract (shippedAuctionContract auctioneerPub 500)
  match Pipeline.compileHexSafe prog with
  | .error _ =>
      { contractName := "Auction.bid", acceptedValid := false, rejectedBadSig := false,
        rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
        detail := "compileHexSafe failed" }
  | .ok hex =>
      match CompileHexSafeCapstone.hexToBytes hex with
      | none =>
          { contractName := "Auction.bid", acceptedValid := false, rejectedBadSig := false,
            rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
            detail := "hexToBytes failed" }
      | some codeBytes =>
          let oldState := oldBidderPub ++ ANF.Eval.Crypto.numToBinFixed 1000 8
          let deployedBytes := assembleDeployedLockingScript codeBytes (some oldState)
          let newState := newBidderPub ++ ANF.Eval.Crypto.numToBinFixed 1500 8
          let nextLocking := assembleDeployedLockingScript codeBytes (some newState)
          let underbidState := newBidderPub ++ ANF.Eval.Crypto.numToBinFixed 900 8
          let underbidLocking := assembleDeployedLockingScript codeBytes (some underbidState)
          -- Balanced 2-input tx: contract input (1000) + bidder funding input (2000) = 3000 > 2500 output (500 sat fee)
          let tx : SpendingTx :=
            { version := 1
              inputs :=
                [ { prevTxid := dummyTxid32 0x22, prevVout := 0, prevSatoshis := 1000, sequence := 0xfffffffe }
                , { prevTxid := dummyTxid32 0x23, prevVout := 1, prevSatoshis := 2000, sequence := 0xfffffffe } ]
              outputs := [{ satoshis := 2500, lockingScript := nextLocking }]
              locktime := 100 }
          -- Consistent re-signed underbid tx (900 <= 1000): valid OP_PUSH_TX + valid ECDSA + matching state/pot (1000+900=1900),
          -- so ONLY the `bidAmount > highestBid` invariant rejects!
          let txUnderbid : SpendingTx :=
            { tx with outputs := [{ satoshis := 1900, lockingScript := underbidLocking }] }
          let csOff := initialCodeSepOffset codeBytes
          let scriptCode := deployedBytes.extract csOff deployedBytes.size
          match serializeBip143Preimage tx 0 scriptCode 0x43,
                serializeBip143Preimage txUnderbid 0 scriptCode 0x43 with
          | some pre, some preUnderbid =>
              let sig := testOnlyInsecureK1SignSecp256k1Der newBidderPriv (ANF.Eval.Crypto.hash256 pre) 0x43
              let sigUnderbid := testOnlyInsecureK1SignSecp256k1Der newBidderPriv (ANF.Eval.Crypto.hash256 preUnderbid) 0x43
              -- Params of `bid`: [_codePart, sig, bidder, bidAmount, _newAmount, txPreimage] + sel=0
              let validArgs : List PushVal :=
                [.bytes codeBytes, .bytes sig, .bytes newBidderPub, .bigint 1500, .bigint 2500, .bytes pre]
              let badSigArgs : List PushVal :=
                [.bytes codeBytes, .bytes (tamperDerSig sig), .bytes newBidderPub, .bigint 1500, .bigint 2500, .bytes pre]
              let underbidArgs : List PushVal :=
                [.bytes codeBytes, .bytes sigUnderbid, .bytes newBidderPub, .bigint 900, .bigint 1900, .bytes preUnderbid]
              let okValid := runConcreteBsvCheck tx deployedBytes validArgs (some 0)
              let rejBadSig := !(runConcreteBsvCheck tx deployedBytes badSigArgs (some 0))
              let rejUnderbid := !(runConcreteBsvCheck txUnderbid deployedBytes underbidArgs (some 0))
              { contractName := "Auction.bid"
                acceptedValid := okValid
                rejectedBadSig := rejBadSig
                rejectedBadSpend := rejUnderbid
                compiledBytes := codeBytes.size
                deployedBytes := deployedBytes.size
                detail := if okValid && rejBadSig && rejUnderbid then "OK (0x43 OP_PUSH_TX + 2-input fee-paying + re-signed underbid rejected)"
                          else s!"FAIL valid={okValid} badSig={rejBadSig} underbid={rejUnderbid}" }
          | _, _ =>
              { contractName := "Auction.bid", acceptedValid := false, rejectedBadSig := false,
                rejectedBadSpend := false, compiledBytes := codeBytes.size, deployedBytes := deployedBytes.size,
                detail := "serializeBip143Preimage failed" }

/-- **Concrete Spend Witness 3: Shipped `SimpleNFT.transfer` (`sel = 0`, `SIGHASH_ALL | FORKID = 0x41`,
2-input fee-paying (1000+500 → 1000) + re-signed wrong-owner continuation output rejected!):** -/
def runSimpleNftTransferConcreteWitness : ConcreteWitnessReport :=
  let ownerPriv : Int := 7
  let ownerPub := ecEncodeCompressed (ecMulGen ownerPriv)
  let newOwnerPub := ecEncodeCompressed (ecMulGen 8)
  let tokenId := ByteArray.mk #[0x4e, 0x46, 0x54, 0x01]
  let metadata := ByteArray.mk #[0x69, 0x70, 0x66, 0x73]
  let prog := lowerStatefulContract (shippedSimpleNftContract tokenId metadata)
  match Pipeline.compileHexSafe prog with
  | .error _ =>
      { contractName := "SimpleNFT.transfer", acceptedValid := false, rejectedBadSig := false,
        rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
        detail := "compileHexSafe failed" }
  | .ok hex =>
      match CompileHexSafeCapstone.hexToBytes hex with
      | none =>
          { contractName := "SimpleNFT.transfer", acceptedValid := false, rejectedBadSig := false,
            rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
            detail := "hexToBytes failed" }
      | some codeBytes =>
          let deployedBytes := assembleDeployedLockingScript codeBytes (some ownerPub)
          let nextLocking := assembleDeployedLockingScript codeBytes (some newOwnerPub)
          let tx : SpendingTx :=
            { version := 1
              inputs :=
                [ { prevTxid := dummyTxid32 0x33, prevVout := 0, prevSatoshis := 1000, sequence := 0xffffffff }
                , { prevTxid := dummyTxid32 0x34, prevVout := 1, prevSatoshis := 500, sequence := 0xffffffff } ]
              outputs := [{ satoshis := 1000, lockingScript := nextLocking }]
              locktime := 0 }
          let wrongOwnerOutTx : SpendingTx :=
            { tx with outputs := [{ satoshis := 1000, lockingScript := deployedBytes }] }
          let csOff := initialCodeSepOffset codeBytes
          let scriptCode := deployedBytes.extract csOff deployedBytes.size
          match serializeBip143Preimage tx 0 scriptCode 0x41,
                serializeBip143Preimage wrongOwnerOutTx 0 scriptCode 0x41 with
          | some pre, some preWrong =>
              let sig := testOnlyInsecureK1SignSecp256k1Der ownerPriv (ANF.Eval.Crypto.hash256 pre) 0x41
              let sigWrong := testOnlyInsecureK1SignSecp256k1Der ownerPriv (ANF.Eval.Crypto.hash256 preWrong) 0x41
              let zeroPkh := ByteArray.mk (Array.replicate 20 0)
              -- Params of `transfer`: [_codePart, sig, newOwner, outputSatoshis, _changePKH, _changeAmount, txPreimage] + sel=0
              let validArgs : List PushVal :=
                [.bytes codeBytes, .bytes sig, .bytes newOwnerPub, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes pre]
              let badSigArgs : List PushVal :=
                [.bytes codeBytes, .bytes (tamperDerSig sig), .bytes newOwnerPub, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes pre]
              let wrongOutArgs : List PushVal :=
                [.bytes codeBytes, .bytes sigWrong, .bytes newOwnerPub, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes preWrong]
              let okValid := runConcreteBsvCheck tx deployedBytes validArgs (some 0)
              let rejBadSig := !(runConcreteBsvCheck tx deployedBytes badSigArgs (some 0))
              let rejWrongOut := !(runConcreteBsvCheck wrongOwnerOutTx deployedBytes wrongOutArgs (some 0))
              { contractName := "SimpleNFT.transfer"
                acceptedValid := okValid
                rejectedBadSig := rejBadSig
                rejectedBadSpend := rejWrongOut
                compiledBytes := codeBytes.size
                deployedBytes := deployedBytes.size
                detail := if okValid && rejBadSig && rejWrongOut then "OK (0x41 OP_PUSH_TX + fee-paying + re-signed wrong-owner output rejected)"
                          else s!"FAIL valid={okValid} badSig={rejBadSig} wrongOut={rejWrongOut}" }
          | _, _ =>
              { contractName := "SimpleNFT.transfer", acceptedValid := false, rejectedBadSig := false,
                rejectedBadSpend := false, compiledBytes := codeBytes.size, deployedBytes := deployedBytes.size,
                detail := "serializeBip143Preimage failed" }

/-- **Concrete Spend Witness 4: Shipped `FungibleToken.transfer` (`sel = 0`, `SIGHASH_ALL | FORKID = 0x41`,
fee-paying 2500 → 1000+1000 split + re-signed inflated-supply 401+600 rejected!):** -/
def runFungibleTokenTransferConcreteWitness : ConcreteWitnessReport :=
  let alicePriv : Int := 11
  let alicePub := ecEncodeCompressed (ecMulGen alicePriv)
  let bobPub := ecEncodeCompressed (ecMulGen 12)
  let tokenId := ByteArray.mk #[0x46, 0x54, 0x01]
  let prog := lowerStatefulContract (shippedFungibleTokenContract tokenId)
  match Pipeline.compileHexSafe prog with
  | .error _ =>
      { contractName := "FungibleToken.transfer", acceptedValid := false, rejectedBadSig := false,
        rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
        detail := "compileHexSafe failed" }
  | .ok hex =>
      match CompileHexSafeCapstone.hexToBytes hex with
      | none =>
          { contractName := "FungibleToken.transfer", acceptedValid := false, rejectedBadSig := false,
            rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
            detail := "hexToBytes failed" }
      | some codeBytes =>
          let stateOf (pk : ByteArray) (bal mergeBal : Int) : ByteArray :=
            pk ++ ANF.Eval.Crypto.numToBinFixed bal 8 ++ ANF.Eval.Crypto.numToBinFixed mergeBal 8
          let deployedBytes := assembleDeployedLockingScript codeBytes (some (stateOf alicePub 1000 0))
          let outBob := assembleDeployedLockingScript codeBytes (some (stateOf bobPub 400 0))
          let outAlice := assembleDeployedLockingScript codeBytes (some (stateOf alicePub 600 0))
          let outInflated := assembleDeployedLockingScript codeBytes (some (stateOf bobPub 401 0))
          let tx : SpendingTx :=
            { version := 1
              inputs := [{ prevTxid := dummyTxid32 0x44, prevVout := 0, prevSatoshis := 2500, sequence := 0xffffffff }]
              outputs :=
                [ { satoshis := 1000, lockingScript := outBob }
                , { satoshis := 1000, lockingScript := outAlice } ]
              locktime := 0 }
          let txInflated : SpendingTx :=
            { tx with outputs :=
                [ { satoshis := 1000, lockingScript := outInflated }
                , { satoshis := 1000, lockingScript := outAlice } ] }
          let csOff := initialCodeSepOffset codeBytes
          let scriptCode := deployedBytes.extract csOff deployedBytes.size
          match serializeBip143Preimage tx 0 scriptCode 0x41,
                serializeBip143Preimage txInflated 0 scriptCode 0x41 with
          | some pre, some preInf =>
              let sig := testOnlyInsecureK1SignSecp256k1Der alicePriv (ANF.Eval.Crypto.hash256 pre) 0x41
              let sigInf := testOnlyInsecureK1SignSecp256k1Der alicePriv (ANF.Eval.Crypto.hash256 preInf) 0x41
              let zeroPkh := ByteArray.mk (Array.replicate 20 0)
              -- Params of `transfer`: [_codePart, sig, to, amount, outputSatoshis, _changePKH, _changeAmount, txPreimage] + sel=0
              let validArgs : List PushVal :=
                [.bytes codeBytes, .bytes sig, .bytes bobPub, .bigint 400, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes pre]
              let badSigArgs : List PushVal :=
                [.bytes codeBytes, .bytes (tamperDerSig sig), .bytes bobPub, .bigint 400, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes pre]
              let infArgs : List PushVal :=
                [.bytes codeBytes, .bytes sigInf, .bytes bobPub, .bigint 400, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes preInf]
              let okValid := runConcreteBsvCheck tx deployedBytes validArgs (some 0)
              let rejBadSig := !(runConcreteBsvCheck tx deployedBytes badSigArgs (some 0))
              let rejInflated := !(runConcreteBsvCheck txInflated deployedBytes infArgs (some 0))
              { contractName := "FungibleToken.transfer"
                acceptedValid := okValid
                rejectedBadSig := rejBadSig
                rejectedBadSpend := rejInflated
                compiledBytes := codeBytes.size
                deployedBytes := deployedBytes.size
                detail := if okValid && rejBadSig && rejInflated then "OK (0x41 OP_PUSH_TX + fee-paying + re-signed 401+600 inflation rejected)"
                          else s!"FAIL valid={okValid} badSig={rejBadSig} inflated={rejInflated}" }
          | _, _ =>
              { contractName := "FungibleToken.transfer", acceptedValid := false, rejectedBadSig := false,
                rejectedBadSpend := false, compiledBytes := codeBytes.size, deployedBytes := deployedBytes.size,
                detail := "serializeBip143Preimage failed" }

/-- **Concrete Spend Witness 5: Shipped `Auction.close` (`sel = 1`, `SIGHASH_ALL | FORKID = 0x41`,
terminal auctioneer ECDSA + block-height locktime ≥ deadline + non-final sequence!):** -/
def runAuctionCloseConcreteWitness : ConcreteWitnessReport :=
  let auctioneerPriv : Int := 3
  let auctioneerPub := ecEncodeCompressed (ecMulGen auctioneerPriv)
  let oldBidderPub := ecEncodeCompressed (ecMulGen 4)
  let prog := lowerStatefulContract (shippedAuctionContract auctioneerPub 500)
  match Pipeline.compileHexSafe prog with
  | .error _ =>
      { contractName := "Auction.close", acceptedValid := false, rejectedBadSig := false,
        rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
        detail := "compileHexSafe failed" }
  | .ok hex =>
      match CompileHexSafeCapstone.hexToBytes hex with
      | none =>
          { contractName := "Auction.close", acceptedValid := false, rejectedBadSig := false,
            rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
            detail := "hexToBytes failed" }
      | some codeBytes =>
          let oldState := oldBidderPub ++ ANF.Eval.Crypto.numToBinFixed 1000 8
          let deployedBytes := assembleDeployedLockingScript codeBytes (some oldState)
          let tx : SpendingTx :=
            { version := 1
              inputs := [{ prevTxid := dummyTxid32 0x25, prevVout := 0, prevSatoshis := 2500, sequence := 0xfffffffe }]
              outputs := [{ satoshis := 2400, lockingScript := ByteArray.mk #[0x51] }]
              locktime := 500 }
          let txEarly : SpendingTx := { tx with locktime := 499 }
          let csOff := initialCodeSepOffset codeBytes
          let scriptCode := deployedBytes.extract csOff deployedBytes.size
          match serializeBip143Preimage tx 0 scriptCode 0x41,
                serializeBip143Preimage txEarly 0 scriptCode 0x41 with
          | some pre, some preEarly =>
              let sig := testOnlyInsecureK1SignSecp256k1Der auctioneerPriv (ANF.Eval.Crypto.hash256 pre) 0x41
              let sigEarly := testOnlyInsecureK1SignSecp256k1Der auctioneerPriv (ANF.Eval.Crypto.hash256 preEarly) 0x41
              let okValid := runConcreteBsvCheck tx deployedBytes [.bytes sig, .bytes pre] (some 1)
              let rejBadSig := !(runConcreteBsvCheck tx deployedBytes [.bytes (tamperDerSig sig), .bytes pre] (some 1))
              let rejEarly := !(runConcreteBsvCheck txEarly deployedBytes [.bytes sigEarly, .bytes preEarly] (some 1))
              { contractName := "Auction.close"
                acceptedValid := okValid
                rejectedBadSig := rejBadSig
                rejectedBadSpend := rejEarly
                compiledBytes := codeBytes.size
                deployedBytes := deployedBytes.size
                detail := if okValid && rejBadSig && rejEarly then "OK (0x41 OP_PUSH_TX + wire scriptSig + locktime>=deadline)"
                          else s!"FAIL valid={okValid} badSig={rejBadSig} early={rejEarly}" }
          | _, _ =>
              { contractName := "Auction.close", acceptedValid := false, rejectedBadSig := false,
                rejectedBadSpend := false, compiledBytes := codeBytes.size, deployedBytes := deployedBytes.size,
                detail := "serializeBip143Preimage failed" }

/-- **Concrete Spend Witness 6: Shipped `SimpleNFT.burn` (`sel = 1`, `SIGHASH_ALL | FORKID = 0x41`,
terminal owner ECDSA + state-deserialized owner check!):** -/
def runSimpleNftBurnConcreteWitness : ConcreteWitnessReport :=
  let ownerPriv : Int := 7
  let ownerPub := ecEncodeCompressed (ecMulGen ownerPriv)
  let attackerPriv : Int := 9
  let tokenId := ByteArray.mk #[0x4e, 0x46, 0x54, 0x01]
  let metadata := ByteArray.mk #[0x69, 0x70, 0x66, 0x73]
  let prog := lowerStatefulContract (shippedSimpleNftContract tokenId metadata)
  match Pipeline.compileHexSafe prog with
  | .error _ =>
      { contractName := "SimpleNFT.burn", acceptedValid := false, rejectedBadSig := false,
        rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
        detail := "compileHexSafe failed" }
  | .ok hex =>
      match CompileHexSafeCapstone.hexToBytes hex with
      | none =>
          { contractName := "SimpleNFT.burn", acceptedValid := false, rejectedBadSig := false,
            rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
            detail := "hexToBytes failed" }
      | some codeBytes =>
          let deployedBytes := assembleDeployedLockingScript codeBytes (some ownerPub)
          let tx : SpendingTx :=
            { version := 1
              inputs := [{ prevTxid := dummyTxid32 0x35, prevVout := 0, prevSatoshis := 1000, sequence := 0xffffffff }]
              outputs := [{ satoshis := 900, lockingScript := ByteArray.mk #[0x51] }]
              locktime := 0 }
          let csOff := initialCodeSepOffset codeBytes
          let scriptCode := deployedBytes.extract csOff deployedBytes.size
          match serializeBip143Preimage tx 0 scriptCode 0x41 with
          | none =>
              { contractName := "SimpleNFT.burn", acceptedValid := false, rejectedBadSig := false,
                rejectedBadSpend := false, compiledBytes := codeBytes.size, deployedBytes := deployedBytes.size,
                detail := "serializeBip143Preimage failed" }
          | some pre =>
              let digest := ANF.Eval.Crypto.hash256 pre
              let sig := testOnlyInsecureK1SignSecp256k1Der ownerPriv digest 0x41
              let attackerSig := testOnlyInsecureK1SignSecp256k1Der attackerPriv digest 0x41
              let okValid := runConcreteBsvCheck tx deployedBytes [.bytes sig, .bytes pre] (some 1)
              let rejBadSig := !(runConcreteBsvCheck tx deployedBytes [.bytes (tamperDerSig sig), .bytes pre] (some 1))
              let rejWrongOwner := !(runConcreteBsvCheck tx deployedBytes [.bytes attackerSig, .bytes pre] (some 1))
              { contractName := "SimpleNFT.burn"
                acceptedValid := okValid
                rejectedBadSig := rejBadSig
                rejectedBadSpend := rejWrongOwner
                compiledBytes := codeBytes.size
                deployedBytes := deployedBytes.size
                detail := if okValid && rejBadSig && rejWrongOwner then "OK (0x41 OP_PUSH_TX + wire scriptSig + terminal owner ECDSA)"
                          else s!"FAIL valid={okValid} badSig={rejBadSig} wrongOwner={rejWrongOwner}" }

/-- **Concrete Spend Witness 7: Shipped `FungibleToken.send` (`sel = 1`, `SIGHASH_ALL | FORKID = 0x41`,
3-method dispatcher + full-balance `700 + 300 = 1000` consolidation transfer!):** -/
def runFungibleTokenSendConcreteWitness : ConcreteWitnessReport :=
  let alicePriv : Int := 11
  let alicePub := ecEncodeCompressed (ecMulGen alicePriv)
  let bobPub := ecEncodeCompressed (ecMulGen 12)
  let tokenId := ByteArray.mk #[0x46, 0x54, 0x01]
  let prog := lowerStatefulContract (shippedFungibleTokenContract tokenId)
  match Pipeline.compileHexSafe prog with
  | .error _ =>
      { contractName := "FungibleToken.send", acceptedValid := false, rejectedBadSig := false,
        rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
        detail := "compileHexSafe failed" }
  | .ok hex =>
      match CompileHexSafeCapstone.hexToBytes hex with
      | none =>
          { contractName := "FungibleToken.send", acceptedValid := false, rejectedBadSig := false,
            rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
            detail := "hexToBytes failed" }
      | some codeBytes =>
          let stateOf (pk : ByteArray) (bal mergeBal : Int) : ByteArray :=
            pk ++ ANF.Eval.Crypto.numToBinFixed bal 8 ++ ANF.Eval.Crypto.numToBinFixed mergeBal 8
          let deployedBytes := assembleDeployedLockingScript codeBytes (some (stateOf alicePub 700 300))
          let outBob := assembleDeployedLockingScript codeBytes (some (stateOf bobPub 1000 0))
          let outShort := assembleDeployedLockingScript codeBytes (some (stateOf bobPub 999 0))
          let tx : SpendingTx :=
            { version := 1
              inputs := [{ prevTxid := dummyTxid32 0x45, prevVout := 0, prevSatoshis := 1500, sequence := 0xffffffff }]
              outputs := [{ satoshis := 1000, lockingScript := outBob }]
              locktime := 0 }
          let txShort : SpendingTx :=
            { tx with outputs := [{ satoshis := 1000, lockingScript := outShort }] }
          let csOff := initialCodeSepOffset codeBytes
          let scriptCode := deployedBytes.extract csOff deployedBytes.size
          match serializeBip143Preimage tx 0 scriptCode 0x41,
                serializeBip143Preimage txShort 0 scriptCode 0x41 with
          | some pre, some preShort =>
              let sig := testOnlyInsecureK1SignSecp256k1Der alicePriv (ANF.Eval.Crypto.hash256 pre) 0x41
              let sigShort := testOnlyInsecureK1SignSecp256k1Der alicePriv (ANF.Eval.Crypto.hash256 preShort) 0x41
              let zeroPkh := ByteArray.mk (Array.replicate 20 0)
              let validArgs : List PushVal :=
                [.bytes codeBytes, .bytes sig, .bytes bobPub, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes pre]
              let badSigArgs : List PushVal :=
                [.bytes codeBytes, .bytes (tamperDerSig sig), .bytes bobPub, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes pre]
              let shortArgs : List PushVal :=
                [.bytes codeBytes, .bytes sigShort, .bytes bobPub, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes preShort]
              let okValid := runConcreteBsvCheck tx deployedBytes validArgs (some 1)
              let rejBadSig := !(runConcreteBsvCheck tx deployedBytes badSigArgs (some 1))
              let rejShort := !(runConcreteBsvCheck txShort deployedBytes shortArgs (some 1))
              { contractName := "FungibleToken.send"
                acceptedValid := okValid
                rejectedBadSig := rejBadSig
                rejectedBadSpend := rejShort
                compiledBytes := codeBytes.size
                deployedBytes := deployedBytes.size
                detail := if okValid && rejBadSig && rejShort then "OK (0x41 OP_PUSH_TX + wire scriptSig + 700+300=1000 full send)"
                          else s!"FAIL valid={okValid} badSig={rejBadSig} shortOut={rejShort}" }
          | _, _ =>
              { contractName := "FungibleToken.send", acceptedValid := false, rejectedBadSig := false,
                rejectedBadSpend := false, compiledBytes := codeBytes.size, deployedBytes := deployedBytes.size,
                detail := "serializeBip143Preimage failed" }

/-- **Concrete Spend Witness 8: Shipped `FungibleToken.merge` (`sel = 2`, `SIGHASH_ALL | FORKID = 0x41`,
2-input spending tx + real wire-serialized companion parent tx parser + `1000 + (200+50) = 1250` conservation!):** -/
def runFungibleTokenMergeConcreteWitness : ConcreteWitnessReport :=
  let alicePriv : Int := 11
  let alicePub := ecEncodeCompressed (ecMulGen alicePriv)
  let tokenId := ByteArray.mk #[0x46, 0x54, 0x01]
  let prog := lowerStatefulContract (shippedFungibleTokenContract tokenId)
  match Pipeline.compileHexSafe prog with
  | .error _ =>
      { contractName := "FungibleToken.merge", acceptedValid := false, rejectedBadSig := false,
        rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
        detail := "compileHexSafe failed" }
  | .ok hex =>
      match CompileHexSafeCapstone.hexToBytes hex with
      | none =>
          { contractName := "FungibleToken.merge", acceptedValid := false, rejectedBadSig := false,
            rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
            detail := "hexToBytes failed" }
      | some codeBytes =>
          let stateOf (pk : ByteArray) (bal mergeBal : Int) : ByteArray :=
            pk ++ ANF.Eval.Crypto.numToBinFixed bal 8 ++ ANF.Eval.Crypto.numToBinFixed mergeBal 8
          let deployedBytes := assembleDeployedLockingScript codeBytes (some (stateOf alicePub 1000 0))
          let companionDeployed := assembleDeployedLockingScript codeBytes (some (stateOf alicePub 200 50))
          let otherParentTx : SpendingTx :=
            { version := 1
              inputs := [{ prevTxid := dummyTxid32 0x51, prevVout := 0, prevSatoshis := 2000, sequence := 0xffffffff }]
              outputs := [{ satoshis := 1000, lockingScript := companionDeployed }]
              locktime := 0 }
          let otherParentTxBytes := serializeSpendingTx otherParentTx
          let companionTxid := txidOf otherParentTx
          let outMerged := assembleDeployedLockingScript codeBytes (some (stateOf alicePub 1000 250))
          let outInflated := assembleDeployedLockingScript codeBytes (some (stateOf alicePub 1000 251))
          let tx : SpendingTx :=
            { version := 1
              inputs :=
                [ { prevTxid := dummyTxid32 0x55, prevVout := 0, prevSatoshis := 1000, sequence := 0xffffffff }
                , { prevTxid := companionTxid, prevVout := 0, prevSatoshis := 1000, sequence := 0xffffffff } ]
              outputs := [{ satoshis := 1000, lockingScript := outMerged }]
              locktime := 0 }
          let txInflated : SpendingTx :=
            { tx with outputs := [{ satoshis := 1000, lockingScript := outInflated }] }
          let allPrevouts := serializeAllPrevouts tx.inputs
          let csOff := initialCodeSepOffset codeBytes
          let scriptCode := deployedBytes.extract csOff deployedBytes.size
          match serializeBip143Preimage tx 0 scriptCode 0x41,
                serializeBip143Preimage txInflated 0 scriptCode 0x41 with
          | some pre, some preInf =>
              let sig := testOnlyInsecureK1SignSecp256k1Der alicePriv (ANF.Eval.Crypto.hash256 pre) 0x41
              let sigInf := testOnlyInsecureK1SignSecp256k1Der alicePriv (ANF.Eval.Crypto.hash256 preInf) 0x41
              let zeroPkh := ByteArray.mk (Array.replicate 20 0)
              let validArgs : List PushVal :=
                [ .bytes codeBytes, .bytes sig, .bigint 250, .bytes allPrevouts,
                  .bytes otherParentTxBytes, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes pre ]
              let badSigArgs : List PushVal :=
                [ .bytes codeBytes, .bytes (tamperDerSig sig), .bigint 250, .bytes allPrevouts,
                  .bytes otherParentTxBytes, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes pre ]
              let infArgs : List PushVal :=
                [ .bytes codeBytes, .bytes sigInf, .bigint 251, .bytes allPrevouts,
                  .bytes otherParentTxBytes, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes preInf ]
              let okValid := runConcreteBsvCheck tx deployedBytes validArgs (some 2)
              let rejBadSig := !(runConcreteBsvCheck tx deployedBytes badSigArgs (some 2))
              let rejInf := !(runConcreteBsvCheck txInflated deployedBytes infArgs (some 2))
              { contractName := "FungibleToken.merge"
                acceptedValid := okValid
                rejectedBadSig := rejBadSig
                rejectedBadSpend := rejInf
                compiledBytes := codeBytes.size
                deployedBytes := deployedBytes.size
                detail := if okValid && rejBadSig && rejInf then "OK (0x41 OP_PUSH_TX + wire scriptSig + 2-input companion parent tx parser)"
                          else s!"FAIL valid={okValid} badSig={rejBadSig} inflated={rejInf}" }
          | _, _ =>
              { contractName := "FungibleToken.merge", acceptedValid := false, rejectedBadSig := false,
                rejectedBadSpend := false, compiledBytes := codeBytes.size, deployedBytes := deployedBytes.size,
                detail := "serializeBip143Preimage failed" }

/-- **Concrete Spend Witness 9: Shipped `Escrow.release` (`sel = 0`, `SIGHASH_ALL | FORKID = 0x41`,
2-of-2 seller + arbiter ECDSA signatures!):** -/
def runEscrowReleaseConcreteWitness : ConcreteWitnessReport :=
  let buyerPriv : Int := 13
  let sellerPriv : Int := 14
  let arbiterPriv : Int := 15
  let buyerPub := ecEncodeCompressed (ecMulGen buyerPriv)
  let sellerPub := ecEncodeCompressed (ecMulGen sellerPriv)
  let arbiterPub := ecEncodeCompressed (ecMulGen arbiterPriv)
  let prog := shippedEscrowProg buyerPub sellerPub arbiterPub
  match Pipeline.compileHexSafe prog with
  | .error _ =>
      { contractName := "Escrow.release", acceptedValid := false, rejectedBadSig := false,
        rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
        detail := "compileHexSafe failed" }
  | .ok hex =>
      match CompileHexSafeCapstone.hexToBytes hex with
      | none =>
          { contractName := "Escrow.release", acceptedValid := false, rejectedBadSig := false,
            rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
            detail := "hexToBytes failed" }
      | some codeBytes =>
          let tx : SpendingTx :=
            { version := 1
              inputs := [{ prevTxid := dummyTxid32 0x66, prevVout := 0, prevSatoshis := 5000, sequence := 0xffffffff }]
              outputs := [{ satoshis := 4800, lockingScript := ByteArray.mk #[0x51] }]
              locktime := 0 }
          let csOff := initialCodeSepOffset codeBytes
          let scriptCode := codeBytes.extract csOff codeBytes.size
          match serializeBip143Preimage tx 0 scriptCode 0x41 with
          | none =>
              { contractName := "Escrow.release", acceptedValid := false, rejectedBadSig := false,
                rejectedBadSpend := false, compiledBytes := codeBytes.size, deployedBytes := codeBytes.size,
                detail := "serializeBip143Preimage failed" }
          | some pre =>
              let digest := ANF.Eval.Crypto.hash256 pre
              let sellerSig := testOnlyInsecureK1SignSecp256k1Der sellerPriv digest 0x41
              let arbiterSig := testOnlyInsecureK1SignSecp256k1Der arbiterPriv digest 0x41
              let buyerSig := testOnlyInsecureK1SignSecp256k1Der buyerPriv digest 0x41
              let okValid := runConcreteBsvCheck tx codeBytes [.bytes sellerSig, .bytes arbiterSig] (some 0)
              let rejBadSig := !(runConcreteBsvCheck tx codeBytes [.bytes sellerSig, .bytes (tamperDerSig arbiterSig)] (some 0))
              let rejWrongSeller := !(runConcreteBsvCheck tx codeBytes [.bytes buyerSig, .bytes arbiterSig] (some 0))
              { contractName := "Escrow.release"
                acceptedValid := okValid
                rejectedBadSig := rejBadSig
                rejectedBadSpend := rejWrongSeller
                compiledBytes := codeBytes.size
                deployedBytes := codeBytes.size
                detail := if okValid && rejBadSig && rejWrongSeller then "OK (2-party seller + arbiter ECDSA + wire scriptSig + strict BSV VM)"
                          else s!"FAIL valid={okValid} badArb={rejBadSig} wrongSeller={rejWrongSeller}" }

/-- Find the post-`OP_CODESEPARATOR` byte offset (`endOff`) of the first top-level
`OP_CODESEPARATOR` opcode in `codeBytes` (0 if none). -/
def firstCodeSepEndOffset (codeBytes : ByteArray) : Nat :=
  match parseScriptWithOffsets codeBytes with
  | .ok sops =>
      match sops.find? (fun
        | .leaf (.opcode "OP_CODESEPARATOR") _ _ _ _ => true
        | _ => false) with
      | some (.leaf _ _ endOff _ _) => endOff
      | _ => 0
  | .error _ => 0

/-- **Concrete Spend Witness 10: Shipped `CovenantVault.spend` (`SIGHASH_ALL | FORKID = 0x41`,
owner ECDSA before mid-script `OP_CODESEPARATOR` + `OP_PUSH_TX` after `OP_CODESEPARATOR` +
P2PKH output commitment to `recipient` & `minAmount = 5000`!):** -/
def runCovenantVaultSpendConcreteWitness : ConcreteWitnessReport :=
  let ownerPriv : Int := 17
  let ownerPub := ecEncodeCompressed (ecMulGen ownerPriv)
  let recipientPub := ecEncodeCompressed (ecMulGen 18)
  let recipientPkh := ANF.Eval.Crypto.hash160 recipientPub
  let prog := shippedCovenantVaultProg ownerPub recipientPkh 5000
  match Pipeline.compileHexSafe prog with
  | .error _ =>
      { contractName := "CovenantVault.spend", acceptedValid := false, rejectedBadSig := false,
        rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
        detail := "compileHexSafe failed" }
  | .ok hex =>
      match CompileHexSafeCapstone.hexToBytes hex with
      | none =>
          { contractName := "CovenantVault.spend", acceptedValid := false, rejectedBadSig := false,
            rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
            detail := "hexToBytes failed" }
      | some codeBytes =>
          let p2pkhOut := ByteArray.mk #[0x76, 0xa9, 0x14] ++ recipientPkh ++ ByteArray.mk #[0x88, 0xac]
          let tx : SpendingTx :=
            { version := 1
              inputs := [{ prevTxid := dummyTxid32 0x77, prevVout := 0, prevSatoshis := 6000, sequence := 0xffffffff }]
              outputs := [{ satoshis := 5000, lockingScript := p2pkhOut }]
              locktime := 0 }
          let txUnderpay : SpendingTx :=
            { tx with outputs := [{ satoshis := 4999, lockingScript := p2pkhOut }] }
          let csOff := firstCodeSepEndOffset codeBytes
          let scriptCodePostCs := codeBytes.extract csOff codeBytes.size
          match serializeBip143Preimage tx 0 codeBytes 0x41,
                serializeBip143Preimage tx 0 scriptCodePostCs 0x41,
                serializeBip143Preimage txUnderpay 0 codeBytes 0x41,
                serializeBip143Preimage txUnderpay 0 scriptCodePostCs 0x41 with
          | some preSig, some prePushTx, some preSigUnder, some prePushTxUnder =>
              let sig := testOnlyInsecureK1SignSecp256k1Der ownerPriv (ANF.Eval.Crypto.hash256 preSig) 0x41
              let sigUnder := testOnlyInsecureK1SignSecp256k1Der ownerPriv (ANF.Eval.Crypto.hash256 preSigUnder) 0x41
              let okValid := runConcreteBsvCheck tx codeBytes [.bytes sig, .bytes prePushTx] none
              let rejBadSig := !(runConcreteBsvCheck tx codeBytes [.bytes (tamperDerSig sig), .bytes prePushTx] none)
              let rejUnder := !(runConcreteBsvCheck txUnderpay codeBytes [.bytes sigUnder, .bytes prePushTxUnder] none)
              { contractName := "CovenantVault.spend"
                acceptedValid := okValid
                rejectedBadSig := rejBadSig
                rejectedBadSpend := rejUnder
                compiledBytes := codeBytes.size
                deployedBytes := codeBytes.size
                detail := if okValid && rejBadSig && rejUnder then "OK (mid-script OP_CODESEPARATOR + wire scriptSig + 0x41 OP_PUSH_TX)"
                          else s!"FAIL valid={okValid} badSig={rejBadSig} underpay={rejUnder}" }
          | _, _, _, _ =>
              { contractName := "CovenantVault.spend", acceptedValid := false, rejectedBadSig := false,
                rejectedBadSpend := false, compiledBytes := codeBytes.size, deployedBytes := codeBytes.size,
                detail := "serializeBip143Preimage failed" }

/-- Tier 1 / Wave 91: Exportable concrete spend transaction for cross-checking against
external BSV consensus oracles (`bsv-script-lean` `bsvs corpus --config sv` and `--config teranode`). -/
structure ConcreteSpendExport where
  id : String
  rule : String
  tx : SpendingTx
  deployedBytes : ByteArray
  unlockBytes : ByteArray
  expectValid : Bool
  consensus : Bool := false
  /-- Optional real prevout locking scripts for inputs `1, 2, ...` (index `k - 1` → input `k`).
  When omitted, falls back to `OP_TRUE` (`51`) for synthetic companion inputs. -/
  extraPrevoutScripts : List ByteArray := []

private def cwHexDigit (n : Nat) : Char :=
  if n < 10 then Char.ofNat (48 + n) else Char.ofNat (87 + n)

private def cwBytesToHex (bs : ByteArray) : String := Id.run do
  let mut s := ""
  for i in [:bs.size] do
    let b := (bs.get! i).toNat
    s := s.push (cwHexDigit (b / 16))
    s := s.push (cwHexDigit (b % 16))
  return s

/-- Serialize a `ConcreteSpendExport` as a single `bsvs corpus` JSONL line (inserting
`unlockBytes` into input 0's `scriptSig` and formatting prevout `txid`s in Bitcoin display
byte order). -/
def ConcreteSpendExport.toBsvsJsonl (e : ConcreteSpendExport) : String :=
  let txWithSig : SpendingTx :=
    { e.tx with
      inputs := match e.tx.inputs with
        | i0 :: rest => { i0 with scriptSig := e.unlockBytes } :: rest
        | [] => [] }
  let txHex := cwBytesToHex (serializeSpendingTx txWithSig)
  let rec fmtPrevouts (idx : Nat) : List TxInput → List String
    | [] => []
    | inp :: rest =>
        let txidDisp := cwBytesToHex (reverseBytes inp.prevTxid)
        let lockHex :=
          if idx == 0 then cwBytesToHex e.deployedBytes
          else match e.extraPrevoutScripts[idx - 1]? with
            | some bs => cwBytesToHex bs
            | none => "51"
        let item :=
          s!"\{\"txid\":\"{txidDisp}\",\"vout\":{inp.prevVout.toNat},\"script\":\"{lockHex}\",\"satoshis\":{inp.prevSatoshis.toNat},\"height\":967896}"
        item :: fmtPrevouts (idx + 1) rest
  let prevoutsJson := String.intercalate "," (fmtPrevouts 0 e.tx.inputs)
  let ver := e.tx.version.toNat
  s!"\{\"id\":\"{e.id}\",\"family\":\"runar-spend\",\"rule\":\"{e.rule}\",\"tx\":\"{txHex}\",\"prevouts\":[{prevoutsJson}],\"params\":\{\"spend_height\":967896,\"era\":\"post-chronicle\",\"consensus\":{e.consensus},\"tx_version\":{ver}},\"expect\":\{\"valid\":{e.expectValid}}}"

private def mkThreeExports (prefixName rule : String) (deployedBytes : ByteArray)
    (txValid txBadSpend : SpendingTx)
    (argsValid argsBadSig argsBadSpend : List PushVal) (sel? : Option Nat) :
    List ConcreteSpendExport :=
  [ { id := s!"{prefixName}.valid", rule, tx := txValid, deployedBytes,
      unlockBytes := encodeSdkUnlockingScript argsValid sel?, expectValid := true }
  , { id := s!"{prefixName}.badSig", rule, tx := txValid, deployedBytes,
      unlockBytes := encodeSdkUnlockingScript argsBadSig sel?, expectValid := false }
  , { id := s!"{prefixName}.badSpend", rule, tx := txBadSpend, deployedBytes,
      unlockBytes := encodeSdkUnlockingScript argsBadSpend sel?, expectValid := false } ]

/-- Export all 30 concrete strict-BSV `nVersion = 1` spend transactions (10 flagship contracts ×
3: valid + badSig + domain-tampered spend) for `runarVerify --dump-concrete-witnesses` and
Tier 1 `bsv-script-lean` (`bsvs corpus --config sv` & `--config teranode`) cross-checking. -/
def exportAllConcreteSpendWitnesses : List ConcreteSpendExport := Id.run do
  let mut out : List ConcreteSpendExport := []
  -- 1. P2PKH.unlock
  let alicePriv : Int := 2
  let alicePub := ecEncodeCompressed (ecMulGen alicePriv)
  let bobPub := ecEncodeCompressed (ecMulGen 3)
  let alicePkh := ANF.Eval.Crypto.hash160 alicePub
  if let .ok hex := Pipeline.compileHexSafe (concreteP2pkhProgram alicePkh) then
    if let some codeBytes := CompileHexSafeCapstone.hexToBytes hex then
      let tx : SpendingTx :=
        { version := 1
          inputs := [{ prevTxid := dummyTxid32 0x11, prevVout := 0, prevSatoshis := 10000, sequence := 0xffffffff }]
          outputs := [{ satoshis := 9500, lockingScript := ByteArray.mk #[0x51] }]
          locktime := 0 }
      if let some pre := serializeBip143Preimage tx 0 codeBytes 0x41 then
        let sig := testOnlyInsecureK1SignSecp256k1Der alicePriv (ANF.Eval.Crypto.hash256 pre) 0x41
        out := out ++ mkThreeExports "P2PKH.unlock" "p2pkh" codeBytes tx tx
          [.bytes sig, .bytes alicePub] [.bytes (tamperDerSig sig), .bytes alicePub] [.bytes sig, .bytes bobPub] none
  -- 2. Auction.bid
  let auctioneerPriv : Int := 3
  let auctioneerPub := ecEncodeCompressed (ecMulGen auctioneerPriv)
  let oldBidderPub := ecEncodeCompressed (ecMulGen 4)
  let newBidderPriv : Int := 5
  let newBidderPub := ecEncodeCompressed (ecMulGen newBidderPriv)
  if let .ok hex := Pipeline.compileHexSafe (lowerStatefulContract (shippedAuctionContract auctioneerPub 500)) then
    if let some codeBytes := CompileHexSafeCapstone.hexToBytes hex then
      let oldState := oldBidderPub ++ ANF.Eval.Crypto.numToBinFixed 1000 8
      let deployedBytes := assembleDeployedLockingScript codeBytes (some oldState)
      let nextLocking := assembleDeployedLockingScript codeBytes (some (newBidderPub ++ ANF.Eval.Crypto.numToBinFixed 1500 8))
      let underbidLocking := assembleDeployedLockingScript codeBytes (some (newBidderPub ++ ANF.Eval.Crypto.numToBinFixed 900 8))
      let txBid : SpendingTx :=
        { version := 1
          inputs :=
            [ { prevTxid := dummyTxid32 0x22, prevVout := 0, prevSatoshis := 1000, sequence := 0xfffffffe }
            , { prevTxid := dummyTxid32 0x23, prevVout := 1, prevSatoshis := 2000, sequence := 0xfffffffe } ]
          outputs := [{ satoshis := 2500, lockingScript := nextLocking }]
          locktime := 100 }
      let txUnder : SpendingTx := { txBid with outputs := [{ satoshis := 1900, lockingScript := underbidLocking }] }
      let csOff := initialCodeSepOffset codeBytes
      let scriptCode := deployedBytes.extract csOff deployedBytes.size
      if let (some pre, some preU) := (serializeBip143Preimage txBid 0 scriptCode 0x43, serializeBip143Preimage txUnder 0 scriptCode 0x43) then
        let sig := testOnlyInsecureK1SignSecp256k1Der newBidderPriv (ANF.Eval.Crypto.hash256 pre) 0x43
        let sigU := testOnlyInsecureK1SignSecp256k1Der newBidderPriv (ANF.Eval.Crypto.hash256 preU) 0x43
        out := out ++ mkThreeExports "Auction.bid" "stateful-auction-bid" deployedBytes txBid txUnder
          [.bytes codeBytes, .bytes sig, .bytes newBidderPub, .bigint 1500, .bigint 2500, .bytes pre]
          [.bytes codeBytes, .bytes (tamperDerSig sig), .bytes newBidderPub, .bigint 1500, .bigint 2500, .bytes pre]
          [.bytes codeBytes, .bytes sigU, .bytes newBidderPub, .bigint 900, .bigint 1900, .bytes preU] (some 0)
      -- 3. Auction.close
      let txClose : SpendingTx :=
        { version := 1
          inputs := [{ prevTxid := dummyTxid32 0x25, prevVout := 0, prevSatoshis := 2500, sequence := 0xfffffffe }]
          outputs := [{ satoshis := 2400, lockingScript := ByteArray.mk #[0x51] }]
          locktime := 500 }
      let txEarly : SpendingTx := { txClose with locktime := 499 }
      if let (some pre, some preE) := (serializeBip143Preimage txClose 0 scriptCode 0x41, serializeBip143Preimage txEarly 0 scriptCode 0x41) then
        let sig := testOnlyInsecureK1SignSecp256k1Der auctioneerPriv (ANF.Eval.Crypto.hash256 pre) 0x41
        let sigE := testOnlyInsecureK1SignSecp256k1Der auctioneerPriv (ANF.Eval.Crypto.hash256 preE) 0x41
        out := out ++ mkThreeExports "Auction.close" "stateful-auction-close" deployedBytes txClose txEarly
          [.bytes sig, .bytes pre] [.bytes (tamperDerSig sig), .bytes pre] [.bytes sigE, .bytes preE] (some 1)
  -- 4 & 5. SimpleNFT.transfer & SimpleNFT.burn
  let ownerPriv : Int := 7
  let ownerPub := ecEncodeCompressed (ecMulGen ownerPriv)
  let newOwnerPub := ecEncodeCompressed (ecMulGen 8)
  let attackerPriv : Int := 9
  let nftTokenId := ByteArray.mk #[0x4e, 0x46, 0x54, 0x01]
  let nftMeta := ByteArray.mk #[0x69, 0x70, 0x66, 0x73]
  if let .ok hex := Pipeline.compileHexSafe (lowerStatefulContract (shippedSimpleNftContract nftTokenId nftMeta)) then
    if let some codeBytes := CompileHexSafeCapstone.hexToBytes hex then
      let deployedBytes := assembleDeployedLockingScript codeBytes (some ownerPub)
      let nextLocking := assembleDeployedLockingScript codeBytes (some newOwnerPub)
      let csOff := initialCodeSepOffset codeBytes
      let scriptCode := deployedBytes.extract csOff deployedBytes.size
      let txTr : SpendingTx :=
        { version := 1
          inputs :=
            [ { prevTxid := dummyTxid32 0x33, prevVout := 0, prevSatoshis := 1000, sequence := 0xffffffff }
            , { prevTxid := dummyTxid32 0x34, prevVout := 1, prevSatoshis := 500, sequence := 0xffffffff } ]
          outputs := [{ satoshis := 1000, lockingScript := nextLocking }]
          locktime := 0 }
      let txWrong : SpendingTx := { txTr with outputs := [{ satoshis := 1000, lockingScript := deployedBytes }] }
      let zeroPkh := ByteArray.mk (Array.replicate 20 0)
      if let (some pre, some preW) := (serializeBip143Preimage txTr 0 scriptCode 0x41, serializeBip143Preimage txWrong 0 scriptCode 0x41) then
        let sig := testOnlyInsecureK1SignSecp256k1Der ownerPriv (ANF.Eval.Crypto.hash256 pre) 0x41
        let sigW := testOnlyInsecureK1SignSecp256k1Der ownerPriv (ANF.Eval.Crypto.hash256 preW) 0x41
        out := out ++ mkThreeExports "SimpleNFT.transfer" "stateful-nft-transfer" deployedBytes txTr txWrong
          [.bytes codeBytes, .bytes sig, .bytes newOwnerPub, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes pre]
          [.bytes codeBytes, .bytes (tamperDerSig sig), .bytes newOwnerPub, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes pre]
          [.bytes codeBytes, .bytes sigW, .bytes newOwnerPub, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes preW] (some 0)
      let txBurn : SpendingTx :=
        { version := 1
          inputs := [{ prevTxid := dummyTxid32 0x35, prevVout := 0, prevSatoshis := 1000, sequence := 0xffffffff }]
          outputs := [{ satoshis := 900, lockingScript := ByteArray.mk #[0x51] }]
          locktime := 0 }
      if let some pre := serializeBip143Preimage txBurn 0 scriptCode 0x41 then
        let d := ANF.Eval.Crypto.hash256 pre
        let sig := testOnlyInsecureK1SignSecp256k1Der ownerPriv d 0x41
        let aSig := testOnlyInsecureK1SignSecp256k1Der attackerPriv d 0x41
        out := out ++ mkThreeExports "SimpleNFT.burn" "stateful-nft-burn" deployedBytes txBurn txBurn
          [.bytes sig, .bytes pre] [.bytes (tamperDerSig sig), .bytes pre] [.bytes aSig, .bytes pre] (some 1)
  -- 6, 7 & 8. FungibleToken.transfer, send, merge
  let ftAlicePriv : Int := 11
  let ftAlicePub := ecEncodeCompressed (ecMulGen ftAlicePriv)
  let ftBobPub := ecEncodeCompressed (ecMulGen 12)
  let ftTokenId := ByteArray.mk #[0x46, 0x54, 0x01]
  if let .ok hex := Pipeline.compileHexSafe (lowerStatefulContract (shippedFungibleTokenContract ftTokenId)) then
    if let some codeBytes := CompileHexSafeCapstone.hexToBytes hex then
      let stateOf (pk : ByteArray) (bal mergeBal : Int) : ByteArray :=
        pk ++ ANF.Eval.Crypto.numToBinFixed bal 8 ++ ANF.Eval.Crypto.numToBinFixed mergeBal 8
      let zeroPkh := ByteArray.mk (Array.replicate 20 0)
      let csOff := initialCodeSepOffset codeBytes
      -- transfer
      let depTr := assembleDeployedLockingScript codeBytes (some (stateOf ftAlicePub 1000 0))
      let outBob := assembleDeployedLockingScript codeBytes (some (stateOf ftBobPub 400 0))
      let outAlice := assembleDeployedLockingScript codeBytes (some (stateOf ftAlicePub 600 0))
      let outInf := assembleDeployedLockingScript codeBytes (some (stateOf ftBobPub 401 0))
      let txFtTr : SpendingTx :=
        { version := 1
          inputs := [{ prevTxid := dummyTxid32 0x44, prevVout := 0, prevSatoshis := 2500, sequence := 0xffffffff }]
          outputs := [{ satoshis := 1000, lockingScript := outBob }, { satoshis := 1000, lockingScript := outAlice }]
          locktime := 0 }
      let txFtInf : SpendingTx :=
        { txFtTr with outputs := [{ satoshis := 1000, lockingScript := outInf }, { satoshis := 1000, lockingScript := outAlice }] }
      let scTr := depTr.extract csOff depTr.size
      if let (some pre, some preI) := (serializeBip143Preimage txFtTr 0 scTr 0x41, serializeBip143Preimage txFtInf 0 scTr 0x41) then
        let sig := testOnlyInsecureK1SignSecp256k1Der ftAlicePriv (ANF.Eval.Crypto.hash256 pre) 0x41
        let sigI := testOnlyInsecureK1SignSecp256k1Der ftAlicePriv (ANF.Eval.Crypto.hash256 preI) 0x41
        out := out ++ mkThreeExports "FungibleToken.transfer" "stateful-ft-transfer" depTr txFtTr txFtInf
          [.bytes codeBytes, .bytes sig, .bytes ftBobPub, .bigint 400, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes pre]
          [.bytes codeBytes, .bytes (tamperDerSig sig), .bytes ftBobPub, .bigint 400, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes pre]
          [.bytes codeBytes, .bytes sigI, .bytes ftBobPub, .bigint 400, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes preI] (some 0)
      -- send
      let depSend := assembleDeployedLockingScript codeBytes (some (stateOf ftAlicePub 700 300))
      let outSendBob := assembleDeployedLockingScript codeBytes (some (stateOf ftBobPub 1000 0))
      let outSendShort := assembleDeployedLockingScript codeBytes (some (stateOf ftBobPub 999 0))
      let txSend : SpendingTx :=
        { version := 1
          inputs := [{ prevTxid := dummyTxid32 0x45, prevVout := 0, prevSatoshis := 1500, sequence := 0xffffffff }]
          outputs := [{ satoshis := 1000, lockingScript := outSendBob }]
          locktime := 0 }
      let txSendShort : SpendingTx := { txSend with outputs := [{ satoshis := 1000, lockingScript := outSendShort }] }
      let scSend := depSend.extract csOff depSend.size
      if let (some pre, some preS) := (serializeBip143Preimage txSend 0 scSend 0x41, serializeBip143Preimage txSendShort 0 scSend 0x41) then
        let sig := testOnlyInsecureK1SignSecp256k1Der ftAlicePriv (ANF.Eval.Crypto.hash256 pre) 0x41
        let sigS := testOnlyInsecureK1SignSecp256k1Der ftAlicePriv (ANF.Eval.Crypto.hash256 preS) 0x41
        out := out ++ mkThreeExports "FungibleToken.send" "stateful-ft-send" depSend txSend txSendShort
          [.bytes codeBytes, .bytes sig, .bytes ftBobPub, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes pre]
          [.bytes codeBytes, .bytes (tamperDerSig sig), .bytes ftBobPub, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes pre]
          [.bytes codeBytes, .bytes sigS, .bytes ftBobPub, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes preS] (some 1)
      -- merge
      let depMerge := assembleDeployedLockingScript codeBytes (some (stateOf ftAlicePub 1000 0))
      let compDep := assembleDeployedLockingScript codeBytes (some (stateOf ftAlicePub 200 50))
      let otherParentTx : SpendingTx :=
        { version := 1
          inputs := [{ prevTxid := dummyTxid32 0x51, prevVout := 0, prevSatoshis := 2000, sequence := 0xffffffff }]
          outputs := [{ satoshis := 1000, lockingScript := compDep }]
          locktime := 0 }
      let otherParentTxBytes := serializeSpendingTx otherParentTx
      let companionTxid := txidOf otherParentTx
      let outMerged := assembleDeployedLockingScript codeBytes (some (stateOf ftAlicePub 1000 250))
      let outMergeInf := assembleDeployedLockingScript codeBytes (some (stateOf ftAlicePub 1000 251))
      let txMerge : SpendingTx :=
        { version := 1
          inputs :=
            [ { prevTxid := dummyTxid32 0x55, prevVout := 0, prevSatoshis := 1000, sequence := 0xffffffff }
            , { prevTxid := companionTxid, prevVout := 0, prevSatoshis := 1000, sequence := 0xffffffff } ]
          outputs := [{ satoshis := 1000, lockingScript := outMerged }]
          locktime := 0 }
      let txMergeInf : SpendingTx := { txMerge with outputs := [{ satoshis := 1000, lockingScript := outMergeInf }] }
      let allPrevouts := serializeAllPrevouts txMerge.inputs
      let scMerge := depMerge.extract csOff depMerge.size
      if let (some pre, some preI) := (serializeBip143Preimage txMerge 0 scMerge 0x41, serializeBip143Preimage txMergeInf 0 scMerge 0x41) then
        let sig := testOnlyInsecureK1SignSecp256k1Der ftAlicePriv (ANF.Eval.Crypto.hash256 pre) 0x41
        let sigI := testOnlyInsecureK1SignSecp256k1Der ftAlicePriv (ANF.Eval.Crypto.hash256 preI) 0x41
        out := out ++ mkThreeExports "FungibleToken.merge" "stateful-ft-merge" depMerge txMerge txMergeInf
          [.bytes codeBytes, .bytes sig, .bigint 250, .bytes allPrevouts, .bytes otherParentTxBytes, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes pre]
          [.bytes codeBytes, .bytes (tamperDerSig sig), .bigint 250, .bytes allPrevouts, .bytes otherParentTxBytes, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes pre]
          [.bytes codeBytes, .bytes sigI, .bigint 251, .bytes allPrevouts, .bytes otherParentTxBytes, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes preI] (some 2)
  -- 9. Escrow.release
  let buyerPriv : Int := 13
  let sellerPriv : Int := 14
  let arbiterPriv : Int := 15
  let buyerPub := ecEncodeCompressed (ecMulGen buyerPriv)
  let sellerPub := ecEncodeCompressed (ecMulGen sellerPriv)
  let arbiterPub := ecEncodeCompressed (ecMulGen arbiterPriv)
  if let .ok hex := Pipeline.compileHexSafe (shippedEscrowProg buyerPub sellerPub arbiterPub) then
    if let some codeBytes := CompileHexSafeCapstone.hexToBytes hex then
      let txEsc : SpendingTx :=
        { version := 1
          inputs := [{ prevTxid := dummyTxid32 0x66, prevVout := 0, prevSatoshis := 5000, sequence := 0xffffffff }]
          outputs := [{ satoshis := 4800, lockingScript := ByteArray.mk #[0x51] }]
          locktime := 0 }
      let csOff := initialCodeSepOffset codeBytes
      let scEsc := codeBytes.extract csOff codeBytes.size
      if let some pre := serializeBip143Preimage txEsc 0 scEsc 0x41 then
        let d := ANF.Eval.Crypto.hash256 pre
        let sSig := testOnlyInsecureK1SignSecp256k1Der sellerPriv d 0x41
        let aSig := testOnlyInsecureK1SignSecp256k1Der arbiterPriv d 0x41
        let bSig := testOnlyInsecureK1SignSecp256k1Der buyerPriv d 0x41
        out := out ++ mkThreeExports "Escrow.release" "escrow-2of2" codeBytes txEsc txEsc
          [.bytes sSig, .bytes aSig] [.bytes sSig, .bytes (tamperDerSig aSig)] [.bytes bSig, .bytes aSig] (some 0)
  -- 10. CovenantVault.spend
  let vOwnerPriv : Int := 17
  let vOwnerPub := ecEncodeCompressed (ecMulGen vOwnerPriv)
  let vRecipPub := ecEncodeCompressed (ecMulGen 18)
  let vRecipPkh := ANF.Eval.Crypto.hash160 vRecipPub
  if let .ok hex := Pipeline.compileHexSafe (shippedCovenantVaultProg vOwnerPub vRecipPkh 5000) then
    if let some codeBytes := CompileHexSafeCapstone.hexToBytes hex then
      let p2pkhOut := ByteArray.mk #[0x76, 0xa9, 0x14] ++ vRecipPkh ++ ByteArray.mk #[0x88, 0xac]
      let txV : SpendingTx :=
        { version := 1
          inputs := [{ prevTxid := dummyTxid32 0x77, prevVout := 0, prevSatoshis := 6000, sequence := 0xffffffff }]
          outputs := [{ satoshis := 5000, lockingScript := p2pkhOut }]
          locktime := 0 }
      let txVUnder : SpendingTx := { txV with outputs := [{ satoshis := 4999, lockingScript := p2pkhOut }] }
      let csOff := firstCodeSepEndOffset codeBytes
      let scPostCs := codeBytes.extract csOff codeBytes.size
      if let (some preSig, some prePT, some preSigU, some prePTU) :=
          (serializeBip143Preimage txV 0 codeBytes 0x41,
           serializeBip143Preimage txV 0 scPostCs 0x41,
           serializeBip143Preimage txVUnder 0 codeBytes 0x41,
           serializeBip143Preimage txVUnder 0 scPostCs 0x41) then
        let sig := testOnlyInsecureK1SignSecp256k1Der vOwnerPriv (ANF.Eval.Crypto.hash256 preSig) 0x41
        let sigU := testOnlyInsecureK1SignSecp256k1Der vOwnerPriv (ANF.Eval.Crypto.hash256 preSigU) 0x41
        out := out ++ mkThreeExports "CovenantVault.spend" "covenant-mid-codesep" codeBytes txV txVUnder
          [.bytes sig, .bytes prePT] [.bytes (tamperDerSig sig), .bytes prePT] [.bytes sigU, .bytes prePTU] none
  return out

/-- Run all 10 concrete end-to-end strict-BSV ECDSA-signed spend witnesses + decompression parity check. -/
def runAllConcreteSpendWitnesses : Bool × List ConcreteWitnessReport :=
  let decompAnySOk := ecDecompressPubKeyRaw anySPubKey == some (makePoint anySPubX anySPubY)
  let reports :=
    [ runP2PKHConcreteWitness
    , runAuctionBidConcreteWitness
    , runAuctionCloseConcreteWitness
    , runSimpleNftTransferConcreteWitness
    , runSimpleNftBurnConcreteWitness
    , runFungibleTokenTransferConcreteWitness
    , runFungibleTokenSendConcreteWitness
    , runFungibleTokenMergeConcreteWitness
    , runEscrowReleaseConcreteWitness
    , runCovenantVaultSpendConcreteWitness ]
  let allOk := decompAnySOk && reports.all fun r => r.acceptedValid && r.rejectedBadSig && r.rejectedBadSpend
  (allOk, reports)

/-! ## Part 3: Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms ecdsaVerifyDerSecp256k1_anySPubKey_eq
#audit_axioms ecdsaVerifyDerSecp256k1_anySDerSig_iff
#audit_axioms ecdsaVerifyDerSecp256k1_satisfies_EcdsaVerifySoundForTxHash
#audit_axioms ecdsaVerifyDerSecp256k1_concrete_txHash_witness
#audit_axioms ecdsaVerifySecp256k1_sign_k1_sound
#audit_axioms ecDecompressPubKeyRaw_ecEncodeCompressed
#audit_axioms ecDecompressPubKey_ecEncodeCompressed
#audit_axioms parseDerSigRS_signSecp256k1Der_stripFlag
#audit_axioms ecdsaVerifyDerSecp256k1_sign_sound

end ConcreteSpendWitnesses
end CompSim
end RunarVerification.Stack
