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

/-- Decode a 33-byte compressed (`0x02`/`0x03 || x`, via Tonelli–Shanks `y = (x³ + 7)^((p+1)/4) mod p`)
OR 65-byte uncompressed (`0x04 || x || y`, checking `0 ≤ x, y < FIELD_P` and `y² ≡ x³ + 7 (mod p)`)
SEC1 secp256k1 public key into a 64-byte `(x, y)` curve point (Wave 110, Audit F4). -/
def ecDecompressPubKeyRaw (pk : ByteArray) : Option ByteArray :=
  if pk.size == 33 then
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
  else if pk.size == 65 then
    if pk.get! 0 != 0x04 then none
    else
      let x := beUnsignedInt (pk.extract 1 33)
      let y := beUnsignedInt (pk.extract 33 65)
      if x < 0 || x ≥ FIELD_P || y < 0 || y ≥ FIELD_P then none
      else
        let rhs := fieldAdd (fieldMul (fieldMul x x) x) 7
        if fieldMul y y != rhs then none
        else some (makePoint x y)
  else none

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

/-- Wave 96 (Audit F8): Strict BIP-62 `LOW_S` secp256k1 DER verifier (`s ≤ CURVE_N / 2`)
used by `runConcreteBsvCheck` for all `nVersion = 1` concrete spend witnesses. -/
def ecdsaVerifyDerSecp256k1StrictLowS (derSig pk digest : ByteArray) : Bool :=
  match ecDecompressPubKey pk, parseDerSigRS derSig with
  | some pt, some (r, s) =>
      decide (s ≤ CURVE_N / 2) && ecdsaVerifySecp256k1 r s pt (beUnsignedInt digest)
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
  have hSzEq : (pk.size == 33) = true := by rw [hSz]; rfl
  rw [if_pos hSzEq]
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
  have hDerR : Crypto.Secp256k1Ecdsa.isValidDerIntBytes
      [0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac,
       0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
       0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9,
       0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98] = true := by decide
  have hDerS : Crypto.Secp256k1Ecdsa.isValidDerIntBytes sBE.toList = true := by
    rw [hSBeEqRev]
    exact isValidDerIntBytes_reverse_encodeMinimalLE_pos hsPos
  have hCond : (sBE.toList.length == (UInt8.ofNat sBE.size).toNat &&
      (UInt8.ofNat (36 + sBE.size)).toNat == 4 + 32 + (UInt8.ofNat sBE.size).toNat &&
      Crypto.Secp256k1Ecdsa.isValidDerIntBytes
        [0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac,
         0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
         0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9,
         0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98] &&
      Crypto.Secp256k1Ecdsa.isValidDerIntBytes sBE.toList) = true := by
    rw [hSListLen, hU1, hU2, hDerR, hDerS]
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

/-- Wave 78A + Wave 96 + Wave 112 (Audit F4/F8/F12): Full wire-level strict-BSV
`scriptSig || scriptPubKey` spend check at arbitrary `inputIdx`, executing on
`runBsvConsensusBytesStrict` with unified `BsvExecFlags.forBsvProfile` (`requireStrictEnc = true`)
and separate `bsvConsensusEnvOfUnlockScript` / `bsvConsensusEnvOfSpendingTx` contexts! -/
private def runConcreteBsvCheckAt (inputIdx : Nat) (tx : SpendingTx) (deployedBytes : ByteArray)
    (unlockArgs : List PushVal) (sel? : Option Nat) : Bool :=
  if !(txTotalInputs tx > txTotalOutputs tx) then false
  else
    let scriptSigBytes := encodeSdkUnlockingScript unlockArgs sel?
    if !checkSigPushOnlyBytes scriptSigBytes || !checkMinimalDataBytes scriptSigBytes.toList then false
    else
      let flags := BsvExecFlags.forBsvProfile true true false 1
      let unlockEnv := bsvConsensusEnvOfUnlockScript tx inputIdx scriptSigBytes deployedBytes ecdsaVerifyDerSecp256k1StrictLowS flags
      let lockEnv := bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerifyDerSecp256k1StrictLowS flags
      let emptyState : StackState := { stack := [], altstack := [], outputs := [], props := [], preimage := ByteArray.empty }
      match runBsvConsensusBytesStrict unlockEnv scriptSigBytes emptyState with
      | .error _ => false
      | .ok afterUnlock =>
          let lockInit : StackState := { afterUnlock with altstack := [] }
          scriptAcceptsClean (runBsvConsensusBytesStrict lockEnv deployedBytes lockInit)

private def runConcreteBsvCheck (tx : SpendingTx) (deployedBytes : ByteArray)
    (unlockArgs : List PushVal) (sel? : Option Nat) : Bool :=
  runConcreteBsvCheckAt 0 tx deployedBytes unlockArgs sel?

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

/-- **Concrete Spend Witness 8 (Wave 96 Audit F8 — Full 2-Signed-Input Real-Parent Merge):**
Shipped `FungibleToken.merge` (`sel = 2`, `SIGHASH_ALL | FORKID = 0x41`):
- BOTH Input 0 (`1000 + 0`) AND Input 1 (`200 + 50`) are real 3,132-byte `FungibleToken` contract UTXOs
  created by real serialized parent transactions (`parent0Tx` and `parent1Tx`, no `OP_TRUE` `51` stub!).
- BOTH Input 0 (`inputIdx = 0`) AND Input 1 (`inputIdx = 1`) are independently signed with Alice's
  secp256k1 key and verified cleanly against the exact same merged output `(1000, 250)`.
- Verifies independent bad-signature rejection on Input 0 AND on Input 1, PLUS inflated-supply rejection! -/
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
          let dep0 := assembleDeployedLockingScript codeBytes (some (stateOf alicePub 1000 0))
          let dep1 := assembleDeployedLockingScript codeBytes (some (stateOf alicePub 200 50))
          let parent0Tx : SpendingTx :=
            { version := 1
              inputs := [{ prevTxid := dummyTxid32 0x50, prevVout := 0, prevSatoshis := 2000, sequence := 0xffffffff }]
              outputs := [{ satoshis := 1000, lockingScript := dep0 }]
              locktime := 0 }
          let parent1Tx : SpendingTx :=
            { version := 1
              inputs := [{ prevTxid := dummyTxid32 0x51, prevVout := 0, prevSatoshis := 2000, sequence := 0xffffffff }]
              outputs := [{ satoshis := 1000, lockingScript := dep1 }]
              locktime := 0 }
          let parent0TxBytes := serializeSpendingTx parent0Tx
          let parent1TxBytes := serializeSpendingTx parent1Tx
          let outMerged := assembleDeployedLockingScript codeBytes (some (stateOf alicePub 1000 250))
          let outInflated := assembleDeployedLockingScript codeBytes (some (stateOf alicePub 1000 251))
          let tx : SpendingTx :=
            { version := 1
              inputs :=
                [ { prevTxid := txidOf parent0Tx, prevVout := 0, prevSatoshis := 1000, sequence := 0xffffffff }
                , { prevTxid := txidOf parent1Tx, prevVout := 0, prevSatoshis := 1000, sequence := 0xffffffff } ]
              outputs := [{ satoshis := 1000, lockingScript := outMerged }]
              locktime := 0 }
          let txInflated : SpendingTx :=
            { tx with outputs := [{ satoshis := 1000, lockingScript := outInflated }] }
          let allPrevouts := serializeAllPrevouts tx.inputs
          let csOff := initialCodeSepOffset codeBytes
          let sc0 := dep0.extract csOff dep0.size
          let sc1 := dep1.extract csOff dep1.size
          match serializeBip143Preimage tx 0 sc0 0x41,
                serializeBip143Preimage tx 1 sc1 0x41,
                serializeBip143Preimage txInflated 0 sc0 0x41 with
          | some pre0, some pre1, some preInf =>
              let sig0 := testOnlyInsecureK1SignSecp256k1Der alicePriv (ANF.Eval.Crypto.hash256 pre0) 0x41
              let sig1 := testOnlyInsecureK1SignSecp256k1Der alicePriv (ANF.Eval.Crypto.hash256 pre1) 0x41
              let sigInf := testOnlyInsecureK1SignSecp256k1Der alicePriv (ANF.Eval.Crypto.hash256 preInf) 0x41
              let zeroPkh := ByteArray.mk (Array.replicate 20 0)
              let validArgs0 : List PushVal :=
                [ .bytes codeBytes, .bytes sig0, .bigint 250, .bytes allPrevouts,
                  .bytes parent1TxBytes, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes pre0 ]
              let badSigArgs0 : List PushVal :=
                [ .bytes codeBytes, .bytes (tamperDerSig sig0), .bigint 250, .bytes allPrevouts,
                  .bytes parent1TxBytes, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes pre0 ]
              let validArgs1 : List PushVal :=
                [ .bytes codeBytes, .bytes sig1, .bigint 1000, .bytes allPrevouts,
                  .bytes parent0TxBytes, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes pre1 ]
              let badSigArgs1 : List PushVal :=
                [ .bytes codeBytes, .bytes (tamperDerSig sig1), .bigint 1000, .bytes allPrevouts,
                  .bytes parent0TxBytes, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes pre1 ]
              let infArgs0 : List PushVal :=
                [ .bytes codeBytes, .bytes sigInf, .bigint 251, .bytes allPrevouts,
                  .bytes parent1TxBytes, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes preInf ]
              let okValid0 := runConcreteBsvCheckAt 0 tx dep0 validArgs0 (some 2)
              let okValid1 := runConcreteBsvCheckAt 1 tx dep1 validArgs1 (some 2)
              let rejBadSig0 := !(runConcreteBsvCheckAt 0 tx dep0 badSigArgs0 (some 2))
              let rejBadSig1 := !(runConcreteBsvCheckAt 1 tx dep1 badSigArgs1 (some 2))
              let rejInf := !(runConcreteBsvCheckAt 0 txInflated dep0 infArgs0 (some 2))
              { contractName := "FungibleToken.merge"
                acceptedValid := okValid0 && okValid1
                rejectedBadSig := rejBadSig0 && rejBadSig1
                rejectedBadSpend := rejInf
                compiledBytes := codeBytes.size
                deployedBytes := dep0.size
                detail := if okValid0 && okValid1 && rejBadSig0 && rejBadSig1 && rejInf then
                            "OK (2 real signed 3132B FT inputs + 2 real serialized parent txs + independent bad-sig rejection on both inputs)"
                          else s!"FAIL v0={okValid0} v1={okValid1} bs0={rejBadSig0} bs1={rejBadSig1} inf={rejInf}" }
          | _, _, _ =>
              { contractName := "FungibleToken.merge", acceptedValid := false, rejectedBadSig := false,
                rejectedBadSpend := false, compiledBytes := codeBytes.size, deployedBytes := dep0.size,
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
      -- merge (Wave 96 Audit F8: BOTH inputs are real signed 3132B FT contract UTXOs with real serialized parents!)
      let depMerge := assembleDeployedLockingScript codeBytes (some (stateOf ftAlicePub 1000 0))
      let compDep := assembleDeployedLockingScript codeBytes (some (stateOf ftAlicePub 200 50))
      let parent0Tx : SpendingTx :=
        { version := 1
          inputs := [{ prevTxid := dummyTxid32 0x50, prevVout := 0, prevSatoshis := 2000, sequence := 0xffffffff }]
          outputs := [{ satoshis := 1000, lockingScript := depMerge }]
          locktime := 0 }
      let otherParentTx : SpendingTx :=
        { version := 1
          inputs := [{ prevTxid := dummyTxid32 0x51, prevVout := 0, prevSatoshis := 2000, sequence := 0xffffffff }]
          outputs := [{ satoshis := 1000, lockingScript := compDep }]
          locktime := 0 }
      let parent0TxBytes := serializeSpendingTx parent0Tx
      let otherParentTxBytes := serializeSpendingTx otherParentTx
      let outMerged := assembleDeployedLockingScript codeBytes (some (stateOf ftAlicePub 1000 250))
      let outMergeInf := assembleDeployedLockingScript codeBytes (some (stateOf ftAlicePub 1000 251))
      let txMergeBase : SpendingTx :=
        { version := 1
          inputs :=
            [ { prevTxid := txidOf parent0Tx, prevVout := 0, prevSatoshis := 1000, sequence := 0xffffffff }
            , { prevTxid := txidOf otherParentTx, prevVout := 0, prevSatoshis := 1000, sequence := 0xffffffff } ]
          outputs := [{ satoshis := 1000, lockingScript := outMerged }]
          locktime := 0 }
      let txMergeInfBase : SpendingTx := { txMergeBase with outputs := [{ satoshis := 1000, lockingScript := outMergeInf }] }
      let allPrevouts := serializeAllPrevouts txMergeBase.inputs
      let scMerge0 := depMerge.extract csOff depMerge.size
      let scMerge1 := compDep.extract csOff compDep.size
      if let (some pre0, some pre1, some preI0) :=
          (serializeBip143Preimage txMergeBase 0 scMerge0 0x41,
           serializeBip143Preimage txMergeBase 1 scMerge1 0x41,
           serializeBip143Preimage txMergeInfBase 0 scMerge0 0x41) then
        let sig0 := testOnlyInsecureK1SignSecp256k1Der ftAlicePriv (ANF.Eval.Crypto.hash256 pre0) 0x41
        let sig1 := testOnlyInsecureK1SignSecp256k1Der ftAlicePriv (ANF.Eval.Crypto.hash256 pre1) 0x41
        let sigI := testOnlyInsecureK1SignSecp256k1Der ftAlicePriv (ANF.Eval.Crypto.hash256 preI0) 0x41
        let unlock1Valid := encodeSdkUnlockingScript
          [.bytes codeBytes, .bytes sig1, .bigint 1000, .bytes allPrevouts, .bytes parent0TxBytes, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes pre1] (some 2)
        let unlock1BadSig := encodeSdkUnlockingScript
          [.bytes codeBytes, .bytes (tamperDerSig sig1), .bigint 1000, .bytes allPrevouts, .bytes parent0TxBytes, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes pre1] (some 2)
        let withIn1 (t : SpendingTx) (u1 : ByteArray) : SpendingTx :=
          match t.inputs with
          | [i0, i1] => { t with inputs := [i0, { i1 with scriptSig := u1 }] }
          | _ => t
        let txMerge := withIn1 txMergeBase unlock1Valid
        let txMergeBadIn1 := withIn1 txMergeBase unlock1BadSig
        let txMergeInf := withIn1 txMergeInfBase unlock1Valid
        let u0Valid := encodeSdkUnlockingScript
          [.bytes codeBytes, .bytes sig0, .bigint 250, .bytes allPrevouts, .bytes otherParentTxBytes, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes pre0] (some 2)
        let u0BadSig := encodeSdkUnlockingScript
          [.bytes codeBytes, .bytes (tamperDerSig sig0), .bigint 250, .bytes allPrevouts, .bytes otherParentTxBytes, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes pre0] (some 2)
        let u0Inf := encodeSdkUnlockingScript
          [.bytes codeBytes, .bytes sigI, .bigint 251, .bytes allPrevouts, .bytes otherParentTxBytes, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes preI0] (some 2)
        out := out ++
          [ { id := "FungibleToken.merge.valid", rule := "stateful-ft-merge", tx := txMerge,
              deployedBytes := depMerge, unlockBytes := u0Valid, expectValid := true,
              extraPrevoutScripts := [compDep] }
          , { id := "FungibleToken.merge.badSig", rule := "stateful-ft-merge", tx := txMerge,
              deployedBytes := depMerge, unlockBytes := u0BadSig, expectValid := false,
              extraPrevoutScripts := [compDep] }
          , { id := "FungibleToken.merge.badSigInput1", rule := "stateful-ft-merge", tx := txMergeBadIn1,
              deployedBytes := depMerge, unlockBytes := u0Valid, expectValid := false,
              extraPrevoutScripts := [compDep] }
          , { id := "FungibleToken.merge.badSpend", rule := "stateful-ft-merge", tx := txMergeInf,
              deployedBytes := depMerge, unlockBytes := u0Inf, expectValid := false,
              extraPrevoutScripts := [compDep] } ]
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

/-! ## Part 2b: Wave 96 (Audit F4) Transaction-Bound 25-Byte P2PKH Capstone & Non-Vacuous Spendability Witness -/

/-- Exact 25-byte mainnet P2PKH locking script bytes (`76 a9 14 <20B> 88 ac`). -/
private def p2pkhLock25 (pkh : ByteArray) : ByteArray :=
  ByteArray.mk #[0x76, 0xa9, 0x14] ++ pkh ++ ByteArray.mk #[0x88, 0xac]

private theorem byteArray_beq_iff_cw (a b : ByteArray) : (a == b) = true ↔ a = b := by
  cases a with | mk da =>
  cases b with | mk db =>
  change (da == db) = true ↔ ByteArray.mk da = ByteArray.mk db
  constructor
  · intro h; exact congrArg ByteArray.mk (beq_iff_eq.mp h)
  · intro h; injection h with hEq; subst hEq; exact beq_self_eq_true da

private theorem p2pkhLock25_toList (pkh : ByteArray) :
    (p2pkhLock25 pkh).toList = [0x76, 0xa9, 0x14] ++ pkh.toList ++ [0x88, 0xac] := by
  unfold p2pkhLock25
  rw [RunarVerification.Crypto.WotsPlusSpec.toList_append,
      RunarVerification.Crypto.WotsPlusSpec.toList_append]
  simp [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]

private theorem p2pkhLock25_takeBytes_20 (pkh : ByteArray) (h20 : pkh.size = 20) (tail : List UInt8) :
    Parse.takeBytes 20 (pkh.toList ++ tail) = .ok (pkh.toList, tail) := by
  have hLen : pkh.toList.length = 20 := by
    rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]; exact h20
  have hTake : ∀ (n : Nat) (xs ys : List UInt8), xs.length = n →
      Parse.takeBytes n (xs ++ ys) = .ok (xs, ys) := by
    intro n
    induction n with
    | zero =>
        intro xs ys hx
        cases xs with
        | nil => rfl
        | cons _ _ => simp at hx
    | succ k ih =>
        intro xs ys hx
        cases xs with
        | nil => simp at hx
        | cons x xs' =>
            simp only [List.length_cons, Nat.succ.injEq] at hx
            simp only [List.cons_append, Parse.takeBytes, ih xs' ys hx, Bind.bind, Except.bind]
  exact hTake 20 pkh.toList tail hLen

private theorem p2pkhLock25_cleanPrefix (pkh : ByteArray) (h20 : pkh.size = 20) :
    codePrefixCleanForOpReturn (p2pkhLock25 pkh).toList 0 = true := by
  rw [p2pkhLock25_toList]
  have hLen : pkh.toList.length = 20 := by
    rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]; exact h20
  have hDrop : (pkh.toList ++ [0x88, 0xac]).drop 20 = [0x88, 0xac] := by
    rw [List.drop_append_of_le_length (by omega), List.drop_eq_nil_of_le (by omega), List.nil_append]
  have hStep3 : codePrefixCleanForOpReturn (20 :: (pkh.toList ++ [0x88, 0xac])) 0 = true := by
    rw [codePrefixCleanForOpReturn.eq_def]
    simp [hLen, hDrop, codePrefixCleanForOpReturn]
  simp [codePrefixCleanForOpReturn, hStep3]

private theorem p2pkhLock25_parseSpanned (pkh : ByteArray) (h20 : pkh.size = 20) :
    parseScriptWithOffsets (p2pkhLock25 pkh) =
      .ok [ .leaf .dup 0 1 false false
          , .leaf (.opcode "OP_HASH160") 1 2 false false
          , .leaf (.push (.bytes pkh)) 2 23 false false
          , .leaf (.opcode "OP_EQUALVERIFY") 23 24 false false
          , .leaf (.opcode "OP_CHECKSIG") 24 25 false false ] := by
  unfold parseScriptWithOffsets parseOpsSpanned
  rw [p2pkhLock25_toList]
  have hLenL : pkh.toList.length = 20 := by
    rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]; exact h20
  have hTotLen : ([0x76, 0xa9, 0x14] ++ pkh.toList ++ [0x88, 0xac]).length = 25 := by
    simp [List.length_append, hLenL]
  rw [hTotLen]
  have hTake := p2pkhLock25_takeBytes_20 pkh h20 [0x88, 0xac]
  have hBA : ByteArray.mk pkh.toList.toArray = pkh := by
    apply ByteArray.ext
    rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
  have hOp169 : opcodeName? 169 = some "OP_HASH160" := by decide
  have hOp136 : opcodeName? 136 = some "OP_EQUALVERIFY" := by decide
  have hOp172 : opcodeName? 172 = some "OP_CHECKSIG" := by decide
  simp [List.cons_append, List.nil_append,
    parseOpsSpannedFuel, parseStackOpSpannedFuel, Parse.parsePushVal?, Parse.decodeLiteralPush,
    Parse.parseStackOp1?, isNonMinimalPushHead, hTake, hBA, hLenL,
    hOp169, hOp136, hOp172, Bind.bind, Except.bind]

private theorem runBsvConsensusSpannedOpsAux_leaf_nonCS
    (env : BsvConsensusEnv) (op : StackOp) (a b : Nat) (rest : List SpannedOp) (s : StackState)
    (hH : env.halted = false) (hNotRet : isOpReturnOp op = false) (hNotCS : op ≠ .opcode "OP_CODESEPARATOR") :
    runBsvConsensusSpannedOpsAux env (.leaf op a b false false :: rest) s =
      match stepBsvConsensusNonIf env op s with
      | .error e => .error e
      | .ok s1 => runBsvConsensusSpannedOpsAux env rest s1 := by
  rw [runBsvConsensusSpannedOpsAux.eq_def]
  simp only [hH, hNotRet, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
  cases stepBsvConsensusNonIf env op s with
  | error e => rfl
  | ok s1 =>
      cases op with
      | opcode c =>
          by_cases hc : c = "OP_CODESEPARATOR"
          · subst hc; exact absurd rfl hNotCS
          · simp
      | _ => rfl

/-- **Wave 96 (Audit F4) Transaction-Bound Deployed 25-Byte P2PKH Capstone (`p2pkh_deployed_25B_txBound_capstone`):**
Replaces the legacy `preimage = ByteArray.empty` check in `BoundDeploymentTyping.p2pkh_deployed_25B_full_capstone`
with a **real transaction-bound** BSV consensus evaluation (`runBsvConsensusBytes` with
`bsvConsensusEnvOfSpendingTx tx inputIdx (p2pkhLock25 pkh) ecdsaVerify flags`):
For ANY 20-byte `pkh`, ANY spending transaction `tx`, ANY `inputIdx`, ANY `ecdsaVerify`,
ANY post-Genesis `flags`, and ANY `(sig, pubKey)`:
Clean execution accepts **IF AND ONLY IF** `hash160 pubKey = pkh ∧ txBoundVerifyOneSig env sig pubKey = true`! -/
theorem p2pkh_deployed_25B_txBound_capstone
    (pkh : ByteArray) (h20 : pkh.size = 20)
    (tx : SpendingTx) (inputIdx : Nat)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool) (flags : BsvExecFlags)
    (hPG : flags.postGenesis = true)
    (sig pubKey : ByteArray) :
    let lockBytes := p2pkhLock25 pkh
    let env := bsvConsensusEnvOfSpendingTx tx inputIdx lockBytes ecdsaVerify flags
    scriptAcceptsClean
      (runBsvConsensusBytes env lockBytes
        { stack := [.vBytes pubKey, .vBytes sig], altstack := [] }) = true ↔
      (ANF.Eval.Crypto.hash160 pubKey = pkh ∧ txBoundVerifyOneSig env sig pubKey = true) := by
  intro lockBytes env
  have hSplit : (splitTopLevelOpReturn lockBytes).1 = lockBytes :=
    congrArg Prod.fst (splitTopLevelOpReturn_clean_self lockBytes (p2pkhLock25_cleanPrefix pkh h20))
  have hParse : parseScriptWithOffsets lockBytes =
      .ok [ .leaf .dup 0 1 false false
          , .leaf (.opcode "OP_HASH160") 1 2 false false
          , .leaf (.push (.bytes pkh)) 2 23 false false
          , .leaf (.opcode "OP_EQUALVERIFY") 23 24 false false
          , .leaf (.opcode "OP_CHECKSIG") 24 25 false false ] :=
    p2pkhLock25_parseSpanned pkh h20
  have hRun : runBsvConsensusBytes env lockBytes
      { stack := [.vBytes pubKey, .vBytes sig], altstack := [] } =
      (if ANF.Eval.Crypto.hash160 pubKey == pkh then
         txBoundCheckSig env.ecdsaVerify env.computeSighash 0 env.flags sig pubKey []
           { stack := [.vBytes pubKey, .vBytes sig], altstack := [] }
       else .error .assertFailed) := by
    unfold runBsvConsensusBytes
    have hEnvPG : env.flags.postGenesis = true := hPG
    rw [if_pos hEnvPG, hSplit]
    dsimp only
    rw [hParse]
    unfold runBsvConsensusSpannedOps
    dsimp only
    -- Step 1: OP_DUP
    rw [runBsvConsensusSpannedOpsAux_leaf_nonCS _ _ _ _ _ _ rfl rfl (by intro h; cases h)]
    have hStep1 : stepBsvConsensusNonIf { env with halted := false } .dup
        { stack := [.vBytes pubKey, .vBytes sig], altstack := [] } =
        .ok { stack := [.vBytes pubKey, .vBytes pubKey, .vBytes sig], altstack := [] } := rfl
    rw [hStep1]; dsimp only
    -- Step 2: OP_HASH160
    rw [runBsvConsensusSpannedOpsAux_leaf_nonCS _ _ _ _ _ _ rfl rfl (by intro h; injection h with hc; exact absurd hc (by decide))]
    have hStep2 : stepBsvConsensusNonIf { env with halted := false } (.opcode "OP_HASH160")
        { stack := [.vBytes pubKey, .vBytes pubKey, .vBytes sig], altstack := [] } =
        .ok { stack := [.vBytes (ANF.Eval.Crypto.hash160 pubKey), .vBytes pubKey, .vBytes sig], altstack := [] } := by
      unfold stepBsvConsensusNonIf runBsvConsensusOpcode
      simp only [show numericOperandCount "OP_HASH160" = 0 by rfl, topNumericOperandsMinimal,
        Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
      rfl
    rw [hStep2]; dsimp only
    -- Step 3: PUSH pkh
    rw [runBsvConsensusSpannedOpsAux_leaf_nonCS _ _ _ _ _ _ rfl rfl (by intro h; cases h)]
    have hStep3 : stepBsvConsensusNonIf { env with halted := false } (.push (.bytes pkh))
        { stack := [.vBytes (ANF.Eval.Crypto.hash160 pubKey), .vBytes pubKey, .vBytes sig], altstack := [] } =
        .ok { stack := [.vBytes pkh, .vBytes (ANF.Eval.Crypto.hash160 pubKey), .vBytes pubKey, .vBytes sig], altstack := [] } := rfl
    rw [hStep3]; dsimp only
    -- Step 4: OP_EQUALVERIFY
    rw [runBsvConsensusSpannedOpsAux_leaf_nonCS _ _ _ _ _ _ rfl rfl (by intro h; injection h with hc; exact absurd hc (by decide))]
    have hEqDec : decide ((ANF.Eval.Crypto.hash160 pubKey).toList = pkh.toList) = (ANF.Eval.Crypto.hash160 pubKey == pkh) := by
      cases h : (ANF.Eval.Crypto.hash160 pubKey == pkh) with
      | true =>
          have h1 := (byteArray_beq_iff_cw _ _).mp h
          rw [h1]; simp
      | false =>
          refine decide_eq_false (fun hL => ?_)
          have hEqBA : ANF.Eval.Crypto.hash160 pubKey = pkh := by
            apply ByteArray.ext
            simpa [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList] using hL
          rw [(byteArray_beq_iff_cw _ _).mpr hEqBA] at h; cases h
    have hStep4 : stepBsvConsensusNonIf { env with halted := false } (.opcode "OP_EQUALVERIFY")
        { stack := [.vBytes pkh, .vBytes (ANF.Eval.Crypto.hash160 pubKey), .vBytes pubKey, .vBytes sig], altstack := [] } =
        (if (ANF.Eval.Crypto.hash160 pubKey == pkh) = true then
          .ok { stack := [.vBytes pubKey, .vBytes sig], altstack := [] }
         else .error .assertFailed) := by
      unfold stepBsvConsensusNonIf runBsvConsensusOpcode
      simp only [show numericOperandCount "OP_EQUALVERIFY" = 0 by rfl, topNumericOperandsMinimal,
        Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte,
        show ("OP_EQUALVERIFY" == "OP_CHECKSIG") = false by decide,
        show ("OP_EQUALVERIFY" == "OP_CHECKSIGVERIFY") = false by decide,
        show ("OP_EQUALVERIFY" == "OP_CHECKMULTISIG") = false by decide,
        show ("OP_EQUALVERIFY" == "OP_CHECKMULTISIGVERIFY") = false by decide]
      change (if decide ((ANF.Eval.Crypto.hash160 pubKey).toList = pkh.toList) = true then
          Except.ok ({ stack := [.vBytes pubKey, .vBytes sig], altstack := [] } : StackState)
        else Except.error EvalError.assertFailed) = _
      rw [hEqDec]
    rw [hStep4]
    cases hEq : (ANF.Eval.Crypto.hash160 pubKey == pkh) with
    | false =>
        simp [Except.map]
    | true =>
        simp only [↓reduceIte]
        -- Step 5: OP_CHECKSIG
        rw [runBsvConsensusSpannedOpsAux_leaf_nonCS _ _ _ _ _ _ rfl rfl (by intro h; injection h with hc; exact absurd hc (by decide))]
        have hStep5 : stepBsvConsensusNonIf { env with halted := false } (.opcode "OP_CHECKSIG")
            { stack := [.vBytes pubKey, .vBytes sig], altstack := [] } =
            txBoundCheckSig env.ecdsaVerify env.computeSighash 0 env.flags sig pubKey []
              { stack := [.vBytes pubKey, .vBytes sig], altstack := [] } := by
          unfold stepBsvConsensusNonIf runBsvConsensusOpcode
          simp only [show numericOperandCount "OP_CHECKSIG" = 0 by rfl, topNumericOperandsMinimal,
            Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
          rfl
        rw [hStep5]
        cases txBoundCheckSig env.ecdsaVerify env.computeSighash 0 env.flags sig pubKey []
          { stack := [.vBytes pubKey, .vBytes sig], altstack := [] } with
        | error _ => rfl
        | ok sFin =>
            dsimp only
            rw [runBsvConsensusSpannedOpsAux.eq_def]
            rfl
  rw [hRun]
  cases hHash : (ANF.Eval.Crypto.hash160 pubKey == pkh) with
  | false =>
      simp only [Bool.false_eq_true, ↓reduceIte, scriptAcceptsClean]
      constructor
      · intro h; cases h
      · intro ⟨hEq, _⟩; rw [(byteArray_beq_iff_cw _ _).mpr hEq] at hHash; cases hHash
  | true =>
      have hHashEq : ANF.Eval.Crypto.hash160 pubKey = pkh := (byteArray_beq_iff_cw _ _).mp hHash
      simp only [↓reduceIte, hHashEq, true_and]
      unfold txBoundCheckSig txBoundVerifyOneSig
      have hEnvOff : env.codeSepOffset = 0 := rfl
      rw [hEnvOff]
      cases hSz : (sig.size == 0) with
      | true =>
          simp [scriptAcceptsClean, StackState.push, Stack.Eval.topTruthy, Stack.Eval.asBool?]
      | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          cases hFork : ((sig.get! (sig.size - 1) &&& 0x40) == 0) with
          | true =>
              simp only [↓reduceIte]
              cases env.flags.requireNullFail <;>
                simp [scriptAcceptsClean, StackState.push, Stack.Eval.topTruthy, Stack.Eval.asBool?]
          | false =>
              simp only [Bool.false_eq_true, ↓reduceIte]
              cases hSH : env.computeSighash 0 (sig.get! (sig.size - 1)) with
              | none =>
                  cases env.flags.requireNullFail <;>
                    simp [scriptAcceptsClean, StackState.push, Stack.Eval.topTruthy, Stack.Eval.asBool?]
              | some sh =>
                  cases hEv : env.ecdsaVerify (sig.extract 0 (sig.size - 1)) pubKey sh with
                  | true =>
                      simp [hEv, scriptAcceptsClean, StackState.push, Stack.Eval.topTruthy, Stack.Eval.asBool?]
                  | false =>
                      cases env.flags.requireNullFail <;>
                        simp [hEv, scriptAcceptsClean, StackState.push, Stack.Eval.topTruthy, Stack.Eval.asBool?]

private theorem append_single_byte_last_cw (d : ByteArray) (b : UInt8) :
    (d ++ ByteArray.mk #[b]).size ≠ 0 ∧
    (d ++ ByteArray.mk #[b]).get! ((d ++ ByteArray.mk #[b]).size - 1) = b := by
  have h1 : (ByteArray.mk #[b]).size = 1 := rfl
  have hSz : (d ++ ByteArray.mk #[b]).size = d.size + 1 := by
    rw [ByteArray.size_append, h1]
  refine ⟨by omega, ?_⟩
  have hSub : (d ++ ByteArray.mk #[b]).size - 1 = d.size := by omega
  rw [hSub]
  have hLt : d.size < (d ++ ByteArray.mk #[b]).size := by omega
  have hGet : (d ++ ByteArray.mk #[b]).get! d.size = (d ++ ByteArray.mk #[b])[d.size]'hLt := by
    simp only [ByteArray.get!]
    exact getElem!_pos (d ++ ByteArray.mk #[b]).data d.size hLt
  rw [hGet, ByteArray.getElem_append_right (Nat.le_refl _)]
  simp only [Nat.sub_self]
  rfl

/-- **Wave 96 (Audit F4) Universal Constructive Non-Vacuous Spendability Theorem:**
For ANY spending transaction `tx`, `inputIdx`, `privKey`, `flags` (`postGenesis = true`), and
`pre` returned by `serializeBip143Preimage tx inputIdx (p2pkhLock25 pkh) 0x41`, signing
`hash256 pre` with `privKey` produces a DER+`0x41` signature ACCEPTED by `runBsvConsensusBytes`
under real secp256k1 ECDSA (`ecdsaVerifyDerSecp256k1`) — proving `p2pkh_deployed_25B_txBound_capstone`
is constructively satisfiable (non-vacuous)! -/
theorem p2pkh_deployed_25B_txBound_constructively_spendable
    (tx : SpendingTx) (inputIdx : Nat) (privKey : Int) (flags : BsvExecFlags)
    (pre : ByteArray)
    (hPG : flags.postGenesis = true)
    (hOn : ecOnCurve (ecMulGen privKey) = true)
    (h20 : (ANF.Eval.Crypto.hash160 (ecEncodeCompressed (ecMulGen privKey))).size = 20)
    (hPre : serializeBip143Preimage tx inputIdx
      (p2pkhLock25 (ANF.Eval.Crypto.hash160 (ecEncodeCompressed (ecMulGen privKey)))) 0x41 = some pre)
    (hNe : (beUnsignedInt (ANF.Eval.Crypto.hash256 pre) + GEN_X * privKey) % CURVE_N ≠ 0) :
    let pubKey := ecEncodeCompressed (ecMulGen privKey)
    let pkh := ANF.Eval.Crypto.hash160 pubKey
    let lockBytes := p2pkhLock25 pkh
    let env := bsvConsensusEnvOfSpendingTx tx inputIdx lockBytes ecdsaVerifyDerSecp256k1 flags
    let sig := testOnlyInsecureK1SignSecp256k1Der privKey (ANF.Eval.Crypto.hash256 pre) 0x41
    scriptAcceptsClean
      (runBsvConsensusBytes env lockBytes
        { stack := [.vBytes pubKey, .vBytes sig], altstack := [] }) = true := by
  intro pubKey pkh lockBytes env sig
  apply (p2pkh_deployed_25B_txBound_capstone pkh h20 tx inputIdx ecdsaVerifyDerSecp256k1 flags hPG sig pubKey).mpr
  refine ⟨rfl, ?_⟩
  have hVer : ecdsaVerifyDerSecp256k1 (sig.extract 0 (sig.size - 1)) pubKey (ANF.Eval.Crypto.hash256 pre) = true :=
    ecdsaVerifyDerSecp256k1_sign_sound privKey (ANF.Eval.Crypto.hash256 pre) 0x41 hOn hNe
  let sBE := encodeDerPosInt (testOnlyInsecureK1LowS privKey (ANF.Eval.Crypto.hash256 pre))
  let d := ByteArray.mk #[0x30, UInt8.ofNat (36 + sBE.size)] ++ anySDerPrefix ++
    ByteArray.mk #[UInt8.ofNat sBE.size] ++ sBE
  have hSigDef : sig = d ++ ByteArray.mk #[0x41] := rfl
  obtain ⟨hSzPos, hLastByte⟩ := append_single_byte_last_cw d 0x41
  rw [← hSigDef] at hSzPos hLastByte
  have hSzBeq : (sig.size == 0) = false := beq_false_of_ne hSzPos
  have hExtractAll : lockBytes.extract 0 lockBytes.size = lockBytes := by
    apply ByteArray.ext; apply Array.ext
    · simp
    · intro i h1 h2; simp
  have hSighash : env.computeSighash 0 0x41 = some (ANF.Eval.Crypto.hash256 pre) := by
    unfold serializeBip143Preimage at hPre
    cases hCtx : txContextOfSpendingTx tx inputIdx lockBytes 0x41 with
    | none => rw [hCtx] at hPre; cases hPre
    | some ctx =>
        rw [hCtx] at hPre
        simp only [Option.map_some, Option.some.injEq] at hPre
        subst hPre
        simp only [env, bsvConsensusEnvOfSpendingTx, hExtractAll, hCtx, Option.map_some]
  have hFork : ((0x41 : UInt8) &&& 0x40 == 0) = false := by decide
  unfold txBoundVerifyOneSig
  rw [hSzBeq, hLastByte]
  simp only [Bool.false_eq_true, ↓reduceIte]
  rw [hFork]
  simp only [Bool.false_eq_true, ↓reduceIte]
  have hOff0 : (bsvConsensusEnvOfSpendingTx tx inputIdx (p2pkhLock25 pkh) ecdsaVerifyDerSecp256k1 flags).codeSepOffset = 0 := rfl
  have hCS0 : (bsvConsensusEnvOfSpendingTx tx inputIdx (p2pkhLock25 pkh) ecdsaVerifyDerSecp256k1 flags).computeSighash 0 0x41 =
      some (ANF.Eval.Crypto.hash256 pre) := hSighash
  have hEv0 : (bsvConsensusEnvOfSpendingTx tx inputIdx (p2pkhLock25 pkh) ecdsaVerifyDerSecp256k1 flags).ecdsaVerify =
      ecdsaVerifyDerSecp256k1 := rfl
  rw [hOff0, hCS0, hEv0]
  exact hVer

/-- **Wave 96 (Audit F4) Universal Mismatched-Owner Rejection Theorem:**
For ANY 20-byte `pkh`, ANY spending transaction `tx`, ANY `inputIdx`, ANY `ecdsaVerify`,
ANY post-Genesis `flags`, ANY `sig`, and ANY `otherPub` with `hash160 otherPub ≠ pkh`,
clean execution of `p2pkhLock25 pkh` rejects (`= false`). -/
theorem p2pkh_deployed_25B_txBound_rejects_mismatched_owner
    (pkh : ByteArray) (h20 : pkh.size = 20)
    (tx : SpendingTx) (inputIdx : Nat)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool) (flags : BsvExecFlags)
    (hPG : flags.postGenesis = true)
    (sig otherPub : ByteArray)
    (hNe : ANF.Eval.Crypto.hash160 otherPub ≠ pkh) :
    let lockBytes := p2pkhLock25 pkh
    let env := bsvConsensusEnvOfSpendingTx tx inputIdx lockBytes ecdsaVerify flags
    scriptAcceptsClean
      (runBsvConsensusBytes env lockBytes
        { stack := [.vBytes otherPub, .vBytes sig], altstack := [] }) = false := by
  intro lockBytes env
  cases hAcc : scriptAcceptsClean
      (runBsvConsensusBytes env lockBytes
        { stack := [.vBytes otherPub, .vBytes sig], altstack := [] }) with
  | false => rfl
  | true =>
      have hIff := (p2pkh_deployed_25B_txBound_capstone pkh h20 tx inputIdx ecdsaVerify flags hPG sig otherPub).mp hAcc
      exact absurd hIff.1 hNe

/-- Concrete signed P2PKH witness parameters (Alice `d = 2`, Bob `d = 3`, fee-paying v1 tx)
checked via `#guard` under strict BIP-62 LOW_S (`ecdsaVerifyDerSecp256k1StrictLowS`) and `bsvStrictExecFlags`. -/
private def f4AlicePriv : Int := 2
private def f4AlicePub : ByteArray := ecEncodeCompressed (ecMulGen f4AlicePriv)
private def f4BobPub : ByteArray := ecEncodeCompressed (ecMulGen 3)
private def f4AlicePkh : ByteArray := ANF.Eval.Crypto.hash160 f4AlicePub
private def f4P2pkhTx : SpendingTx :=
  { version := 1
    inputs := [{ prevTxid := dummyTxid32 0x11, prevVout := 0, prevSatoshis := 10000, sequence := 0xffffffff }]
    outputs := [{ satoshis := 9500, lockingScript := ByteArray.mk #[0x51] }]
    locktime := 0 }
private def f4AliceSig : ByteArray :=
  match serializeBip143Preimage f4P2pkhTx 0 (p2pkhLock25 f4AlicePkh) 0x41 with
  | some pre => testOnlyInsecureK1SignSecp256k1Der f4AlicePriv (ANF.Eval.Crypto.hash256 pre) 0x41
  | none => ByteArray.empty

#guard f4AlicePkh.size == 20
#guard
  let lockBytes := p2pkhLock25 f4AlicePkh
  let env := bsvConsensusEnvOfSpendingTx f4P2pkhTx 0 lockBytes ecdsaVerifyDerSecp256k1StrictLowS bsvStrictExecFlags
  scriptAcceptsClean (runBsvConsensusBytes env lockBytes
    { stack := [.vBytes f4AlicePub, .vBytes f4AliceSig], altstack := [] }) == true
#guard
  let lockBytes := p2pkhLock25 f4AlicePkh
  let env := bsvConsensusEnvOfSpendingTx f4P2pkhTx 0 lockBytes ecdsaVerifyDerSecp256k1StrictLowS bsvStrictExecFlags
  scriptAcceptsClean (runBsvConsensusBytes env lockBytes
    { stack := [.vBytes f4BobPub, .vBytes f4AliceSig], altstack := [] }) == false

private theorem byteArray_extract_uncomp_parts (xb yb : ByteArray)
    (hX : xb.size = 32) (hY : yb.size = 32) :
    let pk := ByteArray.mk #[0x04] ++ (xb ++ yb)
    pk.size = 65 ∧ pk.get! 0 = 0x04 ∧ pk.extract 1 33 = xb ∧ pk.extract 33 65 = yb := by
  dsimp only
  have hXY : (xb ++ yb).size = 64 := by rw [ByteArray.size_append, hX, hY]
  have hPkSz : (ByteArray.mk #[0x04] ++ (xb ++ yb)).size = 65 := by rw [ByteArray.size_append, hXY]; rfl
  have hGet0 : (ByteArray.mk #[0x04] ++ (xb ++ yb)).get! 0 = 0x04 := by
    have hLt : 0 < (ByteArray.mk #[0x04] ++ (xb ++ yb)).size := by rw [hPkSz]; decide
    have hG : (ByteArray.mk #[0x04] ++ (xb ++ yb)).get! 0 = (ByteArray.mk #[0x04] ++ (xb ++ yb))[0]'hLt := by
      change (ByteArray.mk #[0x04] ++ (xb ++ yb)).data[0]! = (ByteArray.mk #[0x04] ++ (xb ++ yb)).data[0]'hLt
      exact getElem!_pos _ 0 hLt
    rw [hG, ByteArray.getElem_append_left (by decide : 0 < (ByteArray.mk #[0x04]).size)]
    rfl
  have hExtX : (ByteArray.mk #[0x04] ++ (xb ++ yb)).extract 1 33 = xb := by
    apply ByteArray.ext; apply Array.ext
    · change ((ByteArray.mk #[0x04] ++ (xb ++ yb)).extract 1 33).size = xb.size
      rw [ByteArray.size_extract, hPkSz, hX]; rfl
    · intro i hi1 hi2
      have hi : i < 32 := by change i < xb.size at hi2; omega
      change ((ByteArray.mk #[0x04] ++ (xb ++ yb)).extract 1 33)[i]'hi1 = xb[i]'hi2
      rw [ByteArray.getElem_extract]
      rw [ByteArray.getElem_append_right (by change 1 ≤ 1 + i; omega)]
      have hSub : 1 + i - (ByteArray.mk #[0x04]).size = i := by change 1 + i - 1 = i; omega
      simp only [hSub]
      exact ByteArray.getElem_append_left (by rw [hX]; exact hi)
  have hExtY : (ByteArray.mk #[0x04] ++ (xb ++ yb)).extract 33 65 = yb := by
    apply ByteArray.ext; apply Array.ext
    · change ((ByteArray.mk #[0x04] ++ (xb ++ yb)).extract 33 65).size = yb.size
      rw [ByteArray.size_extract, hPkSz, hY]; rfl
    · intro i hi1 hi2
      have hi : i < 32 := by change i < yb.size at hi2; omega
      change ((ByteArray.mk #[0x04] ++ (xb ++ yb)).extract 33 65)[i]'hi1 = yb[i]'hi2
      rw [ByteArray.getElem_extract]
      rw [ByteArray.getElem_append_right (by change 1 ≤ 33 + i; omega)]
      have hSub : 33 + i - (ByteArray.mk #[0x04]).size = 32 + i := by change 33 + i - 1 = 32 + i; omega
      simp only [hSub]
      rw [ByteArray.getElem_append_right (by rw [hX]; omega)]
      congr 1; rw [hX]; omega
  exact ⟨hPkSz, hGet0, hExtX, hExtY⟩

/-- **Wave 110 (Audit F4 — Universal 65-Byte Uncompressed SEC1 Public Key Soundness):**
For **EVERY** point `(x, y)` on `secp256k1` (`0 ≤ x, y < FIELD_P` and `y² ≡ x³ + 7 (mod FIELD_P)`),
its 65-byte uncompressed SEC1 public key `0x04 || intToBE32 x || intToBE32 y` has length 65,
passes `isValidPubKeyEncoding`, and decodes via `ecDecompressPubKey` to `some (makePoint x y)`! -/
theorem ecDecompressPubKey_uncompressed_65B_valid (x y : Int)
    (hx0 : 0 ≤ x) (hxLt : x < FIELD_P)
    (hy0 : 0 ≤ y) (hyLt : y < FIELD_P)
    (hCurve : fieldMul y y = fieldAdd (fieldMul (fieldMul x x) x) 7) :
    let pt := makePoint x y
    let uncompPk := ByteArray.mk #[0x04] ++ pt
    uncompPk.size = 65 ∧
    isValidPubKeyEncoding uncompPk = true ∧
    ecDecompressPubKey uncompPk = some pt := by
  dsimp only
  obtain ⟨hPkSz, hGet0, hExtX, hExtY⟩ :=
    byteArray_extract_uncomp_parts (intToBE32 x) (intToBE32 y) rfl rfl
  change (ByteArray.mk #[0x04] ++ makePoint x y).size = 65 at hPkSz
  change (ByteArray.mk #[0x04] ++ makePoint x y).get! 0 = 0x04 at hGet0
  change (ByteArray.mk #[0x04] ++ makePoint x y).extract 1 33 = intToBE32 x at hExtX
  change (ByteArray.mk #[0x04] ++ makePoint x y).extract 33 65 = intToBE32 y at hExtY
  have hValidPk : isValidPubKeyEncoding (ByteArray.mk #[0x04] ++ makePoint x y) = true := by
    unfold isValidPubKeyEncoding
    rw [hPkSz, hGet0]; rfl
  have hNeAnyS : ((ByteArray.mk #[0x04] ++ makePoint x y) == anySPubKey) = false := by
    have hSzNe : ¬((ByteArray.mk #[0x04] ++ makePoint x y).data.size = anySPubKey.data.size) := by
      change (ByteArray.mk #[0x04] ++ makePoint x y).size ≠ anySPubKey.size
      rw [hPkSz]; decide
    change Array.isEqv (ByteArray.mk #[0x04] ++ makePoint x y).data anySPubKey.data (· == ·) = false
    unfold Array.isEqv
    rw [dif_neg hSzNe]
  refine ⟨hPkSz, hValidPk, ?_⟩
  unfold ecDecompressPubKey ecDecompressPubKeyRaw
  rw [hNeAnyS]
  simp only [Bool.false_eq_true, ↓reduceIte, hPkSz, hGet0, hExtX, hExtY,
    beUnsignedInt_intToBE32_cw x hx0 hxLt, beUnsignedInt_intToBE32_cw y hy0 hyLt]
  have hRange : (decide (x < 0) || decide (x ≥ FIELD_P) || decide (y < 0) || decide (y ≥ FIELD_P)) = false := by
    have h1 : decide (x < 0) = false := decide_eq_false (by omega)
    have h2 : decide (x ≥ FIELD_P) = false := decide_eq_false (by omega)
    have h3 : decide (y < 0) = false := decide_eq_false (by omega)
    have h4 : decide (y ≥ FIELD_P) = false := decide_eq_false (by omega)
    rw [h1, h2, h3, h4]; rfl
  have hCurveF : (fieldMul y y != fieldAdd (fieldMul (fieldMul x x) x) 7) = false := by
    rw [hCurve]; exact bne_self_eq_false _
  simp [hRange, hCurveF]

/-! ## Part 3: Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms ecDecompressPubKey_uncompressed_65B_valid
#audit_axioms ecdsaVerifyDerSecp256k1_anySPubKey_eq
#audit_axioms ecdsaVerifyDerSecp256k1_anySDerSig_iff
#audit_axioms ecdsaVerifyDerSecp256k1_satisfies_EcdsaVerifySoundForTxHash
#audit_axioms ecdsaVerifyDerSecp256k1_concrete_txHash_witness
#audit_axioms ecdsaVerifySecp256k1_sign_k1_sound
#audit_axioms ecDecompressPubKeyRaw_ecEncodeCompressed
#audit_axioms p2pkh_deployed_25B_txBound_capstone
#audit_axioms p2pkh_deployed_25B_txBound_constructively_spendable
#audit_axioms p2pkh_deployed_25B_txBound_rejects_mismatched_owner
#audit_axioms ecDecompressPubKey_ecEncodeCompressed
#audit_axioms parseDerSigRS_signSecp256k1Der_stripFlag
#audit_axioms ecdsaVerifyDerSecp256k1_sign_sound

end ConcreteSpendWitnesses
end CompSim
end RunarVerification.Stack
