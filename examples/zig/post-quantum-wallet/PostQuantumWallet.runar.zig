const runar = @import("runar");

// PostQuantumWallet — Hybrid ECDSA + WOTS+ Post-Quantum Wallet.
//
// Security Model: Two-Layer Authentication
//
// This contract creates a quantum-resistant spending path by combining
// classical ECDSA with WOTS+ (Winternitz One-Time Signature):
//
//  1. ECDSA proves the signature commits to this specific transaction
//     (via OP_CHECKSIG over the sighash preimage).
//  2. WOTS+ proves the ECDSA signature was authorized by the WOTS key
//     holder — the ECDSA signature bytes ARE the message that WOTS signs.
//
// A quantum attacker who can break ECDSA could forge a valid ECDSA signature, but cannot produce a valid WOTS+
// signature over the forged sig without the WOTS secret key. WOTS+ relies only on SHA-256 collision resistance, not Shor-vulnerable math.
// ONE-TIME KEY: a WOTS+ keypair may authorize only ONE distinct message (here, one ECDSA signature). Signing a second
// different message with the same keypair leaks enough of the secret to forge further signatures, so use a fresh WOTS+ key
// (new wotsPubKeyHash) for every UTXO. For many-time use see the SLH-DSA wallet (the sphincs-wallet example).
//
// Locking Script Layout (~10 KB)
//
//   Unlocking: <wotsSig(2144B)> <wotsPubKey(64B)> <ecdsaSig(~72B)> <ecdsaPubKey(33B)>
//
//   Locking:
//     // --- ECDSA verification (P2PKH) ---
//     OP_OVER OP_TOALTSTACK           // copy ecdsaSig to alt stack for WOTS later
//     OP_DUP OP_HASH160 <ecdsaPubKeyHash(20B)> OP_EQUALVERIFY OP_CHECKSIG OP_VERIFY
//     // --- WOTS+ pubkey commitment ---
//     OP_DUP OP_HASH160 <wotsPubKeyHash(20B)> OP_EQUALVERIFY
//     // --- WOTS+ verification ---
//     OP_FROMALTSTACK OP_ROT OP_ROT   // bring ecdsaSig back as WOTS message
//     <verifyWOTS ~10KB inline>        // verify WOTS+(ecdsaSig, wotsSig, wotsPubKey)
//
// Stack Trace
//
//   | Step                       | Stack (top -> bottom)               |
//   |----------------------------|-------------------------------------|
//   | Start                      | wotsSig, wotsPK, ecdsaSig, ecdsaPK  |
//   | After ECDSA verify         | wotsSig, wotsPK                     |
//   | After WOTS PK hash check   | wotsSig, wotsPK                     |
//   | After WOTS verify          | (empty / true)                      |
//
// Parameter Sizes
//
//   - ecdsaPubKeyHash: 20 bytes (HASH160 of compressed ECDSA public key)
//   - wotsPubKeyHash: 20 bytes (HASH160 of 64-byte WOTS+ public key: pubSeed[32] || pkRoot[32])
//   - ecdsaSig: ~72 bytes (DER-encoded ECDSA signature + sighash flag)
//   - ecdsaPubKey: 33 bytes (compressed secp256k1 public key)
//   - wotsSig: 2,144 bytes (67 chains x 32 bytes)
//   - wotsPubKey: 64 bytes (pubSeed[32] || pkRoot[32])
pub const PostQuantumWallet = struct {
    pub const Contract = runar.SmartContract;

    ecdsaPubKeyHash: runar.Addr,
    wotsPubKeyHash: runar.ByteString,

    pub fn init(ecdsaPubKeyHash: runar.Addr, wotsPubKeyHash: runar.ByteString) PostQuantumWallet {
        return .{
            .ecdsaPubKeyHash = ecdsaPubKeyHash,
            .wotsPubKeyHash = wotsPubKeyHash,
        };
    }

    /// Verify both ECDSA and WOTS+ signatures to allow spending.
    pub fn spend(
        self: *const PostQuantumWallet,
        wotsSig: runar.ByteString,
        wotsPubKey: runar.ByteString,
        sig: runar.Sig,
        pubKey: runar.PubKey,
    ) void {
        // Step 1: Verify ECDSA — proves sig commits to this transaction
        runar.assert(runar.bytesEq(runar.hash160(pubKey), self.ecdsaPubKeyHash));
        runar.assert(runar.checkSig(sig, pubKey));

        // Step 2: Verify WOTS+ — proves ECDSA sig was authorized by WOTS key holder
        runar.assert(runar.bytesEq(runar.hash160(wotsPubKey), self.wotsPubKeyHash));
        runar.assert(runar.verifyWOTS(sig, wotsSig, wotsPubKey));
    }
};
