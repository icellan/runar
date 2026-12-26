// SPENDING SAFETY, READ BEFORE USE
// NEVER REUSE THE ADDRESS. Every output locked to the same wotsPubKeyHash shares one one-time key, so
// spending two of them signs two messages with it.
// NEVER RE-SIGN A PENDING SPEND. A fee bump, replacement or retry that changes the transaction changes
// the ECDSA signature, which is a second message for the same WOTS+ key.
// THE SIGHASH FLAG IS NOT PINNED. The contract accepts whatever sighash byte the ECDSA signature
// carries. Sign with ALL|FORKID (0x41) only: under NONE, SINGLE or ANYONECANPAY, anyone who sees the
// spend can reuse the unlocking script with the uncommitted inputs or outputs changed.
// HASH160 COMMITMENT. The WOTS+ public key is committed as a 160-bit hash160, which gives
// about 80 bits against a Grover search for a second preimage, below the 128 bits of sha256.

// PostQuantumWallet -- Hybrid ECDSA + WOTS+ Post-Quantum Wallet.
//
// Security Model: Two-Layer Authentication
//
// This contract creates a quantum-resistant spending path by combining
// classical ECDSA with WOTS+ (Winternitz One-Time Signature):
//
//  1. ECDSA proves the signature commits to this specific transaction
//     (via OP_CHECKSIG over the sighash preimage).
//  2. WOTS+ proves the ECDSA signature was authorized by the WOTS key
//     holder -- the ECDSA signature bytes ARE the message that WOTS signs.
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
//   - ecdsa_pub_key_hash: 20 bytes (HASH160 of compressed ECDSA public key)
//   - wots_pub_key_hash: 20 bytes (HASH160 of 64-byte WOTS+ public key: pubSeed[32] || pkRoot[32])
//   - ecdsa_sig: ~72 bytes (DER-encoded ECDSA signature + sighash flag)
//   - ecdsa_pub_key: 33 bytes (compressed secp256k1 public key)
//   - wots_sig: 2,144 bytes (67 chains x 32 bytes)
//   - wots_pub_key: 64 bytes (pubSeed[32] || pkRoot[32])
module PostQuantumWallet {
    use runar::types::{Addr, Sig, PubKey, ByteString};
    use runar::crypto::{hash160, check_sig, verifyWOTS};

    struct PostQuantumWallet {
        ecdsa_pub_key_hash: Addr,
        wots_pub_key_hash: ByteString,
    }

    // Verify both ECDSA and WOTS+ signatures to allow spending.
    public fun spend(contract: &PostQuantumWallet, wots_sig: ByteString, wots_pub_key: ByteString, sig: Sig, pub_key: PubKey) {
        // Step 1: Verify ECDSA -- proves sig commits to this transaction
        assert!(hash160(pub_key) == contract.ecdsa_pub_key_hash, 0);
        assert!(check_sig(sig, pub_key), 0);

        // Step 2: Verify WOTS+ -- proves ECDSA sig was authorized by WOTS key holder
        assert!(hash160(wots_pub_key) == contract.wots_pub_key_hash, 0);
        assert!(verifyWOTS(sig, wots_sig, wots_pub_key), 0);
    }
}
