// SPENDING SAFETY, READ BEFORE USE
// THE SIGHASH FLAG IS NOT PINNED. The contract accepts whatever sighash byte the ECDSA signature
// carries. Sign with ALL|FORKID (0x41) only: under NONE, SINGLE or ANYONECANPAY, anyone who sees the
// spend can reuse the unlocking script with the uncommitted inputs or outputs changed.
// HASH160 COMMITMENT. The SLH-DSA public key is committed as a 160-bit hash160, which gives
// about 80 bits against a Grover search for a second preimage, below the 128 bits of sha256.

pragma runar ^0.1.0;

/// @title SPHINCSWallet
/// @notice Hybrid ECDSA + SLH-DSA-SHA2-128s (SPHINCS+) Post-Quantum Wallet.
///
/// Security Model: Two-Layer Authentication
///
/// This contract creates a quantum-resistant spending path by combining
/// classical ECDSA with SLH-DSA (FIPS 205, SPHINCS+):
///
///  1. ECDSA proves the signature commits to this specific transaction
///     (via OP_CHECKSIG over the sighash preimage).
///  2. SLH-DSA proves the ECDSA signature was authorized by the SLH-DSA
///     key holder -- the ECDSA signature bytes ARE the message that SLH-DSA signs.
///
/// A quantum attacker who can break ECDSA could forge a valid ECDSA
/// signature, but they cannot produce a valid SLH-DSA signature over their
/// forged sig without knowing the SLH-DSA secret key. SLH-DSA security
/// relies only on SHA-256 collision resistance, not on any number-theoretic
/// assumption vulnerable to Shor's algorithm.
///
/// Unlike WOTS+ (one-time), SLH-DSA is stateless and the same keypair
/// can sign many messages -- it's NIST FIPS 205 standardized.
///
/// The on-chain check is the FIPS 205 internal interface (slh_verify_internal):
/// the message is the ECDSA signature bytes with no 0x00 || len(ctx) || ctx
/// prefix. Sign it with an internal-interface signer, as the Runar SDK signers
/// do. A standard pure-mode slh_sign signature over the same bytes does not
/// verify.
///
/// Locking Script Layout (~200 KB)
///
///   Unlocking: <slhdsaSig(7856B)> <slhdsaPubKey(32B)> <ecdsaSig(~72B)> <ecdsaPubKey(33B)>
///
///   Locking:
///     // --- ECDSA verification (P2PKH) ---
///     OP_OVER OP_TOALTSTACK
///     OP_DUP OP_HASH160 <ecdsaPubKeyHash(20B)> OP_EQUALVERIFY OP_CHECKSIG OP_VERIFY
///     // --- SLH-DSA pubkey commitment ---
///     OP_DUP OP_HASH160 <slhdsaPubKeyHash(20B)> OP_EQUALVERIFY
///     // --- SLH-DSA verification ---
///     OP_FROMALTSTACK OP_ROT OP_ROT
///     <verifySLHDSA ~200KB inline>
///
/// Parameter Sizes
///
///   - ecdsaPubKeyHash: 20 bytes (HASH160 of compressed ECDSA public key)
///   - slhdsaPubKeyHash: 20 bytes (HASH160 of 32-byte SLH-DSA public key)
///   - ecdsaSig: ~72 bytes (DER-encoded ECDSA signature + sighash flag)
///   - ecdsaPubKey: 33 bytes (compressed secp256k1 public key)
///   - slhdsaSig: 7,856 bytes (SLH-DSA-SHA2-128s signature)
///   - slhdsaPubKey: 32 bytes (PK.seed || PK.root)
contract SPHINCSWallet is SmartContract {
    Addr immutable ecdsaPubKeyHash;
    bytes immutable slhdsaPubKeyHash;

    constructor(Addr _ecdsaPubKeyHash, bytes _slhdsaPubKeyHash) {
        ecdsaPubKeyHash = _ecdsaPubKeyHash;
        slhdsaPubKeyHash = _slhdsaPubKeyHash;
    }

    /// @notice Verify both ECDSA and SLH-DSA-SHA2-128s signatures to allow spending.
    function spend(bytes slhdsaSig, bytes slhdsaPubKey, Sig sig, PubKey pubKey) public {
        // Step 1: Verify ECDSA -- proves sig commits to this transaction
        require(hash160(pubKey) == ecdsaPubKeyHash);
        require(checkSig(sig, pubKey));

        // Step 2: Verify SLH-DSA -- proves ECDSA sig was authorized by SLH-DSA key holder
        require(hash160(slhdsaPubKey) == slhdsaPubKeyHash);
        require(verifySLHDSA_SHA2_128s(sig, slhdsaSig, slhdsaPubKey));
    }
}
