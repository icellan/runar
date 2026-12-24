const runar = @import("runar");

// P384Wallet — Hybrid secp256k1 + P-384 wallet.
//
// Security Model: Two-Layer Authentication
//
// This contract binds a spend to two independent keys:
//
//  1. secp256k1 OP_CHECKSIG proves the signature commits to the transaction fields its sighash type covers
//     (SIGHASH_ALL|FORKID 0x41: every input outpoint and every output); the contract does not restrict the type byte.
//  2. P-384 ECDSA verifies the secp256k1 sig bytes — proving the transaction
//     was also authorized by the P-384 (NIST / high-assurance) key holder.
//
// The secp256k1 sig bytes ARE the message that P-384 signs. This means a
// FIPS-140 validated HSM (which often speaks P-384) can gate Bitcoin spending
// without any new opcode.
//
// WARNING: verifyECDSA_P384 hashes the message with SHA-256, not SHA-384.
// The script computes e = SHA-256(msg), all 32 bytes, as a big-endian
// integer with no truncation. Here msg is exactly the bytes passed as `sig`
// (on chain: the DER signature plus its sighash-type byte). Bitcoin Script
// has no SHA-384: it is SHA-512-based and needs 64-bit words (issue #137).
// The P-384 signer must use ECDSA-with-SHA-256 (SHA256withECDSA) on the
// P-384 key over those raw bytes, or raw ECDSA over their 32-byte SHA-256
// digest; do not pre-hash the bytes handed to the contract.
// Standard SHA384withECDSA / ecdsa-with-SHA384 signatures never verify, so
// an HSM or key policy that only allows SHA-384 with P-384 can never spend
// this output. Confirm the signer can do SHA-256 on a P-384 key before
// funding. See docs/language-reference.md (verifyECDSA_* notes).
//
// WARNING: the P-384 signature is malleable. verifyECDSA_P384 accepts both
// (r, s) and (r, n - s); it does not enforce low-S. The P-384 signature
// sits in the unlocking script and the secp256k1 sighash does not cover it,
// so anyone relaying the spend can replace s with n - s and broadcast an
// equally valid transaction with a different txid. The spend still pays the
// same outputs (only s changes), but do not track
// or deduplicate an unconfirmed spend by txid, and never use the P-384
// signature bytes as a unique id or nullifier. See
// docs/language-reference.md (verifyECDSA_* notes).
//
// Locking Script Layout
//
//   Unlocking: <p384Sig(96B)> <p384PubKey(49B)> <ecdsaSig(~72B)> <ecdsaPubKey(33B)>
//
//   Locking:
//     // --- secp256k1 verification (P2PKH) ---
//     OP_OVER OP_TOALTSTACK           // copy ecdsaSig to alt stack for P-384 later
//     OP_DUP OP_HASH160 <ecdsaPubKeyHash(20B)> OP_EQUALVERIFY OP_CHECKSIG OP_VERIFY
//     // --- P-384 pubkey commitment ---
//     OP_DUP OP_HASH160 <p384PubKeyHash(20B)> OP_EQUALVERIFY
//     // --- P-384 verification ---
//     OP_FROMALTSTACK OP_ROT OP_ROT   // bring ecdsaSig back as P-384 message
//     <verifyECDSA_P384 inline>        // verify P384(ecdsaSig, p384Sig, p384PubKey)
//
// Parameter Sizes
//
//   - ecdsaPubKeyHash: 20 bytes (HASH160 of compressed secp256k1 public key)
//   - p384PubKeyHash: 20 bytes (HASH160 of 49-byte compressed P-384 public key)
//   - ecdsaSig: ~72 bytes (DER-encoded secp256k1 signature + sighash flag)
//   - ecdsaPubKey: 33 bytes (compressed secp256k1 public key)
//   - p384Sig: 96 bytes (raw big-endian r[48] || s[48], not DER)
//   - p384PubKey: 49 bytes (compressed P-384 public key: 02/03 prefix + x[48])
//
// The compiled wallet locking script is 1,958,727 bytes (the P-256 wallet:
// 955,755 bytes), measured with the TypeScript compiler, constant folding off
// (on gives the same bytes). Nearly all of it is the inline verifier, larger
// than P-256 because of 48-byte coordinates and the bigger field prime. That
// is far over the 500,000-byte default per-script relay policy of a BSV node;
// see docs/language-reference.md (Script size and relay policy). It still fits
// well within BSV's 32 MB stack memory limit.
pub const P384Wallet = struct {
    pub const Contract = runar.SmartContract;

    ecdsaPubKeyHash: runar.Addr,
    p384PubKeyHash: runar.ByteString,

    pub fn init(ecdsaPubKeyHash: runar.Addr, p384PubKeyHash: runar.ByteString) P384Wallet {
        return .{
            .ecdsaPubKeyHash = ecdsaPubKeyHash,
            .p384PubKeyHash = p384PubKeyHash,
        };
    }

    /// Verify both secp256k1 and P-384 signatures to allow spending.
    pub fn spend(
        self: *const P384Wallet,
        p384Sig: runar.ByteString,
        p384PubKey: runar.ByteString,
        sig: runar.Sig,
        pubKey: runar.PubKey,
    ) void {
        // Step 1: Verify secp256k1 — binds spend to this transaction
        runar.assert(runar.bytesEq(runar.hash160(pubKey), self.ecdsaPubKeyHash));
        runar.assert(runar.checkSig(sig, pubKey));

        // Step 2: Verify P-384 — proves secp256k1 sig was authorized by P-384 key
        runar.assert(runar.bytesEq(runar.hash160(p384PubKey), self.p384PubKeyHash));
        runar.assert(runar.verifyECDSA_P384(sig, p384Sig, p384PubKey));
    }
};
