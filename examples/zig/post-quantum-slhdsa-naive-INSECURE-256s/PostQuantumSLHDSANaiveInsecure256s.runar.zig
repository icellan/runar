// =============================================================================
// INSECURE -- DO NOT USE IN PRODUCTION
// =============================================================================
// This contract is intentionally broken. It exists ONLY for educational
// purposes, to demonstrate why a "raw" post-quantum signature check is NOT a
// safe spending condition on its own.
//
// NOT FIPS 205
// -------------
// The 256s verifier is a SHA-256-only variant, not FIPS 205: FIPS 205 hashes
// SLH-DSA-SHA2-256s with SHA-512, which Bitcoin Script cannot express (#137), so a
// standard SLH-DSA-SHA2-256s signature will not verify here. See
// docs/language-reference.md.
//
// THE FLAW
// --------
// `verifySLHDSA_SHA2_256s` (and any post-quantum signature primitive:
// WOTS+, SLH-DSA, etc.) verifies that `sig` is a valid signature of `msg`
// under `pubkey`. Here `msg` is a free unlocking-script argument supplied by
// the spender. The contract has no relationship between `msg` and the
// Bitcoin transaction being authorised. Anyone observing a single valid
// spend can reuse the same (msg, sig) pair -- or pick any other (msg, sig)
// they have a signature for -- and the script still verifies. The coins can
// be stolen or replayed.
//
// WHY POST-QUANTUM SIG SCHEMES DO NOT BIND TRANSACTIONS BY THEMSELVES
// ------------------------------------------------------------------
// OP_CHECKSIG is special: it commits to the transaction's sighash via the
// secp256k1 ECDSA signature. WOTS+ / SLH-DSA verify a message you hand them;
// they have no view of the transaction. To get post-quantum security AND
// transaction binding, you need a hybrid construction that feeds the ECDSA
// signature bytes (which DO commit to the sighash) as the "message" to the
// post-quantum verifier.
//
// THE CORRECT PATTERN
// -------------------
//   examples/zig/post-quantum-wallet/   -- WOTS+ hybrid (ECDSA sig as msg)
//   examples/zig/sphincs-wallet/        -- SLH-DSA hybrid (ECDSA sig as msg)
//
// Use those for any real PQ-secured wallet. This file is a teaching artifact.
// =============================================================================

const runar = @import("runar");

pub const PostQuantumSLHDSANaiveInsecure256s = struct {
    pub const Contract = runar.SmartContract;

    pubkey: runar.ByteString,

    pub fn init(pubkey: runar.ByteString) PostQuantumSLHDSANaiveInsecure256s {
        return .{ .pubkey = pubkey };
    }

    pub fn spend(self: *const PostQuantumSLHDSANaiveInsecure256s, msg: runar.ByteString, sig: runar.ByteString) void {
        runar.assert(runar.verifySLHDSA_SHA2_256s(msg, sig, self.pubkey));
    }
};
