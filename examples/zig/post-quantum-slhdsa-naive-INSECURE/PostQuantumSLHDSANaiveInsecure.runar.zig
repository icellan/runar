// =============================================================================
// INSECURE -- DO NOT USE IN PRODUCTION
// =============================================================================
// This contract is intentionally broken. It exists ONLY for educational
// purposes, to demonstrate why a "raw" post-quantum signature check is NOT a
// safe spending condition on its own.
//
// THE FLAW
// --------
// `verifySLHDSA_SHA2_128s` (and any post-quantum signature primitive:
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
// Those two are transaction-binding REFERENCE examples, not a production recommendation.
// This file is a teaching artifact; the use limits are in the note at the end of this file.
// =============================================================================

const runar = @import("runar");

pub const PostQuantumSLHDSANaiveInsecure = struct {
    pub const Contract = runar.SmartContract;

    pubkey: runar.ByteString,

    pub fn init(pubkey: runar.ByteString) PostQuantumSLHDSANaiveInsecure {
        return .{ .pubkey = pubkey };
    }

    pub fn spend(self: *const PostQuantumSLHDSANaiveInsecure, msg: runar.ByteString, sig: runar.ByteString) void {
        runar.assert(runar.verifySLHDSA_SHA2_128s(msg, sig, self.pubkey));
    }
};

// Use limits for the post-quantum-wallet and sphincs-wallet companions named
// above:
// - Assurance. The post-quantum verifiers are experimental: docs/language-reference.md
//   marks them so, and the README says to treat the PQ surface as experimental, not
//   production-ready. This project makes no production-readiness claim for the
//   companion wallets either.
// - WOTS+ keys are one-time. post-quantum-wallet may authorize one message per key:
//   use a fresh WOTS+ key for every UTXO. sphincs-wallet (SLH-DSA) is many-time.
// - Parameter sets. SLH-DSA-SHA2-128s/128f follow FIPS 205; the 192/256 sets are a
//   SHA-256-only variant, not FIPS 205.
// - Size. The locking scripts are about 10 KB (WOTS+) and about 200 KB (SLH-DSA-128s);
//   check that your broadcast path accepts that size.
// - Before real funds: review the construction yourself and test a spend of the exact
//   contract you deploy.
