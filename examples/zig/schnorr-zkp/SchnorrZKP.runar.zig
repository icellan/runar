const runar = @import("runar");

pub const SchnorrZKP = struct {
    pub const Contract = runar.SmartContract;

    pubKey: runar.Point,

    pub fn init(pubKey: runar.Point) SchnorrZKP {
        return .{ .pubKey = pubKey };
    }

    pub fn verify(self: *const SchnorrZKP, rPoint: runar.Point, s: runar.Bigint) void {
        // Bound s to the canonical range [1, n) where n is the secp256k1
        // group order (malleability gate). Inlined as a decimal literal so
        // every frontend lowers it to the same bigint_literal ANF node.
        // Value: 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
        runar.assert(runar.within(s, 1, 115792089237316195423570985008687907852837564279074904382605163141518161494337));

        // Verify R is on the curve.
        runar.assert(runar.ecOnCurve(rPoint));

        // Verify P is on the curve: the identity O (all-zero) would make
        // R + e*P collapse to R (GK-BUG-011).
        runar.assert(runar.ecOnCurve(self.pubKey));

        // Derive challenge via Fiat-Shamir: e = bin2num(hash256(R || P)).
        const e = runar.bin2num(runar.hash256(runar.cat(rPoint, self.pubKey)));

        // Left side: s*G.
        const sG = runar.ecMulGen(s);

        // Right side: R + e*P.
        const eP = runar.ecMul(self.pubKey, e);
        const rhs = runar.ecAdd(rPoint, eP);

        // Verify equality via coordinate comparison (matches the TS canonical).
        runar.assert(runar.ecPointX(sG) == runar.ecPointX(rhs));
        runar.assert(runar.ecPointY(sG) == runar.ecPointY(rhs));
    }
};

// WARNING — this is a proof of KNOWLEDGE, not a spend authorization, and it
// is REPLAYABLE. The challenge e = hash256(R || P) binds the witness to the
// commitment and public key but NOT to the spending transaction. A valid
// (rPoint, s) pair is therefore a bearer credential: once it appears
// on-chain, any observer can replay the same (rPoint, s) to satisfy any
// other UTXO that carries an identical SchnorrZKP locking script (same
// pubKey). Do NOT use this contract as a standalone spend gate. To bind a
// proof to a particular spend, fold the sighash/preimage into the challenge
// (e = hash256(R || P || sighash)) so a witness is valid for exactly one tx.
//
// WARNING — nonce reuse is fatal. The contract verifies a single
// non-interactive proof; it cannot detect that two proofs (s1, s2) over
// different challenges (e1, e2) reuse the same nonce r. When a prover reuses
// r across two proofs the secret key is recoverable by any observer as k =
// (e1 - e2)^{-1} * (s1 - s2) mod n. The prover MUST sample a fresh,
// uniformly random r for every proof.
