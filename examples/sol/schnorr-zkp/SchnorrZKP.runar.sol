pragma runar ^0.1.0;

contract SchnorrZKP is SmartContract {
    Point immutable pubKey;

    constructor(Point _pubKey) {
        pubKey = _pubKey;
    }

    function verify(Point rPoint, bigint s) public {
        // Bound s to the canonical range [1, n) where n is the secp256k1
        // group order (malleability gate). Inlined as a decimal literal so
        // every frontend lowers it to the same bigint_literal ANF node
        // (sol/move/go/rust/zig all lex 0x... as a ByteString literal).
        // Value: 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
        require(within(s, 1, 115792089237316195423570985008687907852837564279074904382605163141518161494337));
        require(ecOnCurve(rPoint));
        // P must be on the curve: the identity O (all-zero) would make
        // R + e*P collapse to R (GK-BUG-011).
        require(ecOnCurve(this.pubKey));
        bigint e = bin2num(hash256(cat(rPoint, this.pubKey)));
        Point sG = ecMulGen(s);
        Point eP = ecMul(this.pubKey, e);
        Point rhs = ecAdd(rPoint, eP);
        require(ecPointX(sG) == ecPointX(rhs));
        require(ecPointY(sG) == ecPointY(rhs));
    }
}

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
