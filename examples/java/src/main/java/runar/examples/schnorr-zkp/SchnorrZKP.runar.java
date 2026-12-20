package runar.examples.schnorrzkp;

import java.math.BigInteger;

import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.runtime.MockCrypto.Point;

import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.bin2num;
import static runar.lang.Builtins.cat;
import static runar.lang.Builtins.ecAdd;
import static runar.lang.Builtins.ecMul;
import static runar.lang.Builtins.ecMulGen;
import static runar.lang.Builtins.ecOnCurve;
import static runar.lang.Builtins.ecPointX;
import static runar.lang.Builtins.ecPointY;
import static runar.lang.Builtins.hash256;
import static runar.lang.Builtins.within;

/**
 * Schnorr Zero-Knowledge Proof verifier (non-interactive, Fiat-Shamir).
 *
 * <p>Proves knowledge of a private key {@code k} such that
 * {@code P = k*G} without revealing {@code k}. Uses the Schnorr
 * identification protocol with the Fiat-Shamir heuristic to derive
 * the challenge on-chain:
 *
 * <pre>
 *   Prover:    picks random r, computes R = r*G
 *   Challenge: e = bin2num(hash256(R || P))   (derived on-chain)
 *   Prover:    sends s = r + e*k (mod n)
 *   Verifier:  checks s*G === R + e*P
 * </pre>
 *
 * <p>The challenge is derived deterministically from the commitment
 * and public key, preventing the prover from choosing a convenient
 * {@code e}.
 */
class SchnorrZKP extends SmartContract {

    @Readonly Point pubKey;

    SchnorrZKP(Point pubKey) {
        super(pubKey);
        this.pubKey = pubKey;
    }

    /**
     * Verify a Schnorr ZKP proof.
     *
     * @param rPoint the commitment R = r*G (prover's nonce point)
     * @param s the response s = r + e*k (mod n)
     */
    @Public
    void verify(Point rPoint, BigInteger s) {
        // Bound s to the canonical range [1, n) where n is the secp256k1
        // group order (malleability gate). EC scalars are intentionally not
        // reduced mod n inside the primitives (k*G == (k + n)*G), so without
        // this bound `s` and `s + n` would both verify, opening a
        // malleability surface where any forwarded valid proof can be
        // silently rewritten. The group order is too large to express as a
        // Java long literal (the secp256k1 order is 256 bits, javac caps
        // integer literals at Long.MAX_VALUE), so we materialise it via
        // `new BigInteger("decimal")` — the Rúnar Java parser folds this
        // shape into a bigint literal at parse time so the ANF matches the
        // canonical TS source.
        assertThat(within(
            s,
            BigInteger.ONE,
            new BigInteger("115792089237316195423570985008687907852837564279074904382605163141518161494337")
        ));

        // Verify R is on the curve.
        assertThat(ecOnCurve(rPoint));

        // Verify P is on the curve: the identity O (all-zero) would make
        // R + e*P collapse to R (GK-BUG-011).
        assertThat(ecOnCurve(this.pubKey));

        // Derive challenge via Fiat-Shamir: e = bin2num(hash256(R || P)).
        // Rúnar Point is structurally a 64-byte ByteString (x[32] || y[32]);
        // the canonical TS source passes Points directly to cat, and the
        // Java {@link runar.lang.Builtins#cat(MockCrypto.Point,MockCrypto.Point)}
        // overload coerces them to their raw 64-byte form so the IR produced
        // by every frontend matches.
        BigInteger e = bin2num(hash256(cat(rPoint, this.pubKey)));

        // Left side: s*G
        Point sG = ecMulGen(s);

        // Right side: R + e*P
        Point eP = ecMul(this.pubKey, e);
        Point rhs = ecAdd(rPoint, eP);

        // Verify equality
        assertThat(ecPointX(sG).equals(ecPointX(rhs)));
        assertThat(ecPointY(sG).equals(ecPointY(rhs)));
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
