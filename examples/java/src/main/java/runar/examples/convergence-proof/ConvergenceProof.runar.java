package runar.examples.convergenceproof;

import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.runtime.MockCrypto;
import runar.lang.types.Bigint;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;

import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.checkSig;
import static runar.lang.Builtins.ecAdd;
import static runar.lang.Builtins.ecMulGen;
import static runar.lang.Builtins.ecNegate;
import static runar.lang.Builtins.ecOnCurve;
import static runar.lang.Builtins.ecPointX;
import static runar.lang.Builtins.ecPointY;

/**
 * ConvergenceProof -- OPRF-based fraud signal convergence proof.
 *
 * <p>Ports {@code examples/python/convergence-proof/ConvergenceProof.runar.py}
 * to Java.
 *
 * <p>Two parties submit randomized tokens
 * {@code R_A = (T + o_A)*G} and {@code R_B = (T + o_B)*G} where {@code T}
 * is the shared underlying token and {@code o_A, o_B} are ECDH-derived
 * offsets.
 *
 * <p>An authority who knows both offsets can prove the two submissions
 * share the same token {@code T} by providing
 * {@code delta_o = o_A - o_B} and verifying:
 * <pre>
 *     R_A - R_B = delta_o * G
 * </pre>
 *
 * <p>The token {@code T} cancels out in the subtraction, proving
 * convergence without revealing {@code T}.
 *
 * <p>This is a point-relation check: both committed points are on the curve and
 * their difference equals delta*G, where delta is the spend argument. The
 * owner's signature decides who can spend; it does not show where the points or
 * delta come from. Delta is public once a spend is broadcast. The contract does not check
 * who made either submission, how o_A and o_B were derived, or that delta
 * equals o_A - o_B.
 *
 * <p>Trusted provenance assumption: the shared-token conclusion holds only if the
 * surrounding protocol guarantees that the two points are the parties' own
 * submissions (T_A + o_A)*G and (T_B + o_B)*G, and that delta is the
 * authority's own o_A - o_B. Only then does the relation show T_A = T_B. A
 * spend is not by itself evidence that an authority acted.
 *
 * <p>The EC-typed fields use {@link MockCrypto.Point} (the simulator's
 * coordinate-form representation) so the contract's body composes with
 * the {@code ec*} builtins exposed by {@link runar.lang.Builtins}; the
 * Rúnar parser maps this to the {@code Point} primitive in the IR.
 *
 * <p>Only the owner can spend: every method needs a signature by the owner key. The offset difference becomes
 * public with the first broadcast, so without the signature anyone who sees it could take the funds. An
 * ALL|FORKID signature commits to every output, so a published witness cannot be reused in a transaction that
 * pays someone else.
 *
 * <p>THE SIGHASH FLAG IS NOT PINNED. Sign with ALL|FORKID (0x41) only: under NONE, SINGLE or ANYONECANPAY,
 * anyone who sees the spend can change the parts of the transaction the flag leaves out.
 */
class ConvergenceProof extends SmartContract {

    @Readonly MockCrypto.Point rA;
    @Readonly MockCrypto.Point rB;
    @Readonly PubKey owner;

    ConvergenceProof(MockCrypto.Point rA, MockCrypto.Point rB, PubKey owner) {
        super(rA, rB, owner);
        this.rA = rA;
        this.rB = rB;
        this.owner = owner;
    }

    /** Prove convergence via offset difference. */
    @Public
    void proveConvergence(Sig sig, Bigint deltaO) {
        // Only the owner can spend.
        assertThat(checkSig(sig, this.owner));

        // Verify both committed points are on the curve.
        assertThat(ecOnCurve(this.rA));
        assertThat(ecOnCurve(this.rB));

        // R_A - R_B (point subtraction = addition with negated second operand).
        MockCrypto.Point diff = ecAdd(this.rA, ecNegate(this.rB));

        // delta_o * G (scalar multiplication of generator).
        MockCrypto.Point expected = ecMulGen(deltaO.value());

        // Assert point equality via coordinate comparison.
        assertThat(ecPointX(diff).equals(ecPointX(expected)));
        assertThat(ecPointY(diff).equals(ecPointY(expected)));
    }
}
