// This is a point-relation check: both committed points are on the curve and
// their difference equals delta*G, where delta is the spend argument. The
// owner's signature decides who can spend; it does not show where the points or
// delta come from. Delta is public once a spend is broadcast. The contract does not check
// who made either submission, how o_A and o_B were derived, or that delta
// equals o_A - o_B.
//
// Trusted provenance assumption: the shared-token conclusion holds only if the
// surrounding protocol guarantees that the two points are the parties' own
// submissions (T_A + o_A)*G and (T_B + o_B)*G, and that delta is the
// authority's own o_A - o_B. Only then does the relation show T_A = T_B. A
// spend is not by itself evidence that an authority acted.
//
// Only the owner can spend: every method needs a signature by the owner key. The offset difference becomes
// public with the first broadcast, so without the signature anyone who sees it could take the funds. An
// ALL|FORKID signature commits to every output, so a published witness cannot be reused in a transaction that
// pays someone else.
//
// THE SIGHASH FLAG IS NOT PINNED. Sign with ALL|FORKID (0x41) only: under NONE, SINGLE or ANYONECANPAY, anyone
// who sees the spend can change the parts of the transaction the flag leaves out.
module ConvergenceProof {
    use runar::types::{Point, PubKey, Sig};
    use runar::crypto::{ecOnCurve, ecAdd, ecNegate, ecMulGen, ecPointX, ecPointY, check_sig};

    struct ConvergenceProof {
        r_a: Point,
        r_b: Point,
        owner: PubKey,
    }

    public fun prove_convergence(contract: &ConvergenceProof, sig: Sig, delta_o: bigint) {
        // Only the owner can spend.
        assert!(check_sig(sig, contract.owner), 0);

        // Verify both committed points are on the curve
        assert!(ecOnCurve(contract.r_a), 0);
        assert!(ecOnCurve(contract.r_b), 0);

        // R_A - R_B (point subtraction = addition with negated second operand)
        let diff: Point = ecAdd(contract.r_a, ecNegate(contract.r_b));

        // delta_o * G (scalar multiplication of generator)
        let expected: Point = ecMulGen(delta_o);

        // Assert point equality via coordinate comparison
        assert!(ecPointX(diff) == ecPointX(expected), 0);
        assert!(ecPointY(diff) == ecPointY(expected), 0);
    }
}
