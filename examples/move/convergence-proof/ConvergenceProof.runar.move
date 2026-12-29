// This is a point-relation check: both committed points are on the curve and
// their difference equals delta*G, where delta is the spend argument. Nothing
// else is checked: no signature is checked, so anyone who has delta can spend,
// and delta is public once a spend is broadcast. The contract does not check
// who made either submission, how o_A and o_B were derived, or that delta
// equals o_A - o_B.
//
// Trusted provenance assumption: the shared-token conclusion holds only if the
// surrounding protocol guarantees that the two points are the parties' own
// submissions (T_A + o_A)*G and (T_B + o_B)*G, and that delta is the
// authority's own o_A - o_B. Only then does the relation show T_A = T_B. A
// spend is not by itself evidence that an authority acted.
module ConvergenceProof {
    use runar::types::{Point};
    use runar::crypto::{ecOnCurve, ecAdd, ecNegate, ecMulGen, ecPointX, ecPointY};

    struct ConvergenceProof {
        r_a: Point,
        r_b: Point,
    }

    public fun prove_convergence(contract: &ConvergenceProof, delta_o: bigint) {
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
