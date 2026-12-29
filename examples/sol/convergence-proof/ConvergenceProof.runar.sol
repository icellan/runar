pragma runar ^0.1.0;

/// This is a point-relation check: both committed points are on the curve and
/// their difference equals delta*G, where delta is the spend argument. Nothing
/// else is checked: no signature is checked, so anyone who has delta can spend,
/// and delta is public once a spend is broadcast. The contract does not check
/// who made either submission, how o_A and o_B were derived, or that delta
/// equals o_A - o_B.
///
/// Trusted provenance assumption: the shared-token conclusion holds only if the
/// surrounding protocol guarantees that the two points are the parties' own
/// submissions (T_A + o_A)*G and (T_B + o_B)*G, and that delta is the
/// authority's own o_A - o_B. Only then does the relation show T_A = T_B. A
/// spend is not by itself evidence that an authority acted.
contract ConvergenceProof is SmartContract {
    Point immutable rA;
    Point immutable rB;

    constructor(Point _rA, Point _rB) {
        rA = _rA;
        rB = _rB;
    }

    function proveConvergence(bigint deltaO) public {
        // Verify both committed points are on the curve
        require(ecOnCurve(this.rA));
        require(ecOnCurve(this.rB));

        // R_A - R_B (point subtraction = addition with negated second operand)
        Point diff = ecAdd(this.rA, ecNegate(this.rB));

        // delta_o * G (scalar multiplication of generator)
        Point expected = ecMulGen(deltaO);

        // Assert point equality via coordinate comparison
        require(ecPointX(diff) == ecPointX(expected));
        require(ecPointY(diff) == ecPointY(expected));
    }
}
