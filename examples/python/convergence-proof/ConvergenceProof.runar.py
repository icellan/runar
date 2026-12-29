"""OPRF-based fraud signal convergence proof.

Two parties submit randomized tokens R_A = (T + o_A)*G and R_B = (T + o_B)*G
where T is the shared underlying token and o_A, o_B are ECDH-derived offsets.

An authority who knows both offsets can prove the two submissions share the
same token T by providing delta_o = o_A - o_B and verifying:

    R_A - R_B = delta_o * G

The token T cancels out in the subtraction, proving convergence without
revealing T.

This is a point-relation check: both committed points are on the curve and
their difference equals delta*G, where delta is the spend argument. Nothing
else is checked: no signature is checked, so anyone who has delta can spend,
and delta is public once a spend is broadcast. The contract does not check
who made either submission, how o_A and o_B were derived, or that delta
equals o_A - o_B.

Trusted provenance assumption: the shared-token conclusion holds only if the
surrounding protocol guarantees that the two points are the parties' own
submissions (T_A + o_A)*G and (T_B + o_B)*G, and that delta is the
authority's own o_A - o_B. Only then does the relation show T_A = T_B. A
spend is not by itself evidence that an authority acted.
"""
from runar import (
    SmartContract, Point, Bigint, public, assert_,
    ec_add, ec_negate, ec_mul_gen, ec_point_x, ec_point_y, ec_on_curve,
)

class ConvergenceProof(SmartContract):
    """Checks a point relation between two committed tokens (see the module docstring)."""

    r_a: Point
    r_b: Point

    def __init__(self, r_a: Point, r_b: Point):
        super().__init__(r_a, r_b)
        self.r_a = r_a
        self.r_b = r_b

    @public
    def prove_convergence(self, delta_o: Bigint):
        """Prove convergence via offset difference.

        Args:
            delta_o: The offset difference o_A - o_B (mod n), provided by the authority.
        """
        # Verify both committed points are on the curve
        assert_(ec_on_curve(self.r_a))
        assert_(ec_on_curve(self.r_b))

        # R_A - R_B (point subtraction = addition with negated second operand)
        diff = ec_add(self.r_a, ec_negate(self.r_b))

        # delta_o * G (scalar multiplication of generator)
        expected = ec_mul_gen(delta_o)

        # Assert point equality via coordinate comparison
        assert_(ec_point_x(diff) == ec_point_x(expected))
        assert_(ec_point_y(diff) == ec_point_y(expected))
