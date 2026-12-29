const runar = @import("runar");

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
pub const ConvergenceProof = struct {
    pub const Contract = runar.SmartContract;

    rA: runar.Point,
    rB: runar.Point,

    pub fn init(rA: runar.Point, rB: runar.Point) ConvergenceProof {
        return .{
            .rA = rA,
            .rB = rB,
        };
    }

    pub fn proveConvergence(self: *const ConvergenceProof, deltaO: i64) void {
        // Verify both committed points are on the curve.
        runar.assert(runar.ecOnCurve(self.rA));
        runar.assert(runar.ecOnCurve(self.rB));

        // R_A - R_B (point subtraction = addition with negated second operand).
        const diff = runar.ecAdd(self.rA, runar.ecNegate(self.rB));

        // delta_o * G (scalar multiplication of generator).
        const expected = runar.ecMulGen(deltaO);

        // Assert point equality via coordinate comparison (matches the TS canonical).
        runar.assert(runar.ecPointX(diff) == runar.ecPointX(expected));
        runar.assert(runar.ecPointY(diff) == runar.ecPointY(expected));
    }
};
