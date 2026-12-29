const runar = @import("runar");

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
pub const ConvergenceProof = struct {
    pub const Contract = runar.SmartContract;

    rA: runar.Point,
    rB: runar.Point,
    owner: runar.PubKey,

    pub fn init(rA: runar.Point, rB: runar.Point, owner: runar.PubKey) ConvergenceProof {
        return .{
            .rA = rA,
            .rB = rB,
            .owner = owner,
        };
    }

    pub fn proveConvergence(self: *const ConvergenceProof, sig: runar.Sig, deltaO: i64) void {
        // Only the owner can spend.
        runar.assert(runar.checkSig(sig, self.owner));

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
