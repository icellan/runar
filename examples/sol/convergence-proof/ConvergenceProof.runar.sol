pragma runar ^0.1.0;

/// This is a point-relation check: both committed points are on the curve and
/// their difference equals delta*G, where delta is the spend argument. The
/// owner's signature decides who can spend; it does not show where the points or
/// delta come from. Delta is public once a spend is broadcast. The contract does not check
/// who made either submission, how o_A and o_B were derived, or that delta
/// equals o_A - o_B.
///
/// Trusted provenance assumption: the shared-token conclusion holds only if the
/// surrounding protocol guarantees that the two points are the parties' own
/// submissions (T_A + o_A)*G and (T_B + o_B)*G, and that delta is the
/// authority's own o_A - o_B. Only then does the relation show T_A = T_B. A
/// spend is not by itself evidence that an authority acted.
///
/// Only the owner can spend: every method needs a signature by the owner key. The offset difference becomes
/// public with the first broadcast, so without the signature anyone who sees it could take the funds. An
/// ALL|FORKID signature commits to every output, so a published witness cannot be reused in a transaction that
/// pays someone else.
///
/// THE SIGHASH FLAG IS NOT PINNED. Sign with ALL|FORKID (0x41) only: under NONE, SINGLE or ANYONECANPAY, anyone
/// who sees the spend can change the parts of the transaction the flag leaves out.
contract ConvergenceProof is SmartContract {
    Point immutable rA;
    Point immutable rB;
    PubKey immutable owner;

    constructor(Point _rA, Point _rB, PubKey _owner) {
        rA = _rA;
        rB = _rB;
        owner = _owner;
    }

    function proveConvergence(Sig sig, bigint deltaO) public {
        // Only the owner can spend.
        require(checkSig(sig, this.owner));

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
