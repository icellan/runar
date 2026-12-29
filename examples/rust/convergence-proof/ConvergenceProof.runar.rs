use runar::prelude::*;

/// OPRF-based fraud signal convergence proof.
///
/// Two parties submit randomized tokens R_A = (T + o_A)*G and R_B = (T + o_B)*G
/// where T is the shared underlying token and o_A, o_B are ECDH-derived offsets.
///
/// An authority who knows both offsets can prove the two submissions share the
/// same token T by providing Δo = o_A - o_B and verifying:
///
/// ```text
/// R_A - R_B = Δo · G
/// ```
///
/// The token T cancels out in the subtraction, proving convergence without
/// revealing T.
///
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
#[runar::contract]
pub struct ConvergenceProof {
    #[readonly]
    pub r_a: Point,
    #[readonly]
    pub r_b: Point,
    #[readonly]
    pub owner: PubKey,
}

impl ConvergenceProof {
    /// Prove convergence via offset difference.
    ///
    /// `delta_o` is the offset difference o_A - o_B (mod n), provided by the authority.
    pub fn prove_convergence(&self, sig: &Sig, delta_o: Bigint) {
        // Only the owner can spend.
        assert!(check_sig(sig, &self.owner));

        // Verify both committed points are on the curve
        assert!(ec_on_curve(&self.r_a));
        assert!(ec_on_curve(&self.r_b));

        // R_A - R_B (point subtraction = add + negate)
        let diff = ec_add(&self.r_a, &ec_negate(&self.r_b));

        // Δo · G (scalar multiplication of generator)
        let expected = ec_mul_gen(delta_o);

        // Assert point equality via coordinate comparison
        assert!(ec_point_x(&diff) == ec_point_x(&expected));
        assert!(ec_point_y(&diff) == ec_point_y(&expected));
    }
}
