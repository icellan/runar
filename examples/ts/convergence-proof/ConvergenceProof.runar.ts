import {
  SmartContract, assert, checkSig,
  ecAdd, ecNegate, ecMulGen, ecPointX, ecPointY, ecOnCurve,
} from 'runar-lang';
import type { Point, PubKey, Sig } from 'runar-lang';

/**
 * OPRF-based fraud signal convergence proof.
 *
 * Two parties submit randomized tokens R_A = (T + o_A)·G and R_B = (T + o_B)·G
 * where T is the shared underlying token and o_A, o_B are ECDH-derived offsets.
 *
 * An authority who knows both offsets can prove the two submissions share the
 * same token T by providing Δo = o_A - o_B and verifying:
 *
 *   R_A - R_B = Δo · G
 *
 * The token T cancels out in the subtraction, proving convergence without
 * revealing T.
 *
 * This is a point-relation check: both committed points are on the curve and
 * their difference equals delta*G, where delta is the spend argument. The
 * owner's signature decides who can spend; it does not show where the points or
 * delta come from. Delta is public once a spend is broadcast. The contract does not check
 * who made either submission, how o_A and o_B were derived, or that delta
 * equals o_A - o_B.
 *
 * Trusted provenance assumption: the shared-token conclusion holds only if the
 * surrounding protocol guarantees that the two points are the parties' own
 * submissions (T_A + o_A)*G and (T_B + o_B)*G, and that delta is the
 * authority's own o_A - o_B. Only then does the relation show T_A = T_B. A
 * spend is not by itself evidence that an authority acted.
 *
 * Only the owner can spend: every method needs a signature by the owner key. The offset difference becomes
 * public with the first broadcast, so without the signature anyone who sees it could take the funds. An
 * ALL|FORKID signature commits to every output, so a published witness cannot be reused in a transaction that
 * pays someone else.
 *
 * THE SIGHASH FLAG IS NOT PINNED. Sign with ALL|FORKID (0x41) only: under NONE, SINGLE or ANYONECANPAY, anyone
 * who sees the spend can change the parts of the transaction the flag leaves out.
 */
class ConvergenceProof extends SmartContract {
  readonly rA: Point;
  readonly rB: Point;
  /** The key that must sign every spend. */
  readonly owner: PubKey;

  constructor(rA: Point, rB: Point, owner: PubKey) {
    super(rA, rB, owner);
    this.rA = rA;
    this.rB = rB;
    this.owner = owner;
  }

  /**
   * Prove convergence via offset difference.
   *
   * @param sig - The owner's signature over the spending transaction (ALL|FORKID)
   * @param deltaO - The offset difference o_A - o_B (mod n), provided by authority
   */
  public proveConvergence(sig: Sig, deltaO: bigint) {
    // Only the owner can spend.
    assert(checkSig(sig, this.owner));

    // Verify both committed points are on the curve
    assert(ecOnCurve(this.rA));
    assert(ecOnCurve(this.rB));

    // R_A - R_B (point subtraction = addition with negated second operand)
    const diff = ecAdd(this.rA, ecNegate(this.rB));

    // Δo · G (scalar multiplication of generator)
    const expected = ecMulGen(deltaO);

    // Assert point equality via coordinate comparison
    assert(ecPointX(diff) === ecPointX(expected));
    assert(ecPointY(diff) === ecPointY(expected));
  }
}
