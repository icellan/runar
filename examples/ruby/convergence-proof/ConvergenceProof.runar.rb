require 'runar'

# This is a point-relation check: both committed points are on the curve and
# their difference equals delta*G, where delta is the spend argument. The
# owner's signature decides who can spend; it does not show where the points or
# delta come from. Delta is public once a spend is broadcast. The contract does not check
# who made either submission, how o_A and o_B were derived, or that delta
# equals o_A - o_B.
#
# Trusted provenance assumption: the shared-token conclusion holds only if the
# surrounding protocol guarantees that the two points are the parties' own
# submissions (T_A + o_A)*G and (T_B + o_B)*G, and that delta is the
# authority's own o_A - o_B. Only then does the relation show T_A = T_B. A
# spend is not by itself evidence that an authority acted.
#
# Only the owner can spend: every method needs a signature by the owner key. The offset difference becomes
# public with the first broadcast, so without the signature anyone who sees it could take the funds. An
# ALL|FORKID signature commits to every output, so a published witness cannot be reused in a transaction that
# pays someone else.
#
# THE SIGHASH FLAG IS NOT PINNED. Sign with ALL|FORKID (0x41) only: under NONE, SINGLE or ANYONECANPAY, anyone
# who sees the spend can change the parts of the transaction the flag leaves out.
class ConvergenceProof < Runar::SmartContract
  prop :r_a, Point
  prop :r_b, Point
  prop :owner, PubKey

  def initialize(r_a, r_b, owner)
    super(r_a, r_b, owner)
    @r_a = r_a
    @r_b = r_b
    @owner = owner
  end

  runar_public sig: Sig, delta_o: Bigint
  def prove_convergence(sig, delta_o)
    # Only the owner can spend.
    assert check_sig(sig, @owner)

    assert ec_on_curve(@r_a)
    assert ec_on_curve(@r_b)
    diff = ec_add(@r_a, ec_negate(@r_b))
    expected = ec_mul_gen(delta_o)
    assert ec_point_x(diff) == ec_point_x(expected)
    assert ec_point_y(diff) == ec_point_y(expected)
  end
end
