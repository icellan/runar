require 'runar'

# This is a point-relation check: both committed points are on the curve and
# their difference equals delta*G, where delta is the spend argument. Nothing
# else is checked: no signature is checked, so anyone who has delta can spend,
# and delta is public once a spend is broadcast. The contract does not check
# who made either submission, how o_A and o_B were derived, or that delta
# equals o_A - o_B.
#
# Trusted provenance assumption: the shared-token conclusion holds only if the
# surrounding protocol guarantees that the two points are the parties' own
# submissions (T_A + o_A)*G and (T_B + o_B)*G, and that delta is the
# authority's own o_A - o_B. Only then does the relation show T_A = T_B. A
# spend is not by itself evidence that an authority acted.
class ConvergenceProof < Runar::SmartContract
  prop :r_a, Point
  prop :r_b, Point

  def initialize(r_a, r_b)
    super(r_a, r_b)
    @r_a = r_a
    @r_b = r_b
  end

  runar_public delta_o: Bigint
  def prove_convergence(delta_o)
    assert ec_on_curve(@r_a)
    assert ec_on_curve(@r_b)
    diff = ec_add(@r_a, ec_negate(@r_b))
    expected = ec_mul_gen(delta_o)
    assert ec_point_x(diff) == ec_point_x(expected)
    assert ec_point_y(diff) == ec_point_y(expected)
  end
end
