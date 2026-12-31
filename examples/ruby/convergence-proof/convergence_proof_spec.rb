# frozen_string_literal: true

require_relative '../spec_helper'
require_relative 'ConvergenceProof.runar'

RSpec.describe ConvergenceProof do
  it 'proves convergence of two commitments' do
    # R_A = (T + o_A) * G, R_B = (T + o_B) * G
    # delta_o = o_A - o_B
    t = 42
    o_a = 100
    o_b = 60
    delta_o = o_a - o_b # 40

    r_a = ec_mul_gen(t + o_a)
    r_b = ec_mul_gen(t + o_b)

    c = ConvergenceProof.new(r_a, r_b, mock_pub_key)
    expect { c.prove_convergence(mock_sig, delta_o) }.not_to raise_error
  end

  it 'rejects a signature by another key, with the valid delta (F-0201)' do
    c = ConvergenceProof.new(ec_mul_gen(142), ec_mul_gen(79), mock_pub_key)
    expect { c.prove_convergence(Runar::TestKeys::BOB.test_sig, 63) }
      .to raise_error(RuntimeError, 'runar: assertion failed')
  end
end
