# frozen_string_literal: true

# ConvergenceProof integration test -- stateless contract using EC point operations.
#
# The contract verifies that R_A - R_B = deltaO * G on secp256k1. That two OPRF
# submissions share an underlying token follows only if the surrounding protocol
# guarantees where the two points and deltaO come from; see the contract header.
#
# We verify compilation, deployment, and spending (valid + invalid deltaO).

require 'spec_helper'

def generate_convergence_test_data
  a = 12_345
  b = 6_789
  delta_o = ((a - b) % IntegrationHelpers::EC_N + IntegrationHelpers::EC_N) % IntegrationHelpers::EC_N

  ra_x, ra_y = ec_mul_gen(a)
  rb_x, rb_y = ec_mul_gen(b)

  {
    r_a: encode_point(ra_x, ra_y),
    r_b: encode_point(rb_x, rb_y),
    delta_o: delta_o,
    wrong_delta: ((a - b + 1) % IntegrationHelpers::EC_N + IntegrationHelpers::EC_N) % IntegrationHelpers::EC_N
  }
end

RSpec.describe 'ConvergenceProof' do # rubocop:disable RSpec/DescribeClass
  it 'compiles the ConvergenceProof contract' do
    artifact = compile_contract('examples/ts/convergence-proof/ConvergenceProof.runar.ts')
    expect(artifact).not_to be_nil
    expect(artifact.contract_name).to eq('ConvergenceProof')
  end

  it 'deploys with valid EC points' do
    artifact  = compile_contract('examples/ts/convergence-proof/ConvergenceProof.runar.ts')
    test_data = generate_convergence_test_data

    provider = create_provider
    wallet   = create_funded_wallet(provider)

    contract = Runar::SDK::RunarContract.new(artifact, [test_data[:r_a], test_data[:r_b], wallet[:pub_key_hex]])

    txid, _count = contract.deploy(provider, wallet[:signer], Runar::SDK::DeployOptions.new(satoshis: 5000))
    expect(txid).to be_truthy
    expect(txid.length).to eq(64)
  end

  it 'deploys and spends with valid deltaO' do
    artifact  = compile_contract('examples/ts/convergence-proof/ConvergenceProof.runar.ts')
    test_data = generate_convergence_test_data

    provider = create_provider
    wallet   = create_funded_wallet(provider)

    contract = Runar::SDK::RunarContract.new(artifact, [test_data[:r_a], test_data[:r_b], wallet[:pub_key_hex]])

    contract.deploy(provider, wallet[:signer], Runar::SDK::DeployOptions.new(satoshis: 5000))

    call_txid, _count = contract.call(
      'proveConvergence',
      [nil, test_data[:delta_o]],
      provider, wallet[:signer]
    )
    expect(call_txid).to be_truthy
    expect(call_txid.length).to eq(64)
  end

  it 'rejects invalid deltaO' do
    artifact  = compile_contract('examples/ts/convergence-proof/ConvergenceProof.runar.ts')
    test_data = generate_convergence_test_data

    provider = create_provider
    wallet   = create_funded_wallet(provider)

    contract = Runar::SDK::RunarContract.new(artifact, [test_data[:r_a], test_data[:r_b], wallet[:pub_key_hex]])

    contract.deploy(provider, wallet[:signer], Runar::SDK::DeployOptions.new(satoshis: 5000))

    expect_only_change_rejected(provider, bad: test_data[:wrong_delta], good: test_data[:delta_o]) do |delta|
      contract.call(
        'proveConvergence',
        [nil, delta],
        provider, wallet[:signer]
      )
    end
  end
end
