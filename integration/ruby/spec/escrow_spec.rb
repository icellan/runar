# frozen_string_literal: true

# Escrow integration test -- stateless contract with dual-signature checkSig.
#
# Escrow locks funds and allows release or refund via two methods, each
# requiring signatures from two parties (dual-sig):
#   - release(sellerSig, arbiterSig) -- seller + arbiter must both sign
#   - refund(buyerSig, arbiterSig)   -- buyer + arbiter must both sign
#
# The SDK auto-computes Sig params when nil is passed. We use the same key
# for both required roles so both auto-computed signatures match.

require 'spec_helper'

RSpec.describe 'Escrow' do # rubocop:disable RSpec/DescribeClass
  it 'compiles the Escrow contract' do
    artifact = compile_contract('examples/ts/escrow/Escrow.runar.ts')
    expect(artifact).not_to be_nil
    expect(artifact.contract_name).to eq('Escrow')
  end

  it 'deploys with three distinct pubkeys (buyer, seller, arbiter)' do
    artifact = compile_contract('examples/ts/escrow/Escrow.runar.ts')

    provider = create_provider
    buyer    = create_wallet
    seller   = create_wallet
    arbiter  = create_wallet
    wallet   = create_funded_wallet(provider)

    contract = Runar::SDK::RunarContract.new(artifact, [
      buyer[:pub_key_hex],
      seller[:pub_key_hex],
      arbiter[:pub_key_hex]
    ])

    txid, _count = contract.deploy(provider, wallet[:signer], Runar::SDK::DeployOptions.new(satoshis: 5000))
    expect(txid).to be_truthy
    expect(txid).to be_a(String)
    expect(txid.length).to eq(64)
  end

  it 'deploys with the same key as both buyer and arbiter' do
    artifact = compile_contract('examples/ts/escrow/Escrow.runar.ts')

    provider           = create_provider
    buyer_and_arbiter  = create_wallet
    seller             = create_wallet
    wallet             = create_funded_wallet(provider)

    contract = Runar::SDK::RunarContract.new(artifact, [
      buyer_and_arbiter[:pub_key_hex],
      seller[:pub_key_hex],
      buyer_and_arbiter[:pub_key_hex]
    ])

    txid, _count = contract.deploy(provider, wallet[:signer], Runar::SDK::DeployOptions.new(satoshis: 5000))
    expect(txid).to be_truthy
  end

  it 'deploys and spends via release(sellerSig, arbiterSig) with auto-computed Sigs' do
    artifact = compile_contract('examples/ts/escrow/Escrow.runar.ts')

    provider      = create_provider
    buyer         = create_wallet
    # Signer is both seller and arbiter
    signer_wallet = create_funded_wallet(provider)

    contract = Runar::SDK::RunarContract.new(artifact, [
      buyer[:pub_key_hex],
      signer_wallet[:pub_key_hex],
      signer_wallet[:pub_key_hex]
    ])

    contract.deploy(provider, signer_wallet[:signer], Runar::SDK::DeployOptions.new(satoshis: 5000))

    # release(sellerSig=nil, arbiterSig=nil) — both auto-computed from signer
    call_txid, _count = contract.call('release', [nil, nil], provider, signer_wallet[:signer])
    expect(call_txid).to be_truthy
    expect(call_txid.length).to eq(64)
  end

  it 'deploys and spends via refund(buyerSig, arbiterSig) with auto-computed Sigs' do
    artifact = compile_contract('examples/ts/escrow/Escrow.runar.ts')

    provider      = create_provider
    seller        = create_wallet
    # Signer is both buyer and arbiter
    signer_wallet = create_funded_wallet(provider)

    contract = Runar::SDK::RunarContract.new(artifact, [
      signer_wallet[:pub_key_hex],
      seller[:pub_key_hex],
      signer_wallet[:pub_key_hex]
    ])

    contract.deploy(provider, signer_wallet[:signer], Runar::SDK::DeployOptions.new(satoshis: 5000))

    # refund(buyerSig=nil, arbiterSig=nil)
    call_txid, _count = contract.call('refund', [nil, nil], provider, signer_wallet[:signer])
    expect(call_txid).to be_truthy
    expect(call_txid.length).to eq(64)
  end

  # release needs BOTH the seller and the arbiter signature. One signer produces
  # both; making it neither party left both checkSig guards failing, so the
  # second was never shown to matter. Each half gets exactly one key wrong.
  it 'rejects release with wrong signer (checkSig fails)' do
    artifact = compile_contract('examples/ts/escrow/Escrow.runar.ts')

    provider      = create_provider
    other         = create_wallet
    signer_wallet = create_funded_wallet(provider)
    mine          = signer_wallet[:pub_key_hex]
    theirs        = create_wallet[:pub_key_hex]

    # The keys are constructor arguments, so each spend deploys its own contract.
    deploy = lambda do |(first_key, arbiter_key)|
      contract = Runar::SDK::RunarContract.new(artifact, [other[:pub_key_hex], first_key, arbiter_key])
      contract.deploy(provider, signer_wallet[:signer], Runar::SDK::DeployOptions.new(satoshis: 5000))
      contract
    end

    [[theirs, mine], [mine, theirs]].each do |bad| # seller signature, then arbiter signature
      expect_only_change_rejected(provider, bad: bad, good: [mine, mine], deploy: deploy) do |_keys, contract|
        contract.call('release', [nil, nil], provider, signer_wallet[:signer])
      end
    end
  end

  # refund needs BOTH the buyer and the arbiter signature. One signer produces
  # both; making it neither party left both checkSig guards failing, so the
  # second was never shown to matter. Each half gets exactly one key wrong.
  it 'rejects refund with wrong signer (checkSig fails)' do
    artifact = compile_contract('examples/ts/escrow/Escrow.runar.ts')

    provider      = create_provider
    other         = create_wallet
    signer_wallet = create_funded_wallet(provider)
    mine          = signer_wallet[:pub_key_hex]
    theirs        = create_wallet[:pub_key_hex]

    # The keys are constructor arguments, so each spend deploys its own contract.
    deploy = lambda do |(first_key, arbiter_key)|
      contract = Runar::SDK::RunarContract.new(artifact, [first_key, other[:pub_key_hex], arbiter_key])
      contract.deploy(provider, signer_wallet[:signer], Runar::SDK::DeployOptions.new(satoshis: 5000))
      contract
    end

    [[theirs, mine], [mine, theirs]].each do |bad| # buyer signature, then arbiter signature
      expect_only_change_rejected(provider, bad: bad, good: [mine, mine], deploy: deploy) do |_keys, contract|
        contract.call('refund', [nil, nil], provider, signer_wallet[:signer])
      end
    end
  end
end
