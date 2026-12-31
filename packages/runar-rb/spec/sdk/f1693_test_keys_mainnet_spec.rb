# frozen_string_literal: true

require 'spec_helper'
require 'runar/sdk'

# F-1693: the private keys of ALICE and the other test keys are public, and
# nothing stopped a mainnet deploy that one of them pays for.
RSpec.describe 'F-1693: published test keys on mainnet' do
  def deploy(key, network)
    signer = Runar::SDK::LocalSigner.new(key)
    address = signer.get_address
    provider = Runar::SDK::MockProvider.new(network: network)
    provider.add_utxo(address, Runar::SDK::Utxo.new(
                                 txid: 'ab' * 32, output_index: 0, satoshis: 100_000,
                                 script: Runar::SDK.build_p2pkh_script(address)
                               ))
    artifact = Runar::SDK::RunarArtifact.new(contract_name: 'Always', script: '51')
    Runar::SDK::RunarContract.new(artifact, []).deploy(provider, signer, Runar::SDK::DeployOptions.new(satoshis: 1000))
  end

  keys = Runar::TestKeys.constants.map { |c| Runar::TestKeys.const_get(c) }
                        .select { |k| k.respond_to?(:priv_key) }.map(&:priv_key)

  it 'refuses to fund a mainnet deploy from a test key' do
    expect(keys.length).to be >= 3
    [*keys, 'c3' * 32].each do |key| # c3...: Go's Charlie
      expect { deploy(key, 'mainnet') }.to raise_error(ArgumentError, /Always\.deploy: the funding address .* test key/)
      deploy(key, 'testnet')
    end
  end

  it 'deploys on mainnet with an ordinary key' do
    deploy('0123456789abcdef' * 4, 'mainnet')
  end
end
