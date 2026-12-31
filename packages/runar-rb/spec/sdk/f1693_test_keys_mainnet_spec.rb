# frozen_string_literal: true

require 'spec_helper'
require 'runar/sdk'

# F-1693: the private keys of ALICE and the other test keys are public, and
# nothing stopped a mainnet deploy that one of them pays for.
RSpec.describe 'F-1693: published test keys on mainnet' do
  ordinary = '0123456789abcdef' * 4

  def deploy(key, network, change_address: nil, address_network: 'mainnet')
    signer = Runar::SDK::LocalSigner.new(key, network: address_network)
    address = signer.get_address
    provider = Runar::SDK::MockProvider.new(network: network)
    provider.add_utxo(address, Runar::SDK::Utxo.new(
                                 txid: 'ab' * 32, output_index: 0, satoshis: 100_000,
                                 script: Runar::SDK.build_p2pkh_script(address)
                               ))
    artifact = Runar::SDK::RunarArtifact.new(contract_name: 'Always', script: '51')
    options = Runar::SDK::DeployOptions.new(satoshis: 1000, change_address: change_address)
    Runar::SDK::RunarContract.new(artifact, []).deploy(provider, signer, options)
  end

  keys = Runar::TestKeys.constants.map { |c| Runar::TestKeys.const_get(c) }
                        .select { |k| k.respond_to?(:priv_key) }.map(&:priv_key)

  all_keys = [*keys, 'c3' * 32] # c3...: Go's Charlie

  it 'refuses to fund a mainnet deploy from a test key' do
    expect(keys.length).to be >= 3
    all_keys.each do |key|
      expect { deploy(key, 'mainnet') }.to raise_error(ArgumentError, /Always\.deploy: the funding address .* test key/)
      deploy(key, 'testnet')
    end
  end

  it 'deploys on mainnet with an ordinary key' do
    deploy(ordinary, 'mainnet')
  end

  it 'refuses a test key in its testnet address form too' do
    all_keys.each do |key|
      expect { deploy(key, 'mainnet', address_network: 'testnet') }
        .to raise_error(ArgumentError, /the funding address [mn].* test key/)
    end
  end

  it 'refuses to send mainnet change to a test key' do
    all_keys.each do |key|
      signer = Runar::SDK::LocalSigner.new(key)
      pub_key = signer.get_public_key
      [signer.get_address, Runar::SDK::LocalSigner.new(key, network: 'testnet').get_address,
       pub_key, Runar::SDK.build_p2pkh_script(pub_key)[6, 40].upcase].each do |form|
        expect { deploy(ordinary, 'mainnet', change_address: form) }
          .to raise_error(ArgumentError, /Always\.deploy: the change address .* test key/)
        deploy(ordinary, 'testnet', change_address: form)
      end
    end
  end

  it 'does not take an unknown network for a test network' do
    ['', 'main'].each do |network|
      expect { deploy(keys.first, network) }.to raise_error(ArgumentError, /test key/)
      deploy(ordinary, network)
    end
  end
end
