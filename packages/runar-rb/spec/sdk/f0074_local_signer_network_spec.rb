# frozen_string_literal: true

# F-0074: LocalSigner derived every address with the mainnet 0x00 P2PKH
# version byte and had no network option, so a testnet/regtest caller got a
# `1...` address and listed funding UTXOs at the wrong address.
#
# Proves (pure-Ruby fallback backend, the only one that runs here: no bsv-sdk
# gem is loadable): network: 'testnet' / 'regtest' give the 0x6f address, the
# default and 'mainnet' give the 0x00 address, an unknown network is refused,
# and both addresses build the same P2PKH script (same hash160).
# Does not prove: the bsv-sdk backend path at runtime (it shares the same
# get_address branch for non-mainnet), WIF input (hex keys only), or that the
# network matches the provider's.

require 'spec_helper'
require 'runar/sdk'

RSpec.describe 'F-0074 LocalSigner network option' do
  key_one = '0000000000000000000000000000000000000000000000000000000000000001'
  mainnet = '1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH'
  testnet = 'mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r'
  p2pkh = '76a914751e76e8199196d454941c45d1b3a323f1433bd688ac'

  it 'defaults to the mainnet address' do
    expect(Runar::SDK::LocalSigner.new(key_one).get_address).to eq(mainnet)
    expect(Runar::SDK::LocalSigner.new(key_one, network: 'mainnet').get_address).to eq(mainnet)
  end

  %w[testnet regtest].each do |net|
    it "derives the 0x6f address for #{net}" do
      expect(Runar::SDK::LocalSigner.new(key_one, network: net).get_address).to eq(testnet)
    end
  end

  it 'refuses an unknown network' do
    expect { Runar::SDK::LocalSigner.new(key_one, network: 'stn') }
      .to raise_error(ArgumentError, /network/)
  end

  it 'builds the same P2PKH script from both addresses' do
    expect(Runar::SDK.build_p2pkh_script(mainnet)).to eq(p2pkh)
    expect(Runar::SDK.build_p2pkh_script(testnet)).to eq(p2pkh)
  end
end
