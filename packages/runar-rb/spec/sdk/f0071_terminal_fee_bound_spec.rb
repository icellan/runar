# frozen_string_literal: true

require 'spec_helper'
require 'runar/sdk'

# F-0071: a terminal call with terminal_outputs has no change output, so every
# satoshi the outputs do not take is miner fee. The SDK refuses a fee above
# max(50_000, 10 x estimate) unless the caller sets allow_high_fee. All seven
# SDKs use the same rule; the numbers below appear in the test of each tier.
# rubocop:disable RSpec/DescribeClass
RSpec.describe 'F-0071 -- terminal_outputs fee bound' do
  # rubocop:enable RSpec/DescribeClass
  small = "76a914#{'bb' * 20}88ac"
  # One 60,000-byte output: 60,062 bytes in total, so 6,007 sats at 100 sat/KB.
  big = "6a#{'00' * 59_999}"
  coin = ->(sats) { { fee_utxo: Runar::SDK::Utxo.new(txid: 'fe' * 32, output_index: 0, satoshis: sats, script: small) } }

  artifact = {
    'contractName' => 'Escrow', 'script' => '51',
    'abi' => { 'constructor' => { 'params' => [] },
               'methods' => [{ 'name' => 'settle', 'params' => [], 'isPublic' => true }] }
  }

  [
    ['the floor', 51_000, small, 1_000, 100, {}, false],
    ['more than the floor', 51_001, small, 1_000, 100, {}, true],
    ['a fee coin at the floor', 50_000, small, 50_000, 100, coin.call(50_000), false],
    ['a fee coin above the floor', 50_000, small, 50_000, 100, coin.call(50_001), true],
    ['10 times the estimate', 60_071, big, 1, 100, {}, false],
    ['more than 10 times the estimate', 60_072, big, 1, 100, {}, true],
    ['10 times the estimate at 500 sat/KB', 300_311, big, 1, 500, {}, false],
    ['more than that at 500 sat/KB', 300_312, big, 1, 500, {}, true],
    ['the 100 sat/KB bound at rate 0', 60_071, big, 1, 0, {}, false],
    ['more than that at rate 0', 60_072, big, 1, 0, {}, true],
    ['the 100 sat/KB bound at rate 1', 60_071, big, 1, 1, {}, false],
    ['more than that at rate 1', 60_072, big, 1, 1, {}, true],
    ['any fee with allow_high_fee', 5_000_000, small, 1_000, 100, { allow_high_fee: true }, false],
    ['a dust call', 1, small, 1, 100, {}, false],
    ['a dust call with a fee coin', 1, small, 1, 100, coin.call(20), false]
  ].each do |name, contract_sats, script, payout, rate, extra, refused|
    it "#{refused ? 'refuses' : 'accepts'} #{name}" do
      signer = Runar::SDK::LocalSigner.new("#{'00' * 31}03")
      provider = Runar::SDK::MockProvider.new
      provider.set_fee_rate(rate)
      contract = Runar::SDK::RunarContract.from_utxo(
        Runar::SDK::RunarArtifact.from_hash(artifact),
        Runar::SDK::Utxo.new(txid: 'd0' * 32, output_index: 0, satoshis: contract_sats, script: '51')
      )
      opts = Runar::SDK::CallOptions.new(
        terminal_outputs: [Runar::SDK::TerminalOutput.new(script_hex: script, satoshis: payout)], **extra
      )
      if refused
        expect { contract.prepare_call('settle', [], provider, signer, opts) }.to raise_error(ArgumentError, /allow_high_fee/)
        expect { contract.call('settle', [], provider, signer, opts) }.to raise_error(ArgumentError, /allow_high_fee/)
        expect(provider.get_broadcasted_txs).to be_empty
      else
        expect(contract.prepare_call('settle', [], provider, signer, opts).tx_hex).to include(script)
      end
    end
  end
end
