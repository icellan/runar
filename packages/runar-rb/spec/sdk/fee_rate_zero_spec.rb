# frozen_string_literal: true

require 'spec_helper'
require 'runar/sdk'

# Fee rate 0 is a valid rate and a negative rate is refused, as in the
# TypeScript SDK (user decision 2026-12-28).
#
# Test proves: 0 gives fee 0 in the estimators, both builders and deploy; a
# negative, NaN or infinite rate is an ArgumentError from the estimators, the
# coin selection, both builders, deploy and a terminal call, with nothing
# broadcast.
# Test does not prove: that a miner accepts a transaction without a fee.
# rubocop:disable RSpec/DescribeClass
RSpec.describe 'Fee rate 0 and negative fee rates' do
  # rubocop:enable RSpec/DescribeClass
  sdk = Runar::SDK
  change = "76a914#{'ff' * 20}88ac"
  coin = sdk::Utxo.new(txid: 'ab' * 32, output_index: 0, satoshis: 100_000, script: change)
  artifact = sdk::RunarArtifact.from_hash(
    'contractName' => 'Escrow', 'script' => '51',
    'abi' => { 'constructor' => { 'params' => [] },
               'methods' => [{ 'name' => 'settle', 'params' => [], 'isPublic' => true }] }
  )

  let(:signer) { sdk::LocalSigner.new("#{'00' * 31}03") }

  define_method(:provider_at) do |rate|
    address = signer.get_address
    sdk::MockProvider.new.tap do |p|
      p.set_fee_rate(rate)
      p.add_utxo(address, sdk::Utxo.new(txid: 'ab' * 32, output_index: 0, satoshis: 100_000,
                                        script: sdk.build_p2pkh_script(address)))
    end
  end

  it 'uses rate 0' do
    expect(sdk.estimate_deploy_fee(1, 25, 0)).to eq(0)
    expect(sdk.estimate_call_fee(25, 1, 1, 0)).to eq(0)
    expect(sdk.estimate_deploy_fee(1, 25)).to eq(23)
    expect(sdk.select_utxos([coin, coin], 100_000, 25, fee_rate: 0).length).to eq(1)
    # 50_000 = 50c3000000000000 as the change value: no fee is taken.
    tx, = sdk.build_deploy_transaction('51', [coin], 50_000, '', change, fee_rate: 0)
    expect(tx.scan('50c3000000000000').length).to eq(2)
    expect(sdk.build_call_transaction(coin, '51', '51', 60_000, '', change, nil, fee_rate: 0)[2]).to eq(40_000)
  end

  it 'rounds the fee up at a rate below 1' do
    expect(sdk.estimate_deploy_fee(1, 25, 0.5)).to eql(1) # 226 bytes: 0.113 sats
    expect(sdk.estimate_deploy_fee(1, 1_000, 0.5)).to eql(1) # 1,203 bytes: 0.6015 sats
    expect(sdk.estimate_call_fee(25, 1, 1, 0.5)).to eql(1)
    expect(sdk.build_call_transaction(coin, '51', '51', 60_000, '', change, nil, fee_rate: 0.5)[2]).to eql(39_999)
  end

  [-1, -0.5, Float::NAN, Float::INFINITY].each do |rate|
    it "refuses rate #{rate}" do
      refuse = raise_error(ArgumentError, /invalid fee rate/)
      expect { sdk.estimate_deploy_fee(1, 25, rate) }.to refuse
      expect { sdk.estimate_call_fee(25, 1, 1, rate) }.to refuse
      expect { sdk.select_utxos([coin], 1, 25, fee_rate: rate) }.to refuse
      expect { sdk.build_deploy_transaction('51', [coin], 50_000, '', change, fee_rate: rate) }.to refuse
      expect { sdk.build_call_transaction(coin, '51', '51', 60_000, '', change, nil, fee_rate: rate) }.to refuse
    end
  end

  it 'deploys at the provider rate 0 and refuses a negative one' do
    provider = provider_at(0)
    sdk::RunarContract.new(artifact, []).deploy(provider, signer, sdk::DeployOptions.new(satoshis: 100_000))
    expect(provider.get_broadcasted_txs.length).to eq(1)

    provider = provider_at(-1)
    expect { sdk::RunarContract.new(artifact, []).deploy(provider, signer, sdk::DeployOptions.new(satoshis: 50_000)) }
      .to raise_error(ArgumentError, /invalid fee rate/)
    expect(provider.get_broadcasted_txs).to be_empty
  end

  it 'refuses a negative rate in a terminal call' do
    contract = sdk::RunarContract.from_utxo(
      artifact, sdk::Utxo.new(txid: 'd0' * 32, output_index: 0, satoshis: 60_000, script: '51')
    )
    opts = sdk::CallOptions.new(terminal_outputs: [sdk::TerminalOutput.new(script_hex: change, satoshis: 1)])
    expect { contract.prepare_call('settle', [], provider_at(-1), signer, opts) }
      .to raise_error(ArgumentError, /invalid fee rate/)
  end
end
