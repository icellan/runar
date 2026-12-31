# frozen_string_literal: true

# F-0198: the WhatsOnChain and RPC providers returned ordinal and token outputs
# from get_utxos, and deploy and call spent them as fee inputs.
#
# Proves: over the shared vector (conformance/sdk-woc/funding-script-vectors.json)
# both providers return only the bare P2PKH outputs. The effect on deploy is
# shown by packages/runar-sdk/src/__tests__/f0198-funding-listing-scripts.test.ts.
# Does not prove: anything about an ordinal in a bare P2PKH output.

require 'spec_helper'
require 'runar/sdk'
require 'json'

RSpec.describe 'F-0198 funding listings hold bare P2PKH outputs only' do
  vectors = JSON.parse(
    File.read(File.expand_path('../../../../conformance/sdk-woc/funding-script-vectors.json', __dir__))
  )

  def rows(utxos)
    utxos.map do |u|
      { 'txid' => u.txid, 'outputIndex' => u.output_index, 'satoshis' => u.satoshis, 'script' => u.script }
    end
  end

  it 'has outputs of both kinds in the vector' do
    expect(vectors['expected'].length).to be_between(1, vectors['outputs'].length - 1)
  end

  it 'WhatsOnChainProvider#get_utxos' do
    provider = Runar::SDK::WhatsOnChainProvider.new
    allow(provider).to receive(:api_get).with("/address/#{vectors['address']}/unspent")
                                        .and_return(JSON.parse(vectors['unspentBody']))
    vectors['rawTxHex'].each do |txid, raw|
      allow(provider).to receive(:get_raw_transaction).with(txid).and_return(raw)
    end
    expect(rows(provider.get_utxos(vectors['address']))).to eq(vectors['expected'])
  end

  it 'RPCProvider#get_utxos' do
    provider = Runar::SDK::RPCProvider.regtest
    allow(provider).to receive(:rpc_call).with('listunspent', any_args).and_return(vectors['listunspent'])
    expect(rows(provider.get_utxos(vectors['address']))).to eq(vectors['expected'])
  end
end
