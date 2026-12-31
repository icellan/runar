# frozen_string_literal: true

require 'spec_helper'
require 'runar/sdk'
require 'json'

# F-0463: nil in additional_contract_input_args. The SDK signs a Sig slot for
# each contract input and takes a nil PubKey from the signer, not from another
# param.
#
# Vector: conformance/sdk-call/merge-null-args.json, shared by all seven SDKs
# and stamped by the TS SDK, whose MockProvider ran the scripts; this spec
# captures the transaction and compares bytes.
# Does not prove: acceptance by a node, nor a nil per-input Sig in a slot the
# primary args set.
RSpec.describe Runar::SDK::RunarContract do
  vector = JSON.parse(File.read(File.expand_path('../../../../conformance/sdk-call/merge-null-args.json', __dir__)))

  let(:sent) { [] }
  let(:options) do
    Runar::SDK::CallOptions.new(additional_contract_inputs: [utxo_of(vector['extraContractUtxo'])],
                                additional_contract_input_args: [vector['extraArgs']],
                                new_state: vector['newState'])
  end
  let(:contract) do
    signer = Runar::SDK::LocalSigner.new(vector['privKeyHex'])
    provider = Runar::SDK::MockProvider.new
    provider.add_utxo(signer.get_address, utxo_of(vector['fundingUtxo']))
    provider.add_contract_utxo('primary', utxo_of(vector['contractUtxo']))
    provider.add_contract_utxo('extra', utxo_of(vector['extraContractUtxo']))
    captured = sent
    provider.define_singleton_method(:broadcast) do |tx|
      captured << tx
      'ab' * 32
    end
    artifact = Runar::SDK::RunarArtifact.from_json(JSON.generate(vector['artifact']))
    described_class.from_utxo(artifact, utxo_of(vector['contractUtxo'])).tap { |c| c.connect(provider, signer) }
  end

  def utxo_of(json)
    Runar::SDK::Utxo.new(txid: json['txid'], output_index: json['outputIndex'],
                         satoshis: json['satoshis'], script: json['script'])
  end

  it 'F-0463: call matches the shared vector' do
    contract.call(vector['method'], vector['args'], nil, nil, options)
    expect(sent).to eq([vector.fetch('broadcastTxHex')])
  end

  it 'F-0463: prepare_call + finalize_call match the shared vector' do
    prepared = contract.prepare_call(vector['method'], vector['args'], nil, nil, options)
    expect(prepared.tx_hex).to eq(vector.fetch('preparedTxHex'))
    expect(prepared.sighash).to eq(vector.fetch('sighash'))
    contract.finalize_call(prepared, { 1 => vector.fetch('signature') })
    expect(sent).to eq([vector.fetch('broadcastTxHex')])
  end
end
