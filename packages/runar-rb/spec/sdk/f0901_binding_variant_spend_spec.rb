# frozen_string_literal: true

require 'spec_helper'
require 'runar/sdk'
require 'json'

# F-0901: the spend of an `@bindingVariant all` method is built with nVersion 2,
# every other spend with nVersion 1.
#
# Vector: conformance/sdk-call/binding-variant-spend.json, shared by all seven
# SDKs and stamped by the TS SDK; @bsv/sdk Spend accepts every input.
#
# Proves: Ruby builds the same prepared tx and broadcast tx as TS, through call
# and through prepare_call + finalize_call. Does not prove: acceptance by a node.
RSpec.describe Runar::SDK::RunarContract do
  vector = JSON.parse(File.read(File.expand_path('../../../../conformance/sdk-call/binding-variant-spend.json', __dir__)))

  let(:signer) { Runar::SDK::LocalSigner.new(vector['privKeyHex']) }
  let(:sent)   { [] }

  def utxo_of(json)
    Runar::SDK::Utxo.new(txid: json['txid'], output_index: json['outputIndex'],
                         satoshis: json['satoshis'], script: json['script'])
  end

  it 'F-0901: the vector holds 9 cases' do
    expect(vector['cases'].length).to eq(9)
  end

  vector['cases'].each do |name, want|
    context "F-0901 #{name}" do
      let(:contract) do
        entry = vector['contracts'].fetch(want['contract'])
        utxo = utxo_of(entry['contractUtxo'])
        provider = Runar::SDK::MockProvider.new
        provider.add_contract_utxo('x', utxo)
        provider.add_utxo(signer.get_address, utxo_of(vector['fundingUtxo'])) if want['funded']
        captured = sent
        provider.define_singleton_method(:broadcast) do |tx|
          captured << tx
          'ab' * 32
        end
        described_class.from_utxo(Runar::SDK::RunarArtifact.from_json(JSON.generate(entry['artifact'])), utxo)
                       .tap { |c| c.connect(provider, signer) }
      end
      let(:options) do
        next nil unless want['terminalOutputs']

        Runar::SDK::CallOptions.new.tap do |o|
          o.terminal_outputs = want['terminalOutputs'].map { |t| { script_hex: t['scriptHex'], satoshis: t['satoshis'] } }
        end
      end

      it 'call matches the shared vector' do
        contract.call(want['method'], want['args'], nil, nil, options)
        expect(sent).to eq([want.fetch('broadcastTxHex')])
      end

      it 'prepare_call + finalize_call match the shared vector' do
        prepared = contract.prepare_call(want['method'], want['args'], nil, nil, options)
        expect(prepared.tx_hex).to eq(want.fetch('preparedTxHex'))
        _, tx = contract.finalize_call(prepared, prepared.sig_indices.to_h { |i| [i, want.fetch('signature')] })
        expect(sent).to eq([want.fetch('broadcastTxHex')])
        # The provider does not know the tx, so the SDK describes it itself.
        expect(tx.version).to eq(want.fetch('broadcastTxHex')[0, 2].to_i)
      end
    end
  end
end
