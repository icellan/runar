# frozen_string_literal: true

require 'spec_helper'
require 'runar/sdk'
require 'json'

# F-0262: a method of a contract WITHOUT mutable state whose ABI carries a
# SigHashPreimage param. The SDK, not the caller, fills it, and pushes the
# method selector after it.
#
# Vector: conformance/sdk-call/preimage-param-call.json, shared by all seven
# SDKs and stamped by the TS SDK, whose MockProvider ran the scripts; this spec
# captures the transaction and compares bytes.
# Does not prove: acceptance by a node.
RSpec.describe Runar::SDK::RunarContract do
  vector = JSON.parse(File.read(File.expand_path('../../../../conformance/sdk-call/preimage-param-call.json', __dir__)))

  let(:signer) { Runar::SDK::LocalSigner.new(vector['privKeyHex']) }
  let(:sent)   { [] }

  def utxo_of(json)
    Runar::SDK::Utxo.new(txid: json['txid'], output_index: json['outputIndex'],
                         satoshis: json['satoshis'], script: json['script'])
  end

  def setup_contract(entry, funding)
    utxo = utxo_of(entry['contractUtxo'])
    provider = Runar::SDK::MockProvider.new
    provider.add_contract_utxo('x', utxo)
    provider.add_utxo(signer.get_address, utxo_of(funding)) if funding
    captured = sent
    provider.define_singleton_method(:broadcast) do |tx|
      captured << tx
      'ab' * 32
    end
    contract = described_class.from_utxo(Runar::SDK::RunarArtifact.from_json(JSON.generate(entry['artifact'])), utxo)
    contract.connect(provider, signer)
    contract
  end

  it 'F-0262: the vector holds three cases' do
    expect(vector['cases'].keys).to eq(%w[covenantSpend claim claimWith])
  end

  vector['cases'].each do |name, want|
    context "F-0262 #{name}" do
      let(:contract) do
        setup_contract(vector['contracts'].fetch(want['contract']), want['funded'] ? vector['fundingUtxo'] : nil)
      end
      let(:options) do
        next nil unless want['terminalOutputs']

        Runar::SDK::CallOptions.new.tap do |o|
          o.terminal_outputs = want['terminalOutputs'].map { |t| { script_hex: t['scriptHex'], satoshis: t['satoshis'] } }
        end
      end

      it 'call matches the shared vector and clears the tracked UTXO' do
        contract.call(want['method'], want['args'], nil, nil, options)
        expect(sent).to eq([want.fetch('broadcastTxHex')])
        expect(contract.get_utxo).to be_nil
      end

      it 'prepare_call + finalize_call match the shared vector and clear the tracked UTXO' do
        prepared = contract.prepare_call(want['method'], want['args'], nil, nil, options)
        expect(prepared.tx_hex).to eq(want.fetch('preparedTxHex'))
        # covenantSpend: `sighash` is not the digest CovenantVault checks, see
        # the vector's notes.
        expect(prepared.sighash).to eq(want.fetch('sighash')) unless name == 'covenantSpend'
        contract.finalize_call(prepared, { 0 => want.fetch('signature') })
        expect(sent).to eq([want.fetch('broadcastTxHex')])
        expect(contract.get_utxo).to be_nil
      end
    end
  end
end
