# frozen_string_literal: true

require 'spec_helper'
require 'runar/sdk'
require 'json'

# F-0204 / F-0250: the artifact's scriptCodeParams says which part of the
# locking script each Sig and SigHashPreimage param is checked against.
#
# Vector: conformance/sdk-call/script-code-params.json, shared by all seven SDKs
# and stamped by the TS SDK; @bsv/sdk Spend accepts every input.
#
# Proves: Ruby builds the same prepared tx, sighash and broadcast tx as TS,
# through call and through prepare_call + finalize_call; refuses with the same
# text, broadcasting nothing, when no single digest covers the params, unless
# the caller passes the signatures; still returns the old sighash for an
# artifact without the field; and behaves as before the field for a method whose
# script part depends on the branch taken. With Sigs on exclusive paths that
# cover different parts, call signs each over its own part and prepare_call
# returns the digest from before the field.
# Does not prove: acceptance by a node.
RSpec.describe Runar::SDK::RunarContract do
  vector = JSON.parse(File.read(File.expand_path('../../../../conformance/sdk-call/script-code-params.json', __dir__)))

  let(:signer) { Runar::SDK::LocalSigner.new(vector['privKeyHex']) }
  let(:sent)   { [] }

  def utxo_of(json)
    Runar::SDK::Utxo.new(txid: json['txid'], output_index: json['outputIndex'],
                         satoshis: json['satoshis'], script: json['script'])
  end

  def setup_contract(entry, funding, with_field: true)
    utxo = utxo_of(entry['contractUtxo'])
    provider = Runar::SDK::MockProvider.new
    provider.add_contract_utxo('x', utxo)
    provider.add_utxo(signer.get_address, utxo_of(funding)) if funding
    captured = sent
    provider.define_singleton_method(:broadcast) do |tx|
      captured << tx
      'ab' * 32
    end
    json = with_field ? entry['artifact'] : entry['artifact'].reject { |k, _| k == 'scriptCodeParams' }
    contract = described_class.from_utxo(Runar::SDK::RunarArtifact.from_json(JSON.generate(json)), utxo)
    contract.connect(provider, signer)
    contract
  end

  it 'F-0204: the vector holds 39 cases' do
    expect(vector['cases'].length).to eq(39)
  end

  vector['cases'].each do |name, want|
    context "F-0204 #{name}" do
      let(:entry)    { vector['contracts'].fetch(want['contract']) }
      let(:funding)  { want['funded'] ? vector['fundingUtxo'] : nil }
      let(:contract) { setup_contract(entry, funding) }
      let(:options) do
        next nil unless want['terminalOutputs']

        Runar::SDK::CallOptions.new.tap do |o|
          o.terminal_outputs = want['terminalOutputs'].map { |t| { script_hex: t['scriptHex'], satoshis: t['satoshis'] } }
        end
      end

      if want['refused']
        %i[call prepare_call].each do |via|
          it "#{via} refuses and broadcasts nothing" do
            expect { contract.public_send(via, want['method'], want['args'], nil, nil, options) }
              .to raise_error(ArgumentError) { |e| expect(e.message).to eq(want['refused']) }
            expect(sent).to be_empty
          end
        end
        next
      end

      if want['accepted']
        # call signs the whole script: right for one arm, refused by the script for the other.
        it 'call signs the whole script, as before the field' do
          contract.call(want['method'], want['args'], nil, nil, options)
          expect(sent == [want.fetch('broadcastTxHex')]).to eq(want['accepted'] == 'wholeScript')
          expect(sent.first).to include(want.dig('wholeScript', 'signature'))
        end

        it 'prepare_call returns the digest of the part after the separator, as before the field' do
          prepared = contract.prepare_call(want['method'], want['args'], nil, nil, options)
          expect(prepared.tx_hex).to eq(want.fetch('preparedTxHex'))
          expect(prepared.sighash).to eq(want.dig('afterSeparator', 'sighash'))
          right = want.dig(want['accepted'], 'signature')
          contract.finalize_call(prepared, prepared.sig_indices.to_h { |i| [i, right] })
          expect(sent).to eq([want.fetch('broadcastTxHex')])
        end
        next
      end

      it 'call matches the shared vector' do
        contract.call(want['method'], want['args'], nil, nil, options)
        expect(sent).to eq([want.fetch('broadcastTxHex')])
      end

      it 'prepare_call + finalize_call match the shared vector' do
        prepared = contract.prepare_call(want['method'], want['args'], nil, nil, options)
        expect(prepared.tx_hex).to eq(want.fetch('preparedTxHex'))
        expect(prepared.sighash).to eq(want.fetch('sighash')) unless prepared.sig_indices.empty?
        signatures = want['perSig']&.to_h { |p| [p['arg'], p['signature']] } ||
                     prepared.sig_indices.to_h { |i| [i, want.fetch('signature')] }
        expect(signatures.keys).to eq(prepared.sig_indices)
        contract.finalize_call(prepared, signatures)
        expect(sent).to eq([want.fetch('broadcastTxHex')])
      end

      if want['legacySighash']
        it 'an artifact without the field gives the sighash it gave before' do
          old = setup_contract(entry, funding, with_field: false)
          expect(old.prepare_call(want['method'], want['args'], nil, nil, options).sighash).to eq(want['legacySighash'])
        end
      end

      if name.start_with?('sigFirst')
        it 'call still works for an artifact without the field' do
          old = setup_contract(entry, funding, with_field: false)
          old.call(want['method'], want['args'], nil, nil, options)
          expect(sent).to eq([want.fetch('broadcastTxHex')])
        end
      end
    end
  end

  it 'F-0204: signatures passed by the caller need no single digest' do
    contract = setup_contract(vector['contracts'].fetch('Around'), vector['fundingUtxo'])
    sig = "30#{'00' * 71}"
    expect(contract.prepare_call('spend', [sig, sig, nil]).sig_indices).to be_empty
  end
end
