# frozen_string_literal: true

require 'json'
require 'spec_helper'
require 'runar/sdk'

# finalize_call takes an empty signature, or strict DER (BIP66) followed by one
# sighash-type byte, and refuses everything else. The verdicts are the
# cross-SDK vectors in conformance/sdk-der/finalize-vectors.json, which the
# TypeScript suite compares with @bsv/sdk Spend.
#
# Proves: the verdict on every vector; a refused signature broadcasts nothing
# and leaves the PreparedCall usable. Does not prove anything about the curve
# arithmetic, a high S or the sighash type.

# Records a broadcast without running its scripts, like a provider that does
# not validate.
class StrictDerAckProvider < Runar::SDK::MockProvider
  def sent
    @sent ||= []
  end

  def broadcast(raw_tx)
    sent << raw_tx
    format('%064x', sent.length)
  end
end

# rubocop:disable RSpec/DescribeClass
RSpec.describe 'finalize_call: strict DER signatures' do
  # rubocop:enable RSpec/DescribeClass
  vectors = JSON.parse(
    File.read(File.expand_path('../../../../conformance/sdk-der/finalize-vectors.json', __dir__))
  )['vectors']
  good = vectors[0]['sig']

  def prepare
    artifact = Runar::SDK::RunarArtifact.from_hash(
      'version' => 'runar-v0.1.0', 'contractName' => 'TwoSigs', 'script' => '51',
      'abi' => {
        'constructor' => { 'params' => [] },
        'methods' => [{ 'name' => 'spend', 'isPublic' => true, 'params' => [
          { 'name' => 'a', 'type' => 'Sig' }, { 'name' => 'b', 'type' => 'Sig' }
        ] }]
      }
    )
    signer = Runar::SDK::LocalSigner.new("#{'00' * 31}0c")
    provider = StrictDerAckProvider.new(network: 'testnet')
    provider.add_utxo(signer.get_address, Runar::SDK::Utxo.new(
                                            txid: 'ab' * 32, output_index: 0, satoshis: 500_000,
                                            script: Runar::SDK.build_p2pkh_script(signer.get_address)
                                          ))
    contract = Runar::SDK::RunarContract.new(artifact, [])
    contract.deploy(provider, signer, Runar::SDK::DeployOptions.new(satoshis: 50_000))
    prepared = contract.prepare_call('spend', [nil, nil], provider, signer)
    provider.sent.clear
    [contract, provider, prepared]
  end

  vectors.each do |v|
    it "#{v['ok'] ? 'takes' : 'refuses'} #{v['id']}" do
      contract, provider, prepared = prepare
      unless v['ok']
        expect { contract.finalize_call(prepared, { 0 => good, 1 => v['sig'] }, provider) }
          .to raise_error(ArgumentError, /signature for argument 1 .*strict DER/)
        expect(provider.sent).to be_empty
        contract.finalize_call(prepared, { 0 => good, 1 => good }, provider)
        expect(provider.sent.length).to eq(1)
        next
      end
      contract.finalize_call(prepared, { 0 => good, 1 => v['sig'] }, provider)
      expect(provider.sent.length).to eq(1)
    end
  end

  it 'takes the EMPTY_SIG marker' do
    contract, provider, prepared = prepare
    contract.finalize_call(prepared, { 0 => good, 1 => Runar::SDK::EMPTY_SIG }, provider)
    expect(provider.sent.length).to eq(1)
  end
end
