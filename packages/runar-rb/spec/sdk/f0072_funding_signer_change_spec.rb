# frozen_string_literal: true

require 'spec_helper'
require 'runar/sdk'
require 'digest'
require 'json'

# F-0072: with funding_signer set, the funding coins are looked up at the funding
# signer's address, and the caller must say where the change goes. The SDK used
# to look at the method signer's address and pay the change there. The Ruby
# MockProvider runs no scripts; the tx hash is the one that the script
# interpreters of the TS, Go, Rust and Python SDKs accept.
# rubocop:disable RSpec/DescribeClass
RSpec.describe 'F-0072 -- funding_signer coins and change' do
  # rubocop:enable RSpec/DescribeClass
  dir = File.expand_path('../../../../conformance/sdk-call', __dir__)
  guard = JSON.parse(File.read(File.join(dir, 'n426-change-address-guard.json')))
  base = JSON.parse(File.read(File.join(dir, 'stateful-merge-prepared.json')))
  # sha256 of the call built from stateful-merge-prepared.json; the same in all seven SDKs.
  call_tx_sha256 = 'db87197026cc62f302436b450d691ff520e0419d8ffb680c9c1e772f6cf9e3bf'
  no_change = /funding_signer is set without change_address/
  other = guard['otherAddress']

  utxo = lambda do |h|
    Runar::SDK::Utxo.new(txid: h['txid'], output_index: h['outputIndex'], satoshis: h['satoshis'], script: h['script'])
  end
  trivial = Runar::SDK::RunarArtifact.from_hash(
    'contractName' => 'Trivial', 'script' => '51',
    'abi' => { 'constructor' => { 'params' => [] },
               'methods' => [{ 'name' => 'spend', 'params' => [], 'isPublic' => true }] }
  )

  let(:method_signer) { Runar::SDK::LocalSigner.new(base['privKeyHex']) }
  let(:funder) { Runar::SDK::LocalSigner.new(guard['otherPrivKeyHex']) }
  let(:asked) { [] }
  let(:other_script) { Runar::SDK.build_p2pkh_script(other) }
  let(:provider) do
    p = Runar::SDK::MockProvider.new
    p.add_utxo(guard['ownAddress'], utxo.call(base['fundingUtxo']))
    p.add_utxo(other, Runar::SDK::Utxo.new(txid: 'cd' * 32, output_index: 1, satoshis: 90_000, script: other_script))
    allow(p).to receive(:get_utxos).and_wrap_original { |m, address| asked << address; m.call(address) }
    p
  end

  def options(**opts)
    Runar::SDK::CallOptions.new(funding_signer: funder, **opts)
  end

  it 'deploy spends the funder coin and refuses without change_address' do
    contract = Runar::SDK::RunarContract.new(trivial, [])
    deploy_options = ->(**o) { Runar::SDK::DeployOptions.new(satoshis: 1_000, funding_signer: funder, **o) }
    expect { contract.deploy(provider, method_signer, deploy_options.call) }.to raise_error(ArgumentError, no_change)
    expect(asked).to be_empty
    expect(provider.get_broadcasted_txs).to be_empty
    contract.deploy(provider, method_signer, deploy_options.call(change_address: other))
    expect(asked).to eq([other])
    expect(provider.get_broadcasted_txs.last).to include('cd' * 32, other_script)
  end

  it 'a stateless call does the same; terminal_outputs needs no address' do
    contract = Runar::SDK::RunarContract.from_utxo(
      trivial, Runar::SDK::Utxo.new(txid: 'c3' * 32, output_index: 0, satoshis: 1_000, script: '51')
    )
    expect { contract.prepare_call('spend', [], provider, method_signer, options) }.to raise_error(ArgumentError, no_change)
    outputs = [Runar::SDK::TerminalOutput.new(script_hex: '51', satoshis: 900)]
    contract.prepare_call('spend', [], provider, method_signer, options(terminal_outputs: outputs))
    expect(asked).to be_empty
    tx = contract.prepare_call('spend', [], provider, method_signer, options(change_address: other)).tx_hex
    expect(asked).to eq([other])
    expect(tx).to include('cd' * 32, other_script)
  end

  it 'a stateful call pays the change to change_address, in the covenant too' do
    contract = Runar::SDK::RunarContract.from_utxo(
      Runar::SDK::RunarArtifact.from_hash(base['artifact']), utxo.call(base['contractUtxo'])
    )
    call = ->(**o) { contract.call(base['method'], [nil], provider, method_signer, options(**o)) }
    expect { call.call }.to raise_error(ArgumentError, no_change)
    expect { call.call(change_pub_key: guard['otherPubKeyHex']) }.to raise_error(ArgumentError, no_change)
    expect { call.call(change_address: other, change_pub_key: base['pubKeyHex']) }
      .to raise_error(ArgumentError, /does not match the change key/)
    expect(provider.get_broadcasted_txs).to be_empty
    call.call(change_address: other)
    expect(Digest::SHA256.hexdigest([provider.get_broadcasted_txs.last].pack('H*'))).to eq(call_tx_sha256)
  end
end
