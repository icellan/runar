# frozen_string_literal: true

require 'spec_helper'
require 'digest'
require 'json'
require 'tmpdir'
require 'runar/sdk'

# F-0448 (CL-BUG-292): two defects in calls to a method that emits two
# add_output continuations.
#   * With CallOptions.outputs the SDK tracked outputs[0] as the next contract
#     UTXO but left the tracked state at its pre-call value.
#   * Without them it built ONE continuation, which the covenant rejects.
#
# Proves: the state follows outputs[0] and the next call builds on it; without
# outputs both call and prepare_call refuse before anything is broadcast,
# new_state included, and the tracked state stays put.
# Does NOT prove: that a node accepts the transactions (Ruby ships no ScriptVM),
# that the caller's outputs match what the method emits, or anything for an
# artifact without ANF.
RSpec.describe 'F-0448 CallOptions.outputs and the tracked state' do # rubocop:disable RSpec/DescribeClass
  let(:source) do
    <<~TS
      class Splitter extends StatefulSmartContract {
        count: bigint;
        constructor(count: bigint) { super(count); this.count = count; }
        public split() {
          this.addOutput(1000n, this.count + 1n);
          this.addOutput(1000n, this.count + 100n);
        }
        public inc() { this.count = this.count + 1n; }
      }
    TS
  end
  let(:address) { '00' * 20 }
  let(:signer) { Runar::SDK::MockSigner.new(pub_key_hex: "02#{'00' * 32}", address: address) }
  let(:provider) { Runar::SDK::MockProvider.new }
  let(:contract) do
    compiler_lib = File.expand_path('../../../../compilers/ruby/lib', __dir__)
    $LOAD_PATH.unshift(compiler_lib) unless $LOAD_PATH.include?(compiler_lib)
    require 'runar_compiler'
    artifact = Dir.mktmpdir do |dir|
      path = File.join(dir, 'Splitter.runar.ts')
      File.write(path, source)
      json = RunarCompiler.artifact_to_json(RunarCompiler.compile_from_source(path))
      Runar::SDK::RunarArtifact.from_json(json)
    end
    Runar::SDK::RunarContract.new(artifact, [5])
  end

  before do
    %w[aa bb cc].each do |txid|
      provider.add_utxo(address, Runar::SDK::Utxo.new(
        txid: txid * 32, output_index: 0, satoshis: 500_000,
        script: "76a914#{address}88ac"
      ))
    end
    contract.deploy(provider, signer, Runar::SDK::DeployOptions.new(satoshis: 5000))
  end

  it 'moves the state to outputs[0], and the next call builds on it' do
    options = Runar::SDK::CallOptions.new(outputs: [
      Runar::SDK::OutputSpec.new(satoshis: 1000, state: { 'count' => 6 }),
      { satoshis: 1000, state: { 'count' => 105 } }
    ])
    contract.prepare_call('split', [], provider, signer, options)
    expect(contract.get_state['count']).to eq(5)

    contract.call('split', [], provider, signer, options)
    expect(contract.get_state['count']).to eq(6)

    contract.call('inc', [], provider, signer)
    expect(contract.get_state['count']).to eq(7)
  end

  it 'refuses two continuations without outputs, before any broadcast' do
    [nil, Runar::SDK::CallOptions.new(new_state: { 'count' => 6 })].each do |options|
      %i[call prepare_call].each do |entry|
        expect { contract.public_send(entry, 'split', [], provider, signer, options) }
          .to raise_error(/2 state continuations.*CallOptions\.outputs/)
      end
    end
    expect(provider.get_broadcasted_txs.length).to eq(1)
    expect(contract.get_state['count']).to eq(5)
  end

  # conformance/sdk-call/outputs-then-call.json, shared by all seven SDKs and
  # stamped by the TS SDK, whose MockProvider ran the scripts.
  %i[call prepare].each do |route|
    it "matches the shared vector through #{route}" do
      vector = JSON.parse(File.read(File.expand_path('../../../../conformance/sdk-call/outputs-then-call.json', __dir__)))
      utxo = lambda do |name|
        u = vector.fetch(name)
        Runar::SDK::Utxo.new(txid: u['txid'], output_index: u['outputIndex'], satoshis: u['satoshis'], script: u['script'])
      end
      key = Runar::SDK::LocalSigner.new(vector['privKeyHex'])
      chain = Runar::SDK::MockProvider.new
      sent = []
      # A node returns the real txid; MockProvider makes one up, and the second
      # call spends an output of the first.
      chain.define_singleton_method(:broadcast) do |tx|
        sent << tx
        Digest::SHA256.digest(Digest::SHA256.digest([tx].pack('H*'))).reverse.unpack1('H*')
      end
      chain.add_contract_utxo('contract', utxo.call('contractUtxo'))
      artifact = Runar::SDK::RunarArtifact.from_json(JSON.generate(vector['artifact']))
      splitter = Runar::SDK::RunarContract.from_utxo(artifact, utxo.call('contractUtxo'))
      specs = vector.fetch('outputs')
      expect(specs.length).to eq(2)
      options = Runar::SDK::CallOptions.new(
        outputs: specs.map { |o| Runar::SDK::OutputSpec.new(satoshis: o['satoshis'], state: o['state']) }
      )
      [['split', options, 6], ['inc', nil, 7]].each_with_index do |(method, opts, count), i|
        want = vector.fetch(method)
        chain.add_utxo(key.get_address, utxo.call('fundingUtxo')) if i == 1
        if route == :call
          splitter.call(method, [], chain, key, opts)
        else
          prepared = splitter.prepare_call(method, [], chain, key, opts)
          expect(prepared.tx_hex).to eq(want.fetch('preparedTxHex'))
          expect(prepared.sighash).to eq(want.fetch('sighash'))
          splitter.finalize_call(prepared, {}, chain)
        end
        expect(sent.length).to eq(i + 1)
        expect(sent.last).to eq(want.fetch('broadcastTxHex'))
        expect(splitter.get_state['count']).to eq(count)
      end
    end
  end
end
