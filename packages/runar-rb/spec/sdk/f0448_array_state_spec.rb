# frozen_string_literal: true

require 'spec_helper'
require 'digest'
require 'json'
require 'runar/sdk'

# F-0448 follow-up: the tracked state of a FixedArray field. A call whose state
# the interpreter derives left the compiler's scalar names (grid__0) in the
# tracked state next to the grouped grid. The next call was computed from those,
# also when outputs, new_state or set_state had written another grouped value.
#
# Proves: after each of these the tracked locking script is output 0's (or that
# of the value set), and the next call builds on it. Ruby matches the shared
# vector conformance/sdk-call/array-outputs-then-call.json through call and
# through prepare_call + finalize_call; @bsv/sdk Spend accepts every input of it.
# Does NOT prove: anything for an artifact without ANF, or acceptance by a node.
RSpec.describe 'F-0448 tracked FixedArray state' do # rubocop:disable RSpec/DescribeClass
  let(:vector) do
    JSON.parse(File.read(File.expand_path('../../../../conformance/sdk-call/array-outputs-then-call.json', __dir__)))
  end
  let(:signer) { Runar::SDK::LocalSigner.new(vector['privKeyHex']) }
  let(:artifact) { Runar::SDK::RunarArtifact.from_json(JSON.generate(vector['artifact'])) }
  let(:contract) { Runar::SDK::RunarContract.from_utxo(artifact, utxo(vector['contractUtxo'])) }
  let(:sent) { [] }
  let(:provider) do
    log = sent
    chain = Runar::SDK::MockProvider.new
    # The real txid, as a node returns; MockProvider makes one up.
    chain.define_singleton_method(:broadcast) do |tx|
      log << tx
      Digest::SHA256.digest(Digest::SHA256.digest([tx].pack('H*'))).reverse.unpack1('H*')
    end
    chain.add_contract_utxo('contract', utxo(vector['contractUtxo']))
    chain
  end

  def utxo(json)
    Runar::SDK::Utxo.new(
      txid: json['txid'], output_index: json['outputIndex'], satoshis: json['satoshis'], script: json['script']
    )
  end

  # Makes call number i and checks the tracked state against the chain.
  def bump(index, options, grid, route = :call)
    want = vector.fetch(%w[first withOutputs after][index])
    provider.add_utxo(signer.get_address, utxo(vector['fundingUtxos'][index]))
    if route == :call
      contract.call('bump', [], provider, signer, options)
    else
      prepared = contract.prepare_call('bump', [], provider, signer, options)
      expect(prepared.tx_hex).to eq(want['preparedTxHex'])
      expect(prepared.sighash).to eq(want['sighash'])
      contract.finalize_call(prepared, {}, provider)
    end
    expect(contract.get_state['grid']).to eq(grid)
    expect(contract.get_locking_script).to eq(contract.get_utxo.script)
    expect(sent[index]).to eq(want['broadcastTxHex'])
  end

  # The script of a contract that never held another grid.
  def script_of(grid)
    other = Runar::SDK::RunarContract.new(artifact, [])
    other.set_state({ 'grid' => grid, '_spentOutpointHash' => contract.get_state['_spentOutpointHash'] })
    other.get_locking_script
  end

  %i[call prepare].product(%i[outputs new_state]).each do |route, kind|
    it "builds the call after #{kind} as the vector does, through #{route}" do
      options =
        if kind == :outputs
          Runar::SDK::CallOptions.new(outputs: vector['outputs'])
        else
          Runar::SDK::CallOptions.new(new_state: { 'grid' => [3, 2] })
        end
      bump(0, nil, [2, 2], route)
      bump(1, options, [3, 2], route)
      bump(2, nil, [4, 2], route)
    end
  end

  it 'replaces the array in set_state, whole or one element' do
    bump(0, nil, [2, 2])
    contract.set_state({ 'grid' => [7, 8] })
    expect(contract.get_locking_script).to eq(script_of([7, 8]))
    contract.set_state({ 'grid__1' => 9 })
    expect(contract.get_state['grid']).to eq([7, 9])
    expect(contract.get_locking_script).to eq(script_of([7, 9]))
    contract.set_state({ 'grid' => [2, 2] })
    bump(1, nil, [3, 2])
  end
end
