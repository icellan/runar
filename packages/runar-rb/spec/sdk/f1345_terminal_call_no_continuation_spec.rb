# frozen_string_literal: true

require 'spec_helper'
require 'runar/sdk'
require 'json'

# F-1345 (CL-DOC-113): a terminal stateful method (ABI isTerminal: true) called
# WITHOUT terminal_outputs must not re-create the contract. Before the fix the
# SDK put the unchanged contract script and its whole value back at output 0, so
# a burn reported success and burned nothing. Now no continuation is built and
# the contract value returns to the caller as change.
#
# Vector: conformance/sdk-call/terminal-call.json, shared by all seven SDKs and
# stamped by the TS SDK, whose MockProvider ran the scripts; this spec captures
# the transaction and compares bytes.
# Does not prove: acceptance by a node.
RSpec.describe Runar::SDK::RunarContract do
  vector = JSON.parse(File.read(File.expand_path('../../../../conformance/sdk-call/terminal-call.json', __dir__)))
  base = { 'artifact' => vector['artifact'], 'lock' => vector['contractUtxo']['script'] }

  let(:signer) { Runar::SDK::LocalSigner.new(vector['privKeyHex']) }
  let(:p2pkh)  { Runar::SDK.build_p2pkh_script(signer.get_address) }
  let(:sent)   { [] }

  def setup_contract(json, lock, satoshis: 10_000, wallet: 50_000)
    utxo = Runar::SDK::Utxo.new(txid: '11' * 32, output_index: 0, satoshis: satoshis, script: lock)
    provider = Runar::SDK::MockProvider.new
    provider.add_contract_utxo('x', utxo)
    if wallet
      provider.add_utxo(signer.get_address,
                        Runar::SDK::Utxo.new(txid: '22' * 32, output_index: 1, satoshis: wallet, script: p2pkh))
    end
    captured = sent
    provider.define_singleton_method(:broadcast) do |tx|
      captured << tx
      'ab' * 32
    end
    contract = described_class.from_utxo(Runar::SDK::RunarArtifact.from_json(JSON.generate(json)), utxo)
    contract.connect(provider, signer)
    contract
  end

  { 'funded' => 50_000, 'unfunded' => nil }.each do |name, wallet|
    it "F-1345: the #{name} burn matches the shared vector and clears the tracked UTXO" do
      want = vector.fetch(name)
      prepared = setup_contract(base['artifact'], base['lock'], wallet: wallet).prepare_call('burn', [nil])
      expect(prepared.tx_hex).to eq(want.fetch('preparedTxHex'))
      expect(prepared.sighash).to eq(want.fetch('sighash'))

      contract = setup_contract(base['artifact'], base['lock'], wallet: wallet)
      contract.call('burn', [nil])
      expect(sent).to eq([want.fetch('broadcastTxHex')])
      expect(contract.get_utxo).to be_nil
    end
  end

  it 'F-1345: an unfunded burn returns the contract value as the only output' do
    contract = setup_contract(base['artifact'], base['lock'], wallet: nil)
    contract.call('burn', [nil])
    m = sent.last.match(/01(.{16})19#{p2pkh}00000000\z/)
    expect(m).not_to be_nil
    fee = 10_000 - [m[1]].pack('H*').unpack1('Q<')
    expect(fee).to be_between(1, 999)
    expect(contract.get_utxo).to be_nil
  end

  it 'F-1345: refuses when the value cannot pay the fee' do
    contract = setup_contract(base['artifact'], base['lock'], satoshis: 1, wallet: nil)
    expect { contract.call('burn', [nil]) }.to raise_error(/insufficient funds/)
    expect(sent).to be_empty
    expect(contract.get_utxo).not_to be_nil
  end

  {
    outputs: [{ 'satoshis' => 1, 'state' => { 'data' => 'aabbcc' } }],
    new_state: { 'data' => 'aabbcc' },
    satoshis: 7_000
  }.each do |name, value|
    [false, true].each do |terminal|
      it "F-1345: refuses #{name} on a terminal method (terminal_outputs: #{terminal})" do
        contract = setup_contract(base['artifact'], base['lock'])
        opts = Runar::SDK::CallOptions.new
        opts[name] = value
        opts.terminal_outputs = [{ script_hex: p2pkh, satoshis: 9_000 }] if terminal
        expect { contract.call('burn', [nil], nil, nil, opts) }
          .to raise_error(ArgumentError, /'burn' is terminal.*CallOptions\.#{name}/)
        expect(sent).to be_empty
      end
    end
  end

  it 'F-1345 control: without the flag the continuation is still built' do
    json = JSON.parse(JSON.generate(base['artifact']))
    json['abi']['methods'].find { |m| m['name'] == 'burn' }.delete('isTerminal')
    contract = setup_contract(json, base['lock'])
    spent = contract.get_utxo
    outpoint = [spent.txid].pack('H*').reverse + [spent.output_index].pack('L<')
    contract.call('burn', [nil])
    expect(sent.last).to include("#{[10_000].pack('Q<').unpack1('H*')}fd")
    # The same script, except that its last state field names the UTXO it spent.
    expect(contract.get_utxo.script).to eq(base['lock'][0...-64] + Digest::SHA256.hexdigest(outpoint))
  end
end
