# frozen_string_literal: true

require 'spec_helper'
require 'digest'
require 'runar/sdk'

# finalize_call's late-argument hook (port of the TS SDK's
# finalizecall-late-args.test.ts). A byte-string argument passed to
# +prepare_call+ as a same-length hex placeholder can be supplied to
# +finalize_call+ after signing: that is what a value DERIVED FROM a signature
# needs (the WOTS+ hybrid wallet signs sha256 of the ECDSA signature). The
# unlocking script is not covered by the sighash and the length is unchanged,
# so the signature and the fee computed at prepare time both still hold.
#
# Ruby has no Script VM (MockProvider validation is structural only), so the
# accepted call is checked by the exact unlocking script it broadcasts.
# Synthetic (non-compiled) artifact, as in f247_finalizecall_missing_sig_spec.rb.

# rubocop:disable RSpec/DescribeClass
RSpec.describe 'RunarContract#finalize_call late arguments' do
  # rubocop:enable RSpec/DescribeClass
  let(:data) { 'ab' * 40 }
  let(:placeholder) { '00' * 40 }

  def artifact
    Runar::SDK::RunarArtifact.from_hash(
      'version' => 'runar-v0.1.0',
      'contractName' => 'LateArg',
      'script' => '51',
      'abi' => {
        'constructor' => { 'params' => [] },
        'methods' => [{
          'name' => 'spend',
          'isPublic' => true,
          'params' => [
            { 'name' => 'data', 'type' => 'ByteString' },
            { 'name' => 'sig', 'type' => 'Sig' },
            { 'name' => 'pubKey', 'type' => 'PubKey' },
            { 'name' => 'n', 'type' => 'bigint' }
          ]
        }]
      }
    )
  end

  def setup_call
    signer = Runar::SDK::LocalSigner.new(('00' * 31) + '07')
    provider = Runar::SDK::MockProvider.new(network: 'testnet')
    provider.add_utxo(signer.get_address, Runar::SDK::Utxo.new(
                                            txid: '11' * 32, output_index: 0, satoshis: 500_000,
                                            script: Runar::SDK.build_p2pkh_script(signer.get_address)
                                          ))
    contract = Runar::SDK::RunarContract.new(artifact, [])
    contract.connect(provider, signer)
    contract.deploy(provider, signer, Runar::SDK::DeployOptions.new(satoshis: 10_000))
    prepared = contract.prepare_call('spend', [placeholder, nil, signer.get_public_key, 5])
    sig = signer.sign(prepared.tx_hex, 0, prepared.contract_utxo.script, prepared.contract_utxo.satoshis)
    [contract, provider, prepared, sig, signer]
  end

  # The unlocking script of input 0 (the contract input) of the last broadcast:
  # version(4) | input count (1-byte varint) | outpoint(36) | varint length | script.
  def broadcast_unlocking(provider)
    rest = provider.get_broadcasted_txs.last[(2 * (4 + 1 + 36))..-1]
    first = rest[0, 2].to_i(16)
    return rest[6, [rest[2, 4]].pack('H*').unpack1('v') * 2] if first == 0xfd

    rest[2, first * 2]
  end

  it 'replaces the placeholder with a same-length late value and broadcasts it' do
    contract, provider, prepared, sig, signer = setup_call
    txid, = contract.finalize_call(prepared, { 1 => sig }, late_args: { 0 => data })
    expect(txid).to match(/\A[0-9a-f]{64}\z/)
    expected = contract.build_unlocking_script('spend', [data, sig, signer.get_public_key, 5])
    expect(broadcast_unlocking(provider)).to eq(expected)
  end

  it 'without late_args, the placeholder is what is broadcast (backward compatible)' do
    contract, provider, prepared, sig, signer = setup_call
    contract.finalize_call(prepared, { 1 => sig })
    expected = contract.build_unlocking_script('spend', [placeholder, sig, signer.get_public_key, 5])
    expect(broadcast_unlocking(provider)).to eq(expected)
  end

  {
    'a different length' => [{ 0 => ('ab' * 41) }, /same byte length/],
    'a Sig slot' => [{ 1 => ('30' * 72) }, /Sig/],
    'a non-byte-string param' => [{ 3 => '05' }, /bigint/],
    'an index out of range' => [{ 9 => ('ab' * 40) }, /no argument/],
    'a negative index' => [{ -1 => '05' }, /no argument/],
    'a non-integer index' => [{ '0' => ('ab' * 40) }, /no argument/],
    'non-hex' => [{ 0 => ('zz' * 40) }, /hex/],
    'hex with a newline' => [{ 0 => (('ab' * 39) + "\nab") }, /hex/],
    'a non-String value' => [{ 0 => 5 }, /hex/]
  }.each do |what, (late, msg)|
    it "refuses #{what} before broadcasting, and the same PreparedCall can be retried" do
      contract, provider, prepared, sig, = setup_call
      before = provider.get_broadcasted_txs.length
      expect { contract.finalize_call(prepared, { 1 => sig }, late_args: late) }
        .to raise_error(ArgumentError, msg)
      expect(provider.get_broadcasted_txs.length).to eq(before)
      contract.finalize_call(prepared, { 1 => sig }, late_args: { 0 => ('ab' * 40) })
      expect(provider.get_broadcasted_txs.length).to eq(before + 1)
    end
  end
end
