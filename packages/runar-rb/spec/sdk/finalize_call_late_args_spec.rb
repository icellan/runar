# frozen_string_literal: true

require 'spec_helper'
require 'digest'
require 'tmpdir'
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

# Stateful: finalize assembles the unlocking script on a different path
# (assemble_primary_unlock's stateful branch: code part, args, change, OP_PUSH_TX
# preimage, method selector), so the late value must reach it there too. Mirrors
# the TS describe block "finalizeCall late arguments on a stateful call", with a
# REAL artifact compiled from the same TS source by the in-repo Ruby compiler.
#
# LIMITATION: Ruby ships no Script VM and MockProvider validation is
# structural, so nothing here can REJECT the zero placeholder the way the
# Go / Python / TS MockProviders do by executing sha256(data) == commit (the
# Rust one cannot run a stateful covenant either: bsv-sdk refuses OP_2MUL).
# The "without the late value" case therefore proves only that the placeholder
# is what gets broadcast; the "with" case proves the late value sits in the
# exact argument slot of the stateful unlocking script and the state advances.
# rubocop:disable RSpec/DescribeClass
RSpec.describe 'RunarContract#finalize_call late arguments on a stateful call' do
  # rubocop:enable RSpec/DescribeClass
  late_state_src = <<~TS
    import { StatefulSmartContract, assert, checkSig, sha256 } from 'runar-lang';
    import type { ByteString, PubKey, Sig, Sha256 } from 'runar-lang';

    class LateState extends StatefulSmartContract {
      readonly commit: Sha256;
      readonly owner: PubKey;
      count: bigint;
      constructor(commit: Sha256, owner: PubKey, count: bigint) {
        super(commit, owner, count);
        this.commit = commit;
        this.owner = owner;
        this.count = count;
      }
      public bump(data: ByteString, sig: Sig): void {
        assert(sha256(data) == this.commit);
        assert(checkSig(sig, this.owner));
        this.count = this.count + 1n;
      }
    }
  TS

  let(:data) { 'ab' * 40 }
  let(:placeholder) { '00' * 40 }
  let(:key) { ('00' * 31) + '07' }

  define_method(:artifact) do
    @artifact ||= Dir.mktmpdir do |dir|
      compiler_lib = File.expand_path('../../../../compilers/ruby/lib', __dir__)
      $LOAD_PATH.unshift(compiler_lib) unless $LOAD_PATH.include?(compiler_lib)
      require 'runar_compiler'
      path = File.join(dir, 'LateState.runar.ts')
      File.write(path, late_state_src)
      Runar::SDK::RunarArtifact.from_json(RunarCompiler.artifact_to_json(RunarCompiler.compile_from_source(path)))
    end
  end

  # Deploys LateState(count 0), prepares bump with a zero placeholder for data,
  # and signs input 0 by ECDSA-signing prepared.sighash (hash256 of the
  # ALL|FORKID preimage over the OP_CODESEPARATOR-trimmed subscript), the
  # documented external-signer path.
  def setup_call
    require 'runar/ecdsa'
    signer = Runar::SDK::LocalSigner.new(key)
    provider = Runar::SDK::MockProvider.new(network: 'testnet')
    p2pkh = Runar::SDK.build_p2pkh_script(signer.get_address)
    provider.add_utxo(signer.get_address,
                      Runar::SDK::Utxo.new(txid: '33' * 32, output_index: 0, satoshis: 500_000, script: p2pkh))
    commit = Digest::SHA256.hexdigest([data].pack('H*'))
    contract = Runar::SDK::RunarContract.new(artifact, [commit, signer.get_public_key, 0])
    contract.connect(provider, signer)
    contract.deploy(provider, signer, Runar::SDK::DeployOptions.new(satoshis: 10_000))
    prepared = contract.prepare_call('bump', [placeholder, nil])
    expect(prepared.sig_indices).to eq([1])
    der = Runar::ECDSA.ecdsa_sign(key.to_i(16), [prepared.sighash].pack('H*'))
    sig = "#{der.unpack1('H*')}41" # ALL | FORKID
    [contract, provider, prepared, sig]
  end

  # The unlocking script of input 0 (the contract input) of the last broadcast:
  # version(4) | input count (1-byte varint) | outpoint(36) | varint length | script.
  def broadcast_unlocking(provider)
    rest = provider.get_broadcasted_txs.last[(2 * (4 + 1 + 36))..-1]
    first = rest[0, 2].to_i(16)
    return rest[6, [rest[2, 4]].pack('H*').unpack1('v') * 2] if first == 0xfd

    rest[2, first * 2]
  end

  def push(hex)
    Runar::SDK::State.encode_push_data(hex)
  end

  # The stateful unlocking script is <code part?> <user args> <change> <preimage>
  # <selector>; the user args are data then sig, immediately followed by the
  # change push and then the preimage push.
  def expect_arg_slot(unlocking, prepared, data_hex, sig)
    args = push(data_hex) + push(sig)
    expect(unlocking.scan(args).length).to eq(1)
    expect(unlocking.index(args)).to be < unlocking.index(push(prepared.preimage))
  end

  it 'without the late value, the placeholder is what is broadcast (nothing here can reject it)' do
    contract, provider, prepared, sig = setup_call
    contract.finalize_call(prepared, { 1 => sig })
    unlocking = broadcast_unlocking(provider)
    expect_arg_slot(unlocking, prepared, placeholder, sig)
    expect(unlocking).not_to include(data)
  end

  it 'the late value reaches the stateful unlocking script at the data slot, and the state advances' do
    contract, provider, prepared, sig = setup_call
    txid, = contract.finalize_call(prepared, { 1 => sig }, late_args: { 0 => data })
    expect(txid).to match(/\A[0-9a-f]{64}\z/)
    unlocking = broadcast_unlocking(provider)
    expect_arg_slot(unlocking, prepared, data, sig)
    expect(contract.get_state['count']).to eq(1)
    # The continuation output carries the count-1 locking script.
    expect(provider.get_broadcasted_txs.last).to include(prepared.new_locking_script)
    expect(contract.get_utxo.script).to eq(prepared.new_locking_script)
  end

  it 'still refuses a length change on the stateful path' do
    contract, provider, prepared, sig = setup_call
    before = provider.get_broadcasted_txs.length
    expect { contract.finalize_call(prepared, { 1 => sig }, late_args: { 0 => (data + 'ab') }) }
      .to raise_error(ArgumentError, /same byte length/)
    expect(provider.get_broadcasted_txs.length).to eq(before)
    expect(contract.get_state['count']).to eq(0)
  end
end
