# frozen_string_literal: true

require 'spec_helper'
require 'tmpdir'
require 'runar/sdk'

# F-0451: a nil preimage or allPrevouts slot in additional_contract_input_args
# is filled by the SDK, so it must reach neither the refusal of nil in
# encode_arg nor the size estimate as an empty push.
#
# Proves: explicit nil args build the transaction that inherited args build
# (that one is pinned to the other SDKs by the N-258 and F-0463 specs). Does not
# prove: acceptance of the Joiner merge by a script interpreter.
RSpec.describe 'F-0451 nil slots in additional_contract_input_args' do
  before { stub_const('Runar::SDK::LocalSigner::BSV_SDK_AVAILABLE', false) }

  let(:signer) { Runar::SDK::LocalSigner.new('3'.rjust(64, '0')) }

  merge_source = <<~TS
    import { StatefulSmartContract, assert, checkSig, hash256, extractHashPrevouts, PubKey, Sig, ByteString } from 'runar-lang';

    class Joiner extends StatefulSmartContract {
      readonly owner: PubKey;
      count: bigint;

      constructor(owner: PubKey, count: bigint) {
        super(owner, count);
        this.owner = owner;
        this.count = count;
      }

      public merge(sig: Sig, allPrevouts: ByteString) {
        assert(checkSig(sig, this.owner));
        assert(hash256(allPrevouts) === extractHashPrevouts(this.txPreimage));
        this.addOutput(1000n, this.count);
      }
    }
  TS

  def compile(src)
    compiler_lib = File.expand_path('../../../../compilers/ruby/lib', __dir__)
    $LOAD_PATH.unshift(compiler_lib) unless $LOAD_PATH.include?(compiler_lib)
    require 'runar_compiler'
    Runar::SDK::RunarArtifact.from_json(RunarCompiler.artifact_to_json(RunarCompiler.compile_from_source(src)))
  end

  def merge(art, ctor_args, method, args, **options)
    script = Runar::SDK::RunarContract.new(art, ctor_args).get_locking_script
    primary = Runar::SDK::Utxo.new(txid: 'aa' * 32, output_index: 0, satoshis: 5_000, script: script)
    extra = Runar::SDK::Utxo.new(txid: 'cc' * 32, output_index: 1, satoshis: 7_000, script: script)
    provider = Runar::SDK::MockProvider.new
    provider.add_utxo(signer.get_address, Runar::SDK::Utxo.new(
      txid: 'bb' * 32, output_index: 0, satoshis: 100_000, script: Runar::SDK.build_p2pkh_script(signer.get_address)
    ))
    provider.add_contract_utxo('primary', primary)
    provider.add_contract_utxo('extra', extra)
    sent = []
    provider.define_singleton_method(:broadcast) do |tx|
      sent << tx
      'ab' * 32
    end
    Runar::SDK::RunarContract.from_utxo(art, primary).call(
      method, args, provider, signer,
      Runar::SDK::CallOptions.new(additional_contract_inputs: [extra], **options)
    )
    sent.fetch(0)
  end

  it 'fills a nil preimage' do
    art = compile(File.expand_path('../../../../examples/ts/all-readonly-cleanstack/AllReadonlyCleanstack.runar.ts', __dir__))
    ctor = [signer.get_public_key]
    expect(merge(art, ctor, 'claim', [nil, nil], additional_contract_input_args: [[nil, nil]]))
      .to eq(merge(art, ctor, 'claim', [nil, nil]))
  end

  it 'fills a nil allPrevouts' do
    art = Dir.mktmpdir do |dir|
      path = File.join(dir, 'Joiner.runar.ts')
      File.write(path, merge_source)
      compile(path)
    end
    ctor = [signer.get_public_key, 7]
    expect(merge(art, ctor, 'merge', [nil, nil], additional_contract_input_args: [[nil, nil]]))
      .to eq(merge(art, ctor, 'merge', [nil, nil]))
  end
end
