# frozen_string_literal: true

require 'spec_helper'
require 'runar/sdk'
require 'json'

# F-0162 (CL-BUG-019 / sdk-b-003 / crypto-070): a constructor or method arg
# for a numeric (bigint / int / RabinSig / RabinPubKey) or boolean param must
# be a native Integer / true / false. encode_arg dispatched on the runtime value
# and treated every String as hex, so the decimal String "800001" for a
# deadline baked the push 03 80 00 01 (65664) instead of 03 01 35 0c (800001),
# a decimal Rabin modulus String became raw bytes, and nil became an empty push.
#
# Proves: RunarContract.new refuses a String / nil / Float / Symbol / Hash for
# those params (scalar and FixedArray leaf) with InvalidConstructorArgError
# naming the param; call refuses a String / nil numeric method arg; native
# Integer / true still encode as before (800001 -> 0301350c); from_utxo still
# restores.
# Does NOT prove: ByteString-family method-arg hex validation (out of scope),
# bool/int cross-typing (byte-identical, left alone), on-chain execution.
RSpec.describe Runar::SDK::RunarContract, 'F-0162: typed numeric / boolean args' do
  pk = "02#{'11' * 32}"

  def f0162_artifact(type = 'bigint', method_type = 'bigint')
    Runar::SDK::RunarArtifact.from_json(JSON.generate(
      version: '1.0', compilerVersion: '0.1.0', contractName: 'Price',
      abi: { constructor: { params: [{ name: 'deadline', type: type }, { name: 'owner', type: 'PubKey' }] },
             methods: [{ name: 'unlock', params: [{ name: 'x', type: method_type }], isPublic: true }] },
      script: '00006d7551', asm: '', stateFields: [],
      constructorSlots: [{ paramIndex: 0, byteOffset: 0 }, { paramIndex: 1, byteOffset: 1 }]
    ))
  end

  it 'the item assertion: "800001" never bakes 03 80 00 01' do
    begin
      script = described_class.new(f0162_artifact, ['800001', pk]).get_locking_script
    rescue Runar::SDK::InvalidConstructorArgError => e
      expect(e.message).to include("constructor arg 'deadline' (bigint) of Price must be an integer")
      next
    end
    expect(script).not_to include('03800001')
    raise "want refusal, got #{script}"
  end

  %w[bigint RabinPubKey RabinSig].each do |type|
    ['800001', '0c3501', nil, 1.5, :x, { v: 1 }].each do |arg|
      it "refuses #{arg.inspect} for a #{type} param" do
        expect { described_class.new(f0162_artifact(type), [arg, pk]) }
          .to raise_error(Runar::SDK::InvalidConstructorArgError,
                          /constructor arg 'deadline' \(#{type}\) of Price must be an integer/)
      end
    end
  end

  ['true', '01', nil].each do |arg|
    it "refuses #{arg.inspect} for a boolean param" do
      expect { described_class.new(f0162_artifact('boolean'), [arg, pk]) }
        .to raise_error(Runar::SDK::InvalidConstructorArgError,
                        /constructor arg 'deadline' \(boolean\) of Price must be a boolean/)
    end
  end

  it 'refuses a String leaf of a FixedArray<bigint, 2>' do
    art = Runar::SDK::RunarArtifact.from_json(JSON.generate(
      version: '1.0', compilerVersion: '0.1.0', contractName: 'Fa',
      abi: { constructor: { params: [{ name: 'xs', type: 'FixedArray<bigint, 2>',
                                       fixedArray: { elementType: 'bigint', length: 2,
                                                     syntheticNames: %w[xs__0 xs__1] } }] },
             methods: [] },
      script: '00006d51', asm: '', stateFields: [],
      constructorSlots: [{ paramIndex: 0, byteOffset: 0 }]
    ))
    expect { described_class.new(art, [[1, '2']]) }
      .to raise_error(Runar::SDK::InvalidConstructorArgError,
                      /constructor arg 'xs' \(FixedArray<bigint, 2>\) of Fa must be an integer/)
    expect { described_class.new(art, [[1, 2]]) }.not_to raise_error
  end

  it 'native values encode as before' do
    tail = "21#{pk}6d7551"
    expect(described_class.new(f0162_artifact, [800_001, pk]).get_locking_script).to eq("0301350c#{tail}")
    expect(described_class.new(f0162_artifact('RabinPubKey'), [800_001, pk]).get_locking_script)
      .to eq("0301350c#{tail}")
    expect(described_class.new(f0162_artifact('boolean'), [true, pk]).get_locking_script).to eq("51#{tail}")
  end

  it 'from_utxo still restores' do
    script = described_class.new(f0162_artifact('RabinPubKey'), [800_001, pk]).get_locking_script
    r = described_class.from_utxo(f0162_artifact('RabinPubKey'),
                                  Runar::SDK::Utxo.new(txid: 'bb' * 32, output_index: 0, satoshis: 1000,
                                                       script: script))
    expect(r.get_locking_script).to eq(script)
  end

  def f0162_deployed(method_type, pk)
    signer = Runar::SDK::LocalSigner.new("#{'00' * 31}01")
    provider = Runar::SDK::MockProvider.new
    provider.add_utxo(signer.get_address,
                      Runar::SDK::Utxo.new(txid: 'aa' * 32, output_index: 0, satoshis: 100_000,
                                           script: Runar::SDK.build_p2pkh_script(signer.get_address)))
    c = described_class.new(f0162_artifact('bigint', method_type), [800_001, pk])
    c.deploy(provider, signer, Runar::SDK::DeployOptions.new(satoshis: 50_000))
    [c, provider, signer]
  end

  ['1000', nil].each do |arg|
    it "call refuses #{arg.inspect} for a bigint method arg" do
      c, p, s = f0162_deployed('bigint', pk)
      expect { c.call('unlock', [arg], p, s) }
        .to raise_error(ArgumentError, /method 'unlock' arg 'x' \(bigint\) must be an integer/)
    end
  end

  it 'call refuses a String for a boolean method arg' do
    c, p, s = f0162_deployed('boolean', pk)
    expect { c.call('unlock', ['01'], p, s) }
      .to raise_error(ArgumentError, /method 'unlock' arg 'x' \(boolean\) must be a boolean/)
  end

  it 'call accepts a native Integer method arg' do
    c, p, s = f0162_deployed('bigint', pk)
    expect { c.call('unlock', [1000], p, s) }.not_to raise_error
  end
  # F-0162 residual: a nil for a non-numeric param (here an Addr) in a merge's
  # per-input args was not auto-resolved and reached encode_arg's to_s
  # fallback as an empty push. The MergeCounter vector's `increment` ABI gets
  # one extra user param, `note: Addr`; the refusal fires while the per-input
  # args are resolved, before anything is signed.
  it 'call refuses a nil Addr in additional_contract_input_args' do
    v = JSON.parse(File.read(File.expand_path('../../../../conformance/sdk-call/stateful-merge-prepared.json',
                                              __dir__)))
    v['artifact']['abi']['methods'].find { |m| m['name'] == 'increment' }['params']
                                   .insert(1, { 'name' => 'note', 'type' => 'Addr' })
    art = Runar::SDK::RunarArtifact.from_hash(v['artifact'])
    u = lambda do |h|
      Runar::SDK::Utxo.new(txid: h['txid'], output_index: h['outputIndex'], satoshis: h['satoshis'],
                           script: h['script'])
    end
    signer = Runar::SDK::LocalSigner.new(v['privKeyHex'])
    provider = Runar::SDK::MockProvider.new
    provider.add_utxo(signer.get_address, u.call(v['fundingUtxo']))
    c = described_class.from_utxo(art, u.call(v['contractUtxo']))
    opts = Runar::SDK::CallOptions.new(additional_contract_inputs: [u.call(v['extraContractUtxo'])],
                                       additional_contract_input_args: [[nil, nil]],
                                       new_state: { 'count' => 1 })
    expect { c.call('increment', [nil, '11' * 20], provider, signer, opts) }
      .to raise_error(ArgumentError, /method 'increment' arg 'note' \(Addr\) must not be nil/)
  end
end
