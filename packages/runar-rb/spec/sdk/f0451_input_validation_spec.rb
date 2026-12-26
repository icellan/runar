# frozen_string_literal: true

require 'spec_helper'
require 'runar/sdk'

# F-0451, Ruby side: artifact names in generated source, token discovery
# without constructor slots, and a nil argument (encoded as an empty push).
RSpec.describe 'F-0451 input validation' do
  def build(contract: 'Vault', ctor: 'owner', method: 'spend', param: '_x1', state: 'count')
    Runar::SDK::RunarArtifact.from_hash(
      'contractName' => contract,
      'abi' => {
        'constructor' => { 'params' => [{ 'name' => ctor, 'type' => 'bigint' }] },
        'methods' => [{ 'name' => method, 'params' => [{ 'name' => param, 'type' => 'bigint' }], 'isPublic' => true }]
      },
      'script' => '51',
      'stateFields' => [{ 'name' => state, 'type' => 'bigint', 'index' => 0 }]
    )
  end

  it 'takes ordinary names' do
    expect(Runar::SDK::Codegen.generate_ruby(build)).to include('VaultContract')
  end

  ["X\nend\nsystem('evil')\nclass Y", "a'); evil('", 'a b', '', "a\n", '1a', '$x'].each do |bad|
    %i[contract ctor method param state].each do |where|
      it "refuses #{bad.inspect} as a #{where} name" do
        expect { Runar::SDK::Codegen.generate_ruby(build(where => bad)) }
          .to raise_error(ArgumentError, /not an identifier/)
      end
    end
  end

  [
    # codeSepIndex 1 is baked as OP_1 over the OP_0 placeholder.
    ['codeSepIndexSlots', { 'byteOffset' => 2, 'codeSepIndex' => 1 }, '76a900ac', '76a951'],
    # The deployed code part is 8 bytes long.
    ['codePartLenSlots', { 'byteOffset' => 3 }, '76a90400000000ac', '76a90408000000']
  ].each do |field, slot, script, deployed|
    it "TokenWallet finds an instance with only #{field}" do
      artifact = Runar::SDK::RunarArtifact.from_hash(
        'contractName' => 'Token',
        'abi' => { 'constructor' => { 'params' => [] }, 'methods' => [] },
        'script' => script,
        'stateFields' => [{ 'name' => 'balance', 'type' => 'bigint', 'index' => 0 }],
        field => [slot]
      )
      found = %w[ac ad].map do |tail|
        provider = Runar::SDK::MockProvider.new
        signer = Runar::SDK::MockSigner.new
        provider.add_utxo(signer.get_address, Runar::SDK::Utxo.new(
                                                txid: 'aa' * 32, output_index: 0, satoshis: 1000,
                                                script: "#{deployed}#{tail}6a0100"
                                              ))
        Runar::SDK::TokenWallet.new(artifact, provider, signer).get_utxos.length
      end
      expect(found).to eq([1, 0])
    end
  end

  it 'encode_arg refuses nil' do
    contract = Runar::SDK::RunarContract.allocate
    expect { contract.send(:encode_arg, nil) }.to raise_error(ArgumentError, /nil has no script encoding/)
  end

  # No usable bsv-sdk gem exists, so this only shows that the check runs before
  # the backend is chosen.
  ['01 ' * 21 + '0', '0x' + '1' * 62, '1' * 63].each do |bad|
    it "LocalSigner refuses the key text #{bad.inspect} on the gem backend too" do
      stub_const('Runar::SDK::LocalSigner::BSV_SDK_AVAILABLE', true)
      expect { Runar::SDK::LocalSigner.new(bad) }.to raise_error(ArgumentError, /LocalSigner/)
    end
  end
end
