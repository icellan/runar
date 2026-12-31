# frozen_string_literal: true

require 'spec_helper'
require 'runar/sdk'
require 'json'

# F-1337: the Ruby inscription-deploy snippet in the ordinals guide runs against
# MockProvider. Proves the call shape is valid and the deploy is accepted.
RSpec.describe 'F-1337 ordinals guide Ruby snippet' do
  root = File.expand_path('../../../..', __dir__)

  it 'deploys with an inscription' do
    doc = File.read(File.join(root, 'docs/ordinals-guide.md'))
    section = doc[doc.index('**Deploy with inscription')..]
    snippet = section[/```ruby\n(.*?)```/m, 1]

    fixture = File.join(root, 'conformance/sdk-output/tests/basic-p2pkh/input.json')
    artifact = Runar::SDK::RunarArtifact.from_hash(JSON.parse(File.read(fixture))['artifact'])
    signer = Runar::SDK::LocalSigner.new('11' * 32)
    provider = Runar::SDK::MockProvider.new
    provider.add_utxo(signer.get_address, Runar::SDK::Utxo.new(
      txid: 'aa' * 32, output_index: 0, satoshis: 100_000,
      script: Runar::SDK.build_p2pkh_script(signer.get_address)
    ))

    scope = binding
    scope.local_variable_set(:pub_key_hash, '22' * 20)
    scope.local_variable_set(:png_hex_data, '89504e47')
    expect { scope.eval(snippet) }.not_to raise_error
  end
end
