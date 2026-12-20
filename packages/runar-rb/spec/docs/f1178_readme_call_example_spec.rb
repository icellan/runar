# frozen_string_literal: true

require 'spec_helper'
require 'json'
require 'runar/sdk'

# F-1178 (CL-DOC-151): README section 7a showed
#   contract.call('unlock', [signer.get_public_key])
# for a stateless P2PKH. `unlock` has two ABI params (sig, pubKey), so the SDK
# raised "method 'unlock' expects 2 args, got 1". The README now passes nil for
# the Sig placeholder.
#
# This spec lifts the `contract.call('unlock', ...)` line out of README 7a and
# runs it against a P2PKH artifact (the compiler's own output for
# examples/ruby/p2pkh, inlined). It proves that the documented call succeeds
# against MockProvider; it does not prove the Sig placeholder is replaced by a
# signature that verifies on chain (calling_spec / the integration specs cover
# that).
RSpec.describe 'README 7a call example' do # rubocop:disable RSpec/DescribeClass
  let(:readme) { File.read(File.expand_path('../../README.md', __dir__)) }

  let(:artifact) do
    Runar::SDK::RunarArtifact.from_json(JSON.generate(
      'version' => 'runar-v1.0.0-rc.1',
      'compilerVersion' => '1.0.0-rc.1-go',
      'contractName' => 'P2PKH',
      'parentClass' => 'SmartContract',
      'abi' => {
        'constructor' => { 'params' => [{ 'name' => 'pubKeyHash', 'type' => 'Addr' }] },
        'methods' => [{ 'name' => 'unlock', 'isPublic' => true,
                        'params' => [{ 'name' => 'sig', 'type' => 'Sig' },
                                     { 'name' => 'pubKey', 'type' => 'PubKey' }] }]
      },
      'script' => '76a90088ac',
      'constructorSlots' => [{ 'paramIndex' => 0, 'byteOffset' => 2 }]
    ))
  end

  it 'the documented stateless call line runs against a connected MockProvider' do
    line = readme[/^contract\.call\('unlock'.*$/]
    expect(line).not_to be_nil, "README 7a has no contract.call('unlock', ...) line"

    provider = Runar::SDK::MockProvider.new
    signer   = Runar::SDK::MockSigner.new
    provider.add_utxo(
      signer.get_address,
      Runar::SDK::Utxo.new(txid: 'a' * 64, output_index: 0, satoshis: 1_000_000,
                           script: Runar::SDK.build_p2pkh_script(signer.get_address))
    )
    contract = Runar::SDK::RunarContract.new(artifact, ['aa' * 20])
    contract.connect(provider, signer)
    contract.deploy(provider, signer, Runar::SDK::DeployOptions.new(satoshis: 5_000))

    # rubocop:disable Security/Eval
    expect { eval(line, binding) }.not_to raise_error
    # rubocop:enable Security/Eval
  end
end
