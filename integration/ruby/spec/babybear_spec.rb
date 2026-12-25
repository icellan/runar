# frozen_string_literal: true

# Baby Bear field arithmetic integration tests -- inline contracts testing
# bbFieldAdd/bbFieldInv on a real regtest node.
#
# Each test compiles a minimal stateless contract that exercises Baby Bear
# built-ins, deploys it on regtest, and spends via contract.call().

require 'spec_helper'
require 'tempfile'

# Baby Bear prime
BB_P = 2_013_265_921

# Compile an inline TypeScript source string to a RunarArtifact.
#
# Compiled with the native Ruby compiler (compile_inline_source in
# spec_helper.rb).
#
# @param source    [String] TypeScript contract source
# @param file_name [String] desired file name suffix (e.g. "MyContract.runar.ts")
# @return [Runar::SDK::RunarArtifact]
def compile_source_bb(source, file_name)
  compile_inline_source(source, file_name)
end

RSpec.describe 'Baby Bear field arithmetic' do # rubocop:disable RSpec/DescribeClass
  it 'bbFieldAdd: (3 + 7) mod p = 10' do
    source = <<~TS
      import { SmartContract, assert, bbFieldAdd } from 'runar-lang';

      class BBAddTest extends SmartContract {
        readonly expected: bigint;
        constructor(expected: bigint) { super(expected); this.expected = expected; }
        public verify(a: bigint, b: bigint) {
          assert(bbFieldAdd(a, b) === this.expected);
        }
      }
    TS

    artifact = compile_source_bb(source, 'BBAddTest.runar.ts')
    expect(artifact.contract_name).to eq('BBAddTest')

    contract = Runar::SDK::RunarContract.new(artifact, [10])

    provider = create_provider
    wallet   = create_funded_wallet(provider)

    txid, _count = contract.deploy(provider, wallet[:signer], Runar::SDK::DeployOptions.new(satoshis: 5000))
    expect(txid).to be_truthy

    call_txid, _count = contract.call('verify', [3, 7], provider, wallet[:signer])
    expect(call_txid).to be_truthy
  end

  it 'bbFieldAdd: wrap-around (p-1) + 1 = 0' do
    source = <<~TS
      import { SmartContract, assert, bbFieldAdd } from 'runar-lang';

      class BBAddWrap extends SmartContract {
        readonly expected: bigint;
        constructor(expected: bigint) { super(expected); this.expected = expected; }
        public verify(a: bigint, b: bigint) {
          assert(bbFieldAdd(a, b) === this.expected);
        }
      }
    TS

    artifact = compile_source_bb(source, 'BBAddWrap.runar.ts')

    contract = Runar::SDK::RunarContract.new(artifact, [0])

    provider = create_provider
    wallet   = create_funded_wallet(provider)

    txid, _count = contract.deploy(provider, wallet[:signer], Runar::SDK::DeployOptions.new(satoshis: 5000))
    expect(txid).to be_truthy

    call_txid, _count = contract.call('verify', [BB_P - 1, 1], provider, wallet[:signer])
    expect(call_txid).to be_truthy
  end

  it 'bbFieldInv: a * inv(a) = 1 (algebraic identity)' do
    source = <<~TS
      import { SmartContract, assert, bbFieldInv, bbFieldMul } from 'runar-lang';

      class BBInvIdentity extends SmartContract {
        constructor() { super(); }
        public verify(a: bigint) {
          const inv = bbFieldInv(a);
          assert(bbFieldMul(a, inv) === 1n);
        }
      }
    TS

    artifact = compile_source_bb(source, 'BBInvIdentity.runar.ts')
    expect(artifact.contract_name).to eq('BBInvIdentity')

    contract = Runar::SDK::RunarContract.new(artifact, [])

    provider = create_provider
    wallet   = create_funded_wallet(provider)

    txid, _count = contract.deploy(provider, wallet[:signer], Runar::SDK::DeployOptions.new(satoshis: 500_000))
    expect(txid).to be_truthy

    call_txid, _count = contract.call('verify', [42], provider, wallet[:signer])
    expect(call_txid).to be_truthy
  end

  it 'rejects wrong add result on-chain' do
    source = <<~TS
      import { SmartContract, assert, bbFieldAdd } from 'runar-lang';

      class BBAddReject extends SmartContract {
        readonly expected: bigint;
        constructor(expected: bigint) { super(expected); this.expected = expected; }
        public verify(a: bigint, b: bigint) {
          assert(bbFieldAdd(a, b) === this.expected);
        }
      }
    TS

    artifact = compile_source_bb(source, 'BBAddReject.runar.ts')

    provider = create_provider
    wallet   = create_funded_wallet(provider)

    # The expected value is a constructor argument, so each spend deploys its own contract.
    deploy = lambda do |expected|
      contract = Runar::SDK::RunarContract.new(artifact, [expected])
      contract.deploy(provider, wallet[:signer], Runar::SDK::DeployOptions.new(satoshis: 5000))
      contract
    end

    # 3+7=10, not 11
    expect_only_change_rejected(provider, bad: 11, good: 10, deploy: deploy) do |_expected, contract|
      contract.call('verify', [3, 7], provider, wallet[:signer])
    end
  end
end
