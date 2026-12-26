# frozen_string_literal: true

# SLH-DSA-SHA2-128s integration spec — exercises the
# `verifySLHDSA_SHA2_128s` builtin standalone (without the ECDSA hybrid
# wrapper covered by sphincs_wallet_spec.rb).
#
# The spend leg signs with Runar::SLHDSA (the SDK's own signer) and makes the
# node execute the ~188 KB verifier.

require 'spec_helper'

SLHDSA_INLINE_SOURCE = <<~TS.freeze
  import { SmartContract, assert, verifySLHDSA_SHA2_128s } from 'runar-lang';
  import type { ByteString } from 'runar-lang';

  class SlhDsaVerify extends SmartContract {
    readonly pubKey: ByteString;
    constructor(pubKey: ByteString) { super(pubKey); this.pubKey = pubKey; }

    public verify(message: ByteString, signature: ByteString) {
      assert(verifySLHDSA_SHA2_128s(message, signature, this.pubKey));
    }
  }
TS

def compile_source_slhdsa(source, file_name)
  compile_inline_source(source, file_name)
end

RSpec.describe 'verifySLHDSA_SHA2_128s' do # rubocop:disable RSpec/DescribeClass
  it 'compiles a contract calling verifySLHDSA_SHA2_128s' do
    artifact = compile_source_slhdsa(SLHDSA_INLINE_SOURCE, 'SlhDsaVerify.runar.ts')
    expect(artifact).not_to be_nil
    expect(artifact.contract_name).to eq('SlhDsaVerify')
    expect(artifact.script.length).to be > 0
  end

  it 'produces a multi-tens-of-KB SLH-DSA verification script' do
    artifact = compile_source_slhdsa(SLHDSA_INLINE_SOURCE, 'SlhDsaVerify.runar.ts')
    script_bytes = artifact.script.length / 2
    expect(script_bytes).to be > 50_000
    expect(script_bytes).to be < 500_000
  end

  it 'deploys an SLH-DSA-locked UTXO on regtest' do
    # Deterministic SLH-DSA test public key (32 bytes hex: PK.seed[16] || PK.root[16]).
    test_pk = '00000000000000000000000000000000b253ffb61412a32b56e07eb091eef8c0'

    artifact = compile_source_slhdsa(SLHDSA_INLINE_SOURCE, 'SlhDsaVerify.runar.ts')

    provider = create_provider
    wallet   = create_funded_wallet(provider)

    contract = Runar::SDK::RunarContract.new(artifact, [test_pk])
    txid, _count = contract.deploy(
      provider, wallet[:signer],
      Runar::SDK::DeployOptions.new(satoshis: 50_000)
    )
    expect(txid).to be_truthy
    expect(txid.length).to eq(64)
  end

  it 'spends with a valid signature and rejects a tampered one' do
    params   = Runar::SLHDSA::PARAM_SETS[:sha2_128s]
    kp       = Runar::SLHDSA.keygen(params)
    msg_hex  = 'runar slh-dsa integration'.unpack1('H*')
    sig_hex  = Runar::SLHDSA.sign(params, msg_hex, kp[:sk])
    provider = create_provider
    wallet   = create_funded_wallet(provider)

    artifact = compile_source_slhdsa(SLHDSA_INLINE_SOURCE, 'SlhDsaVerify.runar.ts')
    contract = Runar::SDK::RunarContract.new(artifact, [kp[:pk]])
    contract.deploy(provider, wallet[:signer], Runar::SDK::DeployOptions.new(satoshis: 50_000))

    expect_only_change_rejected(provider, bad: flip_bit(sig_hex, 500), good: sig_hex) do |sig|
      contract.call('verify', [msg_hex, sig], provider, wallet[:signer])
    end
  end
end
