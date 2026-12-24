# frozen_string_literal: true

require 'spec_helper'
require 'runar/sdk'

# F-0321 round 2 (review of e68b0cfe4): BIP143.bip143_preimage checked only
# satoshis >= 0, and pack('Q<') wraps at 2^64: 2^64 + 1000 built the preimage
# for 1000 sat, 2^64 the one for 0 sat, and 2^64 - 1 the exact bytes the fix
# refuses for -1. Every tier now uses one rule: 0 <= satoshis <= 2^63 - 1 (the
# int64 range Go, Rust, Java and Zig take as their satoshis type).
#
# Proves: compute_op_push_tx_preimage and the shared builder refuse 2^63, 2^64,
# 2^64 + 1000 and 2^64 - 1 with ArgumentError and still accept 2^63 - 1;
# LocalSigner#sign on the bsv backend refuses index == inputs.length with
# ArgumentError instead of NoMethodError (forced on an uninitialised signer).
RSpec.describe 'F-0321 round 2: satoshis range and LocalSigner index' do
  tx2 = '01000000' \
        '02' + ('11' * 32) + '00000000' + '00' + 'ffffffff' +
        ('22' * 32) + '01000000' + '00' + 'ffffffff' +
        '01' + 'e803000000000000' + '0151' +
        '00000000'

  [2**63, 2**64, 2**64 + 1000, 2**64 - 1].each do |sats|
    it "refuses satoshis #{sats}" do
      expect { Runar::SDK.compute_op_push_tx_preimage(tx2, 0, '51ab5152', sats, -1, 0x41) }
        .to raise_error(ArgumentError, /satoshis/)
      tx = Runar::SDK::BIP143.parse_raw_tx([tx2].pack('H*'))
      expect { Runar::SDK::BIP143.bip143_preimage(tx, 0, "\x51".b, sats, 0x41) }
        .to raise_error(ArgumentError, /satoshis/)
    end
  end

  it 'still accepts 2^63 - 1' do
    expect(Runar::SDK.compute_op_push_tx_preimage(tx2, 0, '51ab5152', (2**63) - 1, -1, 0x41)).not_to be_empty
  end

  it 'refuses index == inputs.length on the bsv backend with ArgumentError',
     skip: (Runar::SDK::LocalSigner::BSV_SDK_AVAILABLE ? false : 'no bsv-sdk gem is published for Ruby; this path cannot run here') do
    signer = Runar::SDK::LocalSigner.allocate
    signer.instance_variable_set(:@backend, :bsv)
    expect { signer.sign(tx2, 2, '51', 1000) }.to raise_error(ArgumentError, /input index 2/)
  end
end
