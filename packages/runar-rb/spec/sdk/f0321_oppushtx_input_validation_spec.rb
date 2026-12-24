# frozen_string_literal: true

require 'spec_helper'
require 'runar/sdk'

# F-0321 (CL-BUG-238, AG-BUG-079, sdk-b-114): the OP_PUSH_TX preimage builder
# indexed tx[:inputs][input_index] with no lower bound, so input_index -1
# silently built (and signed) the LAST input's preimage -- Ruby Array
# negative indexing. LocalSigner's fallback checked only the upper bound and
# reached the same shared builder. A negative satoshis value was packed with
# 'Q<' as 2^64-1, and a sighash type without the FORKID bit (0x01) or above
# one byte (0x141, appended flag byte masked to 0x41) was accepted.
#
# Proves: compute_op_push_tx / compute_op_push_tx_preimage, the shared
# BIP143.bip143_preimage and LocalSigner#sign (both backends: the index check
# runs before dispatch) refuse each hostile argument with ArgumentError, and
# the FORKID types the SDK uses still build.
# Does not prove: anything about code_separator_index (F-0322) or the raw-tx
# parser (F-0328).
RSpec.describe 'F-0321: hostile OP_PUSH_TX arguments are refused' do
  tx2 = '01000000' \
        '02' + ('11' * 32) + '00000000' + '00' + 'ffffffff' +
        ('22' * 32) + '01000000' + '00' + 'ffffffff' +
        '01' + 'e803000000000000' + '0151' +
        '00000000'

  [
    [-1, 1000, 0x41, 'input index'],
    [-2, 1000, 0x41, 'input index'],
    [0, -1, 0x41, 'satoshis'],
    [0, 1000, 0x01, 'sighash'],
    [0, 1000, 0x141, 'sighash'],
    [0, 1000, -1, 'sighash']
  ].each do |idx, sats, sighash, needle|
    it "refuses index=#{idx} satoshis=#{sats} sighash=#{sighash}" do
      expect { Runar::SDK.compute_op_push_tx(tx2, idx, '51', sats, -1, sighash) }
        .to raise_error(ArgumentError, /#{needle}/i)
      expect { Runar::SDK.compute_op_push_tx_preimage(tx2, idx, '51', sats, -1, sighash) }
        .to raise_error(ArgumentError, /#{needle}/i)
    end
  end

  it 'refuses a negative index in the shared BIP-143 builder' do
    tx = Runar::SDK::BIP143.parse_raw_tx([tx2].pack('H*'))
    expect { Runar::SDK::BIP143.bip143_preimage(tx, -1, "\x51".b, 1000, 0x41) }
      .to raise_error(ArgumentError, /input index/)
    expect { Runar::SDK::BIP143.bip143_preimage(tx, 0, "\x51".b, -1, 0x41) }
      .to raise_error(ArgumentError, /satoshis/)
  end

  it 'refuses a negative index in LocalSigner#sign' do
    signer = Runar::SDK::LocalSigner.new('01' * 32)
    expect { signer.sign(tx2, -1, '51', 1000) }.to raise_error(ArgumentError, /input index/)
  end

  it 'still builds every FORKID type the SDK uses' do
    [0x41, 0x42, 0x43, 0xc1, 0xc2, 0xc3].each do |st|
      sig, pre = Runar::SDK.compute_op_push_tx(tx2, 1, '51', 1000, -1, st)
      expect(sig).to end_with(format('%02x', st))
      expect(pre).not_to be_empty
    end
  end
end
