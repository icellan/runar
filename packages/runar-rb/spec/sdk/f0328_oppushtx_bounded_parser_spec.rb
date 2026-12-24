# frozen_string_literal: true

require 'spec_helper'
require 'runar/sdk'

# F-0328 (CL-BUG-361 coverage-closure E-SLICE-19+26 #5, AG-BUG-079): oppushtx.rb
# carried a second, unbounded raw-tx parser on the OP_PUSH_TX path. A truncated
# transaction, or a 0xff script-length varint far past the end, failed with
# TypeError / NoMethodError from deep inside unpack instead of the bounded
# parser's ArgumentError.
#
# Proves: compute_op_push_tx now goes through the bounded BIP143.parse_raw_tx and
# refuses both inputs with ArgumentError.
# Does not prove: trailing-byte rejection (BIP143.parse_raw_tx accepts trailing
# bytes; not changed here).
RSpec.describe 'F-0328: OP_PUSH_TX parses raw transactions with the bounded parser' do
  good = '01000000' \
         '01' + ('11' * 32) + '00000000' + '00' + 'ffffffff' \
         '01' + 'e803000000000000' + '0151' + '00000000'

  {
    'truncated before the locktime' => good[0...-8],
    'truncated inside an outpoint' => good[0, 30],
    '0xff script length of 2^64-1' => '01000000' + '01' + ('00' * 36) + 'ff' + ('ff' * 8)
  }.each do |name, hex|
    it "refuses a tx #{name} with ArgumentError" do
      expect { Runar::SDK.compute_op_push_tx(hex, 0, '51', 1000) }
        .to raise_error(ArgumentError, /too short/)
    end
  end

  it 'still builds the preimage of a well-formed tx' do
    _sig, pre = Runar::SDK.compute_op_push_tx(good, 0, '51', 1000)
    expect(pre).not_to be_empty
  end
end
