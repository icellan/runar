# frozen_string_literal: true

require 'spec_helper'
require 'runar/sdk'

# X-0043: compute_op_push_tx used to accept any in-range code_separator_index
# and trim the subscript there, whether or not that byte is an
# OP_CODESEPARATOR. A wrong but in-range index produced a preimage over a
# scriptCode the node never computes (the spend then fails at the node). The
# builder now refuses an index that is not one of the subscript's real
# OP_CODESEPARATOR offsets, found by the same opcode walk the contract uses
# (find_codesep_offsets), so a 0xab byte inside push data does not count.
#
# Proves: a non-separator opcode, and a 0xab inside push data, are refused on
# both the signing and the preimage-only path; a real separator is accepted
# and the preimage is the one over the bytes after it.
# Does not prove: anything about the callers that compute the index.
RSpec.describe 'X-0043: code_separator_index must point at a real OP_CODESEPARATOR' do
  let(:tx) do
    '01000000' \
      "01#{'11' * 32}00000000" \
      '00ffffffff' \
      '01e8030000000000000151' \
      '00000000'
  end

  it 'refuses an in-range index on a non-separator opcode' do
    # P2PKH: byte 0 is OP_DUP (0x76), byte 2 is the push length 0x14.
    p2pkh = "76a914#{'00' * 20}88ac"
    [0, 2].each do |idx|
      expect { Runar::SDK.compute_op_push_tx(tx, 0, p2pkh, 1000, idx) }
        .to raise_error(ArgumentError, /is not an OP_CODESEPARATOR/)
      expect { Runar::SDK.compute_op_push_tx_preimage(tx, 0, p2pkh, 1000, idx) }
        .to raise_error(ArgumentError, /is not an OP_CODESEPARATOR/)
    end
  end

  it 'refuses a 0xab byte inside push data' do
    # 01 ab = push one byte 0xab; byte 1 is 0xab but it is data.
    expect { Runar::SDK.compute_op_push_tx(tx, 0, '01ab51', 1000, 1) }
      .to raise_error(ArgumentError, /is not an OP_CODESEPARATOR/)
  end

  it 'accepts a real separator and signs the bytes after it' do
    # 51 ab 51: OP_1 OP_CODESEPARATOR OP_1; the scriptCode is the trailing "51".
    _sig, trimmed = Runar::SDK.compute_op_push_tx(tx, 0, '51ab51', 1000, 1)
    _sig2, want = Runar::SDK.compute_op_push_tx(tx, 0, '51', 1000)
    expect(trimmed).to eq(want)
  end
end
