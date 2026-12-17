# frozen_string_literal: true

require 'spec_helper'
require 'runar/sdk'

# F-0322 (CL-BUG-238, AG-BUG-079): a code_separator_index below -1 was treated
# as "no separator" (get_subscript returns the full script for any negative
# index), so the UNTRIMMED subscript was signed for a value that names no
# offset at all.
#
# Proves: compute_op_push_tx / compute_op_push_tx_preimage refuse an index below
# -1 with ArgumentError naming code_separator_index; -1, nil and an in-range
# index still work. get_subscript itself is unchanged (public helper with its
# own specs).
# Does not prove: that the byte at an in-range index is OP_CODESEPARATOR (0xab).
# That check is NOT added: other tiers' existing tests pin preimages built at
# in-range offsets that are not 0xab, so it needs a user decision.
RSpec.describe 'F-0322: out-of-domain code_separator_index is refused' do
  tx = '01000000' \
       '01' + ('11' * 32) + '00000000' + '00' + 'ffffffff' \
       '01' + 'e803000000000000' + '0151' + '00000000'

  [-2, -100].each do |idx|
    it "refuses #{idx}" do
      expect { Runar::SDK.compute_op_push_tx(tx, 0, 'ab51', 1000, idx) }
        .to raise_error(ArgumentError, /code_separator_index/)
      expect { Runar::SDK.compute_op_push_tx_preimage(tx, 0, 'ab51', 1000, idx) }
        .to raise_error(ArgumentError, /code_separator_index/)
    end
  end

  it 'still accepts -1, nil and an in-range index' do
    [-1, nil, 0].each do |idx|
      expect(Runar::SDK.compute_op_push_tx_preimage(tx, 0, 'ab51', 1000, idx)).not_to be_empty
    end
  end
end
