"""F-0322 (CL-BUG-238, AG-BUG-079): a code_separator_index below -1 was
treated as "no separator", so the UNTRIMMED subscript was signed for a value
that names no offset at all.

Proves: compute_op_push_tx and compute_op_push_tx_preimage refuse an index
below -1 (ValueError naming code_separator_index), while -1 and an in-range
index still work.
Does not prove: that the byte at an in-range index is OP_CODESEPARATOR
(0xab). That check is NOT added: existing tests in other tiers pin preimages
built at in-range offsets that are not 0xab, so it needs a user decision.
"""

import pytest

from runar.sdk.oppushtx import compute_op_push_tx, compute_op_push_tx_preimage

TX = (
    "01000000" "01" + "11" * 32 + "00000000" "00" "ffffffff"
    "01" "e803000000000000" "0151" "00000000"
)


@pytest.mark.parametrize("idx", [-2, -100])
def test_index_below_minus_one_is_refused(idx):
    for fn in (compute_op_push_tx, compute_op_push_tx_preimage):
        with pytest.raises(ValueError) as excinfo:
            fn(TX, 0, "ab51", 1000, idx)
        assert "code_separator_index" in str(excinfo.value)


def test_none_and_in_range_still_work():
    assert compute_op_push_tx_preimage(TX, 0, "ab51", 1000, -1)
    assert compute_op_push_tx_preimage(TX, 0, "ab51", 1000, 0)
