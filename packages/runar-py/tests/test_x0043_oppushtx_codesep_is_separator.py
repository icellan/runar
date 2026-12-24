"""X-0043: compute_op_push_tx used to accept any in-range code_separator_index
and trim the subscript there, whether or not that byte is an OP_CODESEPARATOR.
A wrong but in-range index produced a preimage over a scriptCode the node
never computes (the spend then fails at the node). The builder now refuses an
index that is not one of the subscript's real OP_CODESEPARATOR offsets, found
by the same opcode walk the contract uses (_find_codesep_offsets), so a 0xab
byte inside push data does not count.

Proves: a non-separator opcode, and a 0xab inside push data, are refused on
both the signing and the preimage-only path; a real separator is accepted and
the preimage is the one over the bytes after it.
Does not prove: anything about the callers that compute the index (they are
covered by the stateful-call tests, which still pass with this check on).
"""

import pytest

from runar.sdk.oppushtx import compute_op_push_tx, compute_op_push_tx_preimage

TX = (
    "01000000"
    "01" + "11" * 32 + "00000000" + "00" + "ffffffff"
    "01" + "e803000000000000" + "0151"
    "00000000"
)


@pytest.mark.parametrize("idx", [0, 2])
def test_non_separator_index_is_refused(idx):
    # P2PKH: byte 0 is OP_DUP (0x76), byte 2 is the push length 0x14.
    p2pkh = "76a914" + "00" * 20 + "88ac"
    with pytest.raises(ValueError, match="is not an OP_CODESEPARATOR"):
        compute_op_push_tx(TX, 0, p2pkh, 1000, code_separator_index=idx)
    with pytest.raises(ValueError, match="is not an OP_CODESEPARATOR"):
        compute_op_push_tx_preimage(TX, 0, p2pkh, 1000, code_separator_index=idx)


def test_separator_byte_inside_push_data_is_refused():
    # 01 ab = push one byte 0xab; byte 1 is 0xab but it is data, not an opcode.
    with pytest.raises(ValueError, match="is not an OP_CODESEPARATOR"):
        compute_op_push_tx(TX, 0, "01ab51", 1000, code_separator_index=1)


def test_real_separator_is_accepted():
    # 51 ab 51: OP_1 OP_CODESEPARATOR OP_1; the scriptCode is the trailing "51".
    _sig, trimmed = compute_op_push_tx(TX, 0, "51ab51", 1000, code_separator_index=1)
    _sig2, want = compute_op_push_tx(TX, 0, "51", 1000)
    assert trimmed == want
