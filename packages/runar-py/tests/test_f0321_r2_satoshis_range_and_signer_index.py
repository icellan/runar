"""F-0321 round 2 (review of e68b0cfe4).

1. Satoshis range. Every tier now uses one rule: 0 <= satoshis <= 2^63 - 1,
   the int64 range Go, Rust, Java and Zig take as their satoshis type. Python
   checked only the lower bound, so a value at or above 2^64 died in
   struct.pack with struct.error, and 2^63 .. 2^64-1 built a preimage the
   typed tiers cannot express.
2. LocalSigner index. The negative-index refusal lived in _bip143_preimage,
   which the bsv-sdk backend never reaches: on that backend sign(tx, -1, ...)
   indexed tx.inputs[-1] and signed the LAST input.

Proves: compute_op_push_tx / compute_op_push_tx_preimage / _bip143_preimage
refuse 2^63, 2^64 and 2^64 + 1000 with ValueError and still accept 2^63 - 1;
LocalSigner.sign refuses a negative index before dispatching to either
backend (the bsv branch is forced on an uninitialised signer, so the test
runs without bsv-sdk installed).
Does not prove: the bsv-sdk signing path itself (bsv-sdk is not installed
here); an index >= len on the bsv backend is checked in _sign_with_bsv by
reading only.
"""

import pytest

from runar.sdk.local_signer import LocalSigner
from runar.sdk.oppushtx import (
    _bip143_preimage,
    _parse_raw_tx,
    compute_op_push_tx,
    compute_op_push_tx_preimage,
)

TX2 = (
    "01000000"
    "02"
    + "11" * 32 + "00000000" "00" "ffffffff"
    + "22" * 32 + "01000000" "00" "ffffffff"
    + "01" "e803000000000000" "0151"
    "00000000"
)


@pytest.mark.parametrize("sats", [2**63, 2**64, 2**64 + 1000])
def test_satoshis_above_int64_are_refused(sats):
    for fn in (compute_op_push_tx, compute_op_push_tx_preimage):
        with pytest.raises(ValueError, match="satoshis"):
            fn(TX2, 0, "51ab5152", sats, -1, 0x41)
    with pytest.raises(ValueError, match="satoshis"):
        _bip143_preimage(_parse_raw_tx(bytes.fromhex(TX2)), 0, b"\x51", sats, 0x41)


def test_int64_max_is_still_accepted():
    assert compute_op_push_tx_preimage(TX2, 0, "51ab5152", 2**63 - 1, -1, 0x41)


@pytest.mark.parametrize("backend", ["bsv", "fallback"])
def test_local_signer_refuses_negative_index_on_both_backends(backend):
    signer = LocalSigner.__new__(LocalSigner)
    signer._backend = backend
    with pytest.raises(ValueError, match="input index -1"):
        signer.sign(TX2, -1, "51", 1000)
