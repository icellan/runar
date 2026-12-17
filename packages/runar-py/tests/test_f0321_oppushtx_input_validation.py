"""F-0321 (CL-BUG-238, AG-BUG-079): the OP_PUSH_TX preimage builder indexed
``tx['inputs'][input_index]`` with no lower bound, so ``input_index=-1``
silently built (and signed) the preimage of the LAST input. A negative
``satoshis`` died in ``struct.pack`` with a ``struct.error`` rather than a
clear refusal, and a sighash type without the FORKID bit (0x01) or above one
byte (0x141, whose appended flag byte was masked to 0x41) was accepted.

Proves: compute_op_push_tx / compute_op_push_tx_preimage and the shared
``_bip143_preimage`` (also used by LocalSigner's fallback backend and
WalletSigner) refuse each hostile argument with ValueError, and the FORKID
types the SDK really uses still build.
Does not prove: anything about code_separator_index (F-0322) or the raw-tx
parser (F-0332); nor the bsv-sdk-backed LocalSigner path, which never reaches
``_bip143_preimage``.
"""

import pytest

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


@pytest.mark.parametrize(
    "idx,sats,sighash,needle",
    [
        (-1, 1000, 0x41, "input index"),
        (-2, 1000, 0x41, "input index"),
        (0, -1, 0x41, "satoshis"),
        (0, 1000, 0x01, "sighash"),
        (0, 1000, 0x141, "sighash"),
        (0, 1000, -1, "sighash"),
    ],
)
def test_hostile_op_push_tx_arguments_are_refused(idx, sats, sighash, needle):
    for fn in (compute_op_push_tx, compute_op_push_tx_preimage):
        with pytest.raises(ValueError) as excinfo:
            fn(TX2, idx, "51", sats, -1, sighash)
        assert needle in str(excinfo.value).lower()


def test_negative_index_no_longer_aliases_last_input():
    tx = _parse_raw_tx(bytes.fromhex(TX2))
    with pytest.raises(ValueError):
        _bip143_preimage(tx, -1, b"\x51", 1000, 0x41)
    with pytest.raises(ValueError):
        _bip143_preimage(tx, 0, b"\x51", -1, 0x41)


def test_forkid_types_still_build():
    for st in (0x41, 0x42, 0x43, 0xC1, 0xC2, 0xC3):
        sig, pre = compute_op_push_tx(TX2, 1, "51", 1000, -1, st)
        assert sig.endswith(format(st, "02x"))
        assert pre
