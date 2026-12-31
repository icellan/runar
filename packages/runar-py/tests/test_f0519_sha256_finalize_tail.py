"""F-0519: sha256_finalize names its own limit on the remaining bytes, with the
text the other six native runtimes use."""

import pytest

from runar import sha256_finalize

IV = bytes.fromhex("6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19")


@pytest.mark.parametrize("size", [120, 128, 200])
def test_a_tail_over_119_bytes_is_refused_by_name(size):
    with pytest.raises(ValueError, match=r"remaining must be 0-119 bytes"):
        sha256_finalize(IV, b"\x00" * size, size * 8)


@pytest.mark.parametrize("size", [0, 55, 56, 119])
def test_a_tail_up_to_119_bytes_is_accepted(size):
    assert len(sha256_finalize(IV, b"\x00" * size, size * 8)) == 32
