"""F-0896: the Merkle root mocks took any depth, index and proof length. The
compiler refuses a depth outside 1..64, and the script aborts on an index outside
[0, 2^depth) and on a proof that is not 32 * depth bytes (executed in
packages/runar-testing/src/__tests__/r120-merkle-index-domain.test.ts)."""

import pytest

from runar import merkle_root_hash256, merkle_root_sha256

LEAF = b"\x11" * 32


@pytest.mark.parametrize("root", [merkle_root_sha256, merkle_root_hash256])
def test_merkle_roots_refuse_what_the_script_refuses(root):
    proof = b"\x22" * 64
    assert len(root(LEAF, proof, 3, 2)) == 32  # the last leaf is in the domain
    for index in (4, -1, 1 << 40):
        with pytest.raises(ValueError, match=r"is outside \[0, 2\^2\)"):
            root(LEAF, proof, index, 2)
    for length in (32, 63, 65):
        with pytest.raises(ValueError, match=r"expected exactly 64 \(32 \* depth\)"):
            root(LEAF, b"\x22" * length, 0, 2)
    for depth in (0, -1, 65):
        with pytest.raises(ValueError, match="depth must be between 1 and 64"):
            root(LEAF, b"", 0, depth)
    assert len(root(LEAF, bytes(64 * 32), 2**63 - 1, 64)) == 32  # depth 64 is allowed
