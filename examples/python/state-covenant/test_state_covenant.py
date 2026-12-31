import pytest
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).parent.parent))
from conftest import load_contract

contract_mod = load_contract(str(Path(__file__).parent / "StateCovenant.runar.py"))
StateCovenant = contract_mod.StateCovenant

from runar import bb_field_mul, merkle_root_sha256, hash256, cat, sha256, ALICE, BOB

# Baby Bear field prime: p = 2^31 - 2^27 + 1 = 2013265921
BB_P = 2013265921


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def bb_field_mul_helper(a, b):
    return (a * b) % BB_P


def make_state_root(n):
    return sha256(bytes([n]))


def build_merkle_tree(leaves):
    level = list(leaves)
    layers = [level[:]]
    while len(level) > 1:
        next_level = []
        for i in range(0, len(level), 2):
            next_level.append(sha256(level[i] + level[i + 1]))
        level = next_level
        layers.append(level[:])
    return level[0], layers


def get_proof(layers, index, leaves):
    siblings = []
    idx = index
    for d in range(len(layers) - 1):
        siblings.append(layers[d][idx ^ 1])
        idx >>= 1
    return b''.join(siblings), leaves[index]


MERKLE_LEAVES = [sha256(bytes([i])) for i in range(16)]
MERKLE_ROOT, MERKLE_LAYERS = build_merkle_tree(MERKLE_LEAVES)
VERIFYING_KEY_HASH = MERKLE_ROOT
LEAF_INDEX = 3
GENESIS_STATE_ROOT = b'\x00' * 32


def build_advance_args(pre_state_root, new_block_number):
    new_state_root = make_state_root(new_block_number)
    batch_data_hash = hash256(cat(pre_state_root, new_state_root))
    proof_field_a = 1000000
    proof_field_b = 2000000
    proof_field_c = bb_field_mul_helper(proof_field_a, proof_field_b)
    proof, leaf = get_proof(MERKLE_LAYERS, LEAF_INDEX, MERKLE_LEAVES)
    return dict(
        sig=ALICE.test_sig,
        new_state_root=new_state_root,
        new_block_number=new_block_number,
        batch_data_hash=batch_data_hash,
        pre_state_root=pre_state_root,
        proof_field_a=proof_field_a,
        proof_field_b=proof_field_b,
        proof_field_c=proof_field_c,
        merkle_leaf=leaf,
        merkle_proof=proof,
        merkle_index=LEAF_INDEX,
    )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_starts_with_initial_state():
    c = StateCovenant(
        state_root=GENESIS_STATE_ROOT,
        block_number=0,
        verifying_key_hash=VERIFYING_KEY_HASH,
        owner=ALICE.pub_key,
    )
    assert c.state_root == GENESIS_STATE_ROOT
    assert c.block_number == 0


def test_advances_state_with_valid_proof():
    c = StateCovenant(
        state_root=GENESIS_STATE_ROOT,
        block_number=0,
        verifying_key_hash=VERIFYING_KEY_HASH,
        owner=ALICE.pub_key,
    )
    args = build_advance_args(GENESIS_STATE_ROOT, 1)
    c.advance_state(**args)
    assert c.state_root == args['new_state_root']
    assert c.block_number == 1


def test_chains_multiple_advances():
    c = StateCovenant(
        state_root=GENESIS_STATE_ROOT,
        block_number=0,
        verifying_key_hash=VERIFYING_KEY_HASH,
        owner=ALICE.pub_key,
    )
    pre = GENESIS_STATE_ROOT
    for block in range(1, 4):
        args = build_advance_args(pre, block)
        c.advance_state(**args)
        assert c.block_number == block
        pre = args['new_state_root']


def test_rejects_wrong_signer():
    """F-0200: the proof is valid; only the signature is by another key."""
    c = StateCovenant(
        state_root=GENESIS_STATE_ROOT,
        block_number=0,
        verifying_key_hash=VERIFYING_KEY_HASH,
        owner=ALICE.pub_key,
    )
    args = build_advance_args(GENESIS_STATE_ROOT, 1)
    args['sig'] = BOB.test_sig
    with pytest.raises(AssertionError, match="runar: assertion failed"):
        c.advance_state(**args)
    assert c.state_root == GENESIS_STATE_ROOT


def test_rejects_wrong_pre_state_root():
    c = StateCovenant(
        state_root=GENESIS_STATE_ROOT,
        block_number=0,
        verifying_key_hash=VERIFYING_KEY_HASH,
        owner=ALICE.pub_key,
    )
    args = build_advance_args(GENESIS_STATE_ROOT, 1)
    args['pre_state_root'] = 'ff' * 32
    with pytest.raises(AssertionError):
        c.advance_state(**args)


def test_rejects_mismatched_pre_state_root_with_consistent_digest():
    """Isolates the state-root equality check (F-1144).

    The older wrong-root case swaps the root but keeps the digest built for the
    original one, so the hash256 binding fails too (and the swapped value is a
    64-char str, not 32 bytes). Here the root is 32 bytes and the arguments,
    digest included, are built for it; only the stored root differs. The
    accepted control runs the SAME arguments against a covenant holding it.
    """
    mismatched = b'\xff' * 32
    args = build_advance_args(mismatched, 1)
    assert len(args['pre_state_root']) == 32

    control = StateCovenant(
        state_root=mismatched,
        block_number=0,
        verifying_key_hash=VERIFYING_KEY_HASH,
        owner=ALICE.pub_key,
    )
    control.advance_state(**args)

    c = StateCovenant(
        state_root=GENESIS_STATE_ROOT,
        block_number=0,
        verifying_key_hash=VERIFYING_KEY_HASH,
        owner=ALICE.pub_key,
    )
    with pytest.raises(AssertionError):
        c.advance_state(**args)
    assert c.state_root == GENESIS_STATE_ROOT
    assert c.block_number == 0


def test_rejects_non_increasing_block_number():
    c = StateCovenant(
        state_root=GENESIS_STATE_ROOT,
        block_number=5,
        verifying_key_hash=VERIFYING_KEY_HASH,
        owner=ALICE.pub_key,
    )
    args = build_advance_args(GENESIS_STATE_ROOT, 3)
    with pytest.raises(AssertionError):
        c.advance_state(**args)


def test_rejects_invalid_baby_bear_proof():
    c = StateCovenant(
        state_root=GENESIS_STATE_ROOT,
        block_number=0,
        verifying_key_hash=VERIFYING_KEY_HASH,
        owner=ALICE.pub_key,
    )
    args = build_advance_args(GENESIS_STATE_ROOT, 1)
    args['proof_field_c'] = 99999
    with pytest.raises(AssertionError):
        c.advance_state(**args)


def test_rejects_invalid_merkle_proof():
    c = StateCovenant(
        state_root=GENESIS_STATE_ROOT,
        block_number=0,
        verifying_key_hash=VERIFYING_KEY_HASH,
        owner=ALICE.pub_key,
    )
    args = build_advance_args(GENESIS_STATE_ROOT, 1)
    args['merkle_leaf'] = 'aa' * 32
    with pytest.raises(AssertionError):
        c.advance_state(**args)


def test_rejects_wrong_batch_data_hash():
    c = StateCovenant(
        state_root=GENESIS_STATE_ROOT,
        block_number=0,
        verifying_key_hash=VERIFYING_KEY_HASH,
        owner=ALICE.pub_key,
    )
    args = build_advance_args(GENESIS_STATE_ROOT, 1)
    args['batch_data_hash'] = 'bb' * 32
    with pytest.raises(AssertionError):
        c.advance_state(**args)


def test_compile():
    from runar import compile_check
    source_path = str(Path(__file__).parent / "StateCovenant.runar.py")
    with open(source_path) as f:
        source = f.read()
    compile_check(source, "StateCovenant.runar.py")
