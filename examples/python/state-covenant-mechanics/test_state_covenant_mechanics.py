from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).parent.parent))
from conftest import load_contract

from runar import hash256, ALICE, BOB

contract_mod = load_contract(
    str(Path(__file__).parent / "StateCovenantMechanics.runar.py")
)
StateCovenantMechanics = contract_mod.StateCovenantMechanics


def test_advance_state_runs_natively():
    """F-0509: advance_state calls hash256 and cat, which the module must
    bind; otherwise the native call raises NameError at the batch-hash line,
    before any state is written.

    Proves: one well-formed call (strictly higher block, matching pre-state
    root, correct batch hash) updates both mutable fields. Does not prove the
    on-chain continuation (host run) or that a wrong batch hash is rejected
    on chain; the second test covers the host-side rejection."""
    old_root = b"\x11" * 32
    new_root = b"\x22" * 32
    c = StateCovenantMechanics(old_root, 5, b"\x33" * 32, ALICE.pub_key)
    c.advance_state(ALICE.test_sig, new_root, 6, hash256(old_root + new_root), old_root)
    assert c.state_root == new_root
    assert c.block_number == 6


def test_advance_state_rejects_wrong_batch_hash():
    old_root = b"\x11" * 32
    new_root = b"\x22" * 32
    c = StateCovenantMechanics(old_root, 5, b"\x33" * 32, ALICE.pub_key)
    try:
        c.advance_state(ALICE.test_sig, new_root, 6, b"\x00" * 32, old_root)
    except AssertionError:
        pass
    else:
        raise AssertionError("a wrong batch hash must be rejected")
    assert c.state_root == old_root
    assert c.block_number == 5


def test_advance_state_rejects_wrong_signer():
    """F-0200: the transition is valid; only the signature is by another key."""
    old_root = b"\x11" * 32
    new_root = b"\x22" * 32
    c = StateCovenantMechanics(old_root, 5, b"\x33" * 32, ALICE.pub_key)
    try:
        c.advance_state(BOB.test_sig, new_root, 6, hash256(old_root + new_root), old_root)
    except AssertionError:
        pass
    else:
        raise AssertionError("a signature by another key must be rejected")
    assert c.state_root == old_root
