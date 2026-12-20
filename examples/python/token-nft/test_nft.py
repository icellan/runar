from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).parent.parent))
from conftest import load_contract

contract_mod = load_contract(str(Path(__file__).parent / "NFTExample.runar.py"))
SimpleNFT = contract_mod.SimpleNFT

import pytest
from runar import ALICE, BOB, CHARLIE


def test_transfer():
    c = SimpleNFT(owner=ALICE.pub_key, token_id=b'\x01' * 16, metadata=b'\x02' * 32)
    c.transfer(ALICE.test_sig, BOB.pub_key, 546)
    assert len(c._outputs) == 1


def test_burn():
    c = SimpleNFT(owner=ALICE.pub_key, token_id=b'\x01' * 16, metadata=b'\x02' * 32)
    c.burn(ALICE.test_sig)
    assert len(c._outputs) == 0


def test_transfer_chain():
    """Transfer succeeds for different recipients; each creates one output."""
    # First transfer: ALICE -> BOB
    c = SimpleNFT(owner=ALICE.pub_key, token_id=b'\x01' * 16, metadata=b'\x02' * 32)
    c.transfer(ALICE.test_sig, BOB.pub_key, 546)
    assert len(c._outputs) == 1
    assert c._outputs[0]['values'][0] == BOB.pub_key
    # Second transfer: BOB -> CHARLIE
    c2 = SimpleNFT(owner=BOB.pub_key, token_id=b'\x01' * 16, metadata=b'\x02' * 32)
    c2.transfer(BOB.test_sig, CHARLIE.pub_key, 546)
    assert len(c2._outputs) == 1
    assert c2._outputs[0]['values'][0] == CHARLIE.pub_key


def test_transfer_successor_is_built_from_the_produced_output():
    """F-1160: the successor is rebuilt from what the transfer produced, not
    from independently typed literals. Its owner comes from the continuation
    output; token_id and metadata are the readonly fields the original carries
    (the output records only the mutable owner). It must authorize the NEW
    owner's next call and refuse the old owner's."""
    first = SimpleNFT(owner=ALICE.pub_key, token_id=b'\x01' * 16, metadata=b'\x02' * 32)
    first.transfer(ALICE.test_sig, BOB.pub_key, 546)
    assert len(first._outputs) == 1
    new_owner = first._outputs[0]['values'][0]
    assert new_owner == BOB.pub_key

    def successor():
        return SimpleNFT(owner=new_owner, token_id=first.token_id, metadata=first.metadata)

    assert successor().token_id == b'\x01' * 16
    assert successor().metadata == b'\x02' * 32

    with pytest.raises(AssertionError):
        successor().transfer(ALICE.test_sig, ALICE.pub_key, 546)

    second = successor()
    second.transfer(BOB.test_sig, CHARLIE.pub_key, 546)
    assert len(second._outputs) == 1
    assert second._outputs[0]['values'][0] == CHARLIE.pub_key
    assert second.token_id == b'\x01' * 16
    assert second.metadata == b'\x02' * 32


def test_compile():
    from pathlib import Path
    from runar import compile_check
    source_path = str(Path(__file__).parent / "NFTExample.runar.py")
    with open(source_path) as f:
        source = f.read()
    compile_check(source, "NFTExample.runar.py")
