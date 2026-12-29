import pytest
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).parent.parent))
from conftest import load_contract

contract_mod = load_contract(str(Path(__file__).parent / "CrossCovenantRef.runar.py"))
CrossCovenantRef = contract_mod.CrossCovenantRef

from runar import hash256, num2bin, ALICE, BOB


# ---------------------------------------------------------------------------
# Test fixtures -- simulated referenced output
# ---------------------------------------------------------------------------

# Layout: 16 bytes prefix + 32 bytes state root + 8 bytes suffix
PREFIX = bytes([
    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x00, 0x11, 0x22,
    0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00,
])
STATE_ROOT = bytes([
    0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
    0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
    0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
    0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
])
SUFFIX = bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08])
REFERENCED_OUTPUT = PREFIX + STATE_ROOT + SUFFIX
OUTPUT_HASH = hash256(REFERENCED_OUTPUT)


# ---------------------------------------------------------------------------
# verify_and_extract
# ---------------------------------------------------------------------------

def test_verify_and_extract():
    c = CrossCovenantRef(source_script_hash=OUTPUT_HASH, owner=ALICE.pub_key)
    c.verify_and_extract(ALICE.test_sig, REFERENCED_OUTPUT, STATE_ROOT, 16)


# F-1252: each row mismatches exactly ONE of the two conditions verify_and_extract
# checks (the hash256 digest, the extracted root) and keeps the other valid. Both
# are evaluated here from the bytes, without calling the contract, so a row cannot
# pass because both were broken. Both conditions raise the same
# "runar: assertion failed", so the match pins the contract assertion (not a
# TypeError / IndexError from a malformed call) and the preconditions pin which one.
def test_verify_and_extract_tampered():
    c = CrossCovenantRef(source_script_hash=OUTPUT_HASH, owner=ALICE.pub_key)
    tampered = b"\xff" + REFERENCED_OUTPUT[1:]
    assert hash256(tampered) != OUTPUT_HASH
    assert tampered[16:48] == STATE_ROOT
    with pytest.raises(AssertionError, match="runar: assertion failed"):
        c.verify_and_extract(ALICE.test_sig, tampered, STATE_ROOT, 16)


def test_verify_and_extract_wrong_root():
    c = CrossCovenantRef(source_script_hash=OUTPUT_HASH, owner=ALICE.pub_key)
    wrong_root = b"\x00" * 32
    assert hash256(REFERENCED_OUTPUT) == OUTPUT_HASH
    assert REFERENCED_OUTPUT[16:48] != wrong_root
    with pytest.raises(AssertionError, match="runar: assertion failed"):
        c.verify_and_extract(ALICE.test_sig, REFERENCED_OUTPUT, wrong_root, 16)


# ---------------------------------------------------------------------------
# verify_and_extract_numeric
# ---------------------------------------------------------------------------

def test_verify_and_extract_numeric():
    # Build an output with a numeric value embedded at offset 16
    num_prefix = b"\x00" * 16
    num_value = num2bin(42, 4)
    num_suffix = b"\x00" * 8
    num_output = num_prefix + num_value + num_suffix
    num_hash = hash256(num_output)

    c = CrossCovenantRef(source_script_hash=num_hash, owner=ALICE.pub_key)
    c.verify_and_extract_numeric(ALICE.test_sig, num_output, 42, 16, 4)


# ---------------------------------------------------------------------------
# Compile check
# ---------------------------------------------------------------------------

def test_compile():
    from runar import compile_check
    source_path = str(Path(__file__).parent / "CrossCovenantRef.runar.py")
    with open(source_path) as f:
        source = f.read()
    compile_check(source, "CrossCovenantRef.runar.py")


def test_wrong_signer():
    """F-0201: every public value is valid; only the signature is by another key."""
    c = CrossCovenantRef(source_script_hash=OUTPUT_HASH, owner=ALICE.pub_key)
    with pytest.raises(AssertionError, match="runar: assertion failed"):
        c.verify_and_extract(BOB.test_sig, REFERENCED_OUTPUT, STATE_ROOT, 16)

    num_output = b"\x00" * 16 + num2bin(42, 4)
    n = CrossCovenantRef(source_script_hash=hash256(num_output), owner=ALICE.pub_key)
    n.verify_and_extract_numeric(ALICE.test_sig, num_output, 42, 16, 4)  # control
    with pytest.raises(AssertionError, match="runar: assertion failed"):
        n.verify_and_extract_numeric(BOB.test_sig, num_output, 42, 16, 4)
