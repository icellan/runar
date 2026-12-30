import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))
from conftest import load_contract

SOURCE = Path(__file__).parent / "PackUnpack.runar.py"
PackUnpack = load_contract(str(SOURCE)).PackUnpack


def test_pack_and_unpack():
    c = PackUnpack(suffix=b"\xaa")
    c.check_pack(5, b"\x05\xaa")
    c.check_pack(0, b"\xaa")
    c.check_pack(-128, b"\x80\x80\xaa")
    c.check_unpack(b"\x05\x00", 5)


def test_padded_encoding_rejected():
    with pytest.raises(AssertionError):
        PackUnpack(suffix=b"\xaa").check_pack(5, b"\x05\x00\xaa")


def test_compile():
    from runar import compile_check
    compile_check(SOURCE.read_text(), "PackUnpack.runar.py")
