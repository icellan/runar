"""F-0721: some example contracts could not be imported under the Python runtime,
or compared a ByteString with a str, which is never equal in Python. Each example
is loaded here, and each global name its methods use must exist."""

import builtins
import types
from pathlib import Path

import pytest

from conftest import load_contract

HERE = Path(__file__).parent
EXAMPLES = sorted(p.relative_to(HERE).as_posix() for p in HERE.rglob("*.runar.py"))


def _contract(path: str):
    import runar

    module = load_contract(str(HERE / path))
    [cls] = [
        v for v in vars(module).values()
        if isinstance(v, type) and issubclass(v, runar.SmartContract) and v.__module__ == module.__name__
    ]
    return module, cls


def _global_names(code: types.CodeType):
    import dis

    for ins in dis.get_instructions(code):
        if ins.opname in ("LOAD_GLOBAL", "LOAD_NAME"):
            yield ins.argval
    for const in code.co_consts:
        if isinstance(const, types.CodeType):
            yield from _global_names(const)


def test_the_glob_finds_the_examples():
    assert len(EXAMPLES) > 80


@pytest.mark.parametrize("path", EXAMPLES)
def test_example_loads_and_uses_only_defined_names(path):
    module, cls = _contract(path)
    missing = set()
    for member in vars(cls).values():
        member = getattr(member, "__wrapped__", member)
        if isinstance(member, types.FunctionType):
            missing |= {n for n in _global_names(member.__code__)
                        if not hasattr(module, n) and not hasattr(builtins, n) and n != "__runar_script_ops__"}
    assert missing == set()


def test_property_initializers_run():
    _, cls = _contract("property-initializers/PropertyInitializers.runar.py")
    c = cls(10)
    c.increment(10)
    assert c.count == 10
    with pytest.raises(AssertionError):
        c.increment(1)


def test_byte_builtins_run():
    _, cls = _contract("byte-builtins/ByteBuiltins.runar.py")
    c = cls(b"", b"")
    c.check_split(b"\xaa\xbb\xcc", 1, b"\xbb\xcc")
    c.check_int2_str(-5, 2, b"\x05\x80")
    for position in (-1, 4):
        with pytest.raises(ValueError):
            c.check_split(b"\xaa\xbb\xcc", position, b"\xcc")


def test_the_sighash_check_of_the_r1_wallet_can_pass():
    from runar import hash160
    from runar.p256 import p256_keygen, p256_sign
    import hashlib

    _, cls = _contract("r1-k1-wallet/R1K1Wallet.runar.py")
    key, salt = p256_keygen(), b"\x07" * 32
    wallet = cls(hash160(key.pk_compressed + salt), b"\x00" * 20)

    def spend(sighash: bytes):
        preimage = bytes(177) + sighash
        signature = p256_sign(hashlib.sha256(preimage).digest(), key.sk)
        wallet.spend_r1(signature, key.pk_compressed, salt, preimage)

    spend(b"\x41\x00\x00\x00")
    with pytest.raises(AssertionError):
        spend(b"\xc1\x00\x00\x00")


@pytest.mark.parametrize("index", [-1, 4])
def test_a_fixed_array_index_outside_the_array_is_refused(index):
    """The script fails; a Python list takes -1 for the last element."""
    _, cls = _contract("fixed-array-write/ArrayWrite.runar.py")
    c = cls()
    c.bump(3)
    assert c.table == [0, 0, 0, 1]
    with pytest.raises(ValueError, match="outside"):
        c.bump(index)
    assert c.table == [0, 0, 0, 1]
