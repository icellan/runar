from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).parent.parent))
from conftest import load_contract
from runar import hash160, sha256, ALICE, wots_plus_keygen, wots_plus_sign

import pytest

contract_mod = load_contract(str(Path(__file__).parent / "PostQuantumWOTSPlusWallet.runar.py"))
PostQuantumWOTSPlusWallet = contract_mod.PostQuantumWOTSPlusWallet


def make_key():
    ots = bytes(19) + b'\x03'                       # OTS address type 0, leaf 3
    lt = bytes(15) + b'\x01' + bytes(3) + b'\x03'   # L-tree address type 1, leaf 3
    return wots_plus_keygen(b'\x42' * 32, b'\x13' * 32, ots, lt)


def make_wallet(kp):
    return PostQuantumWOTSPlusWallet(
        ecdsa_pub_key_hash=hash160(ALICE.pub_key),
        wots_pub_key_hash=sha256(kp.pub_key),
    )


def test_spend():
    kp = make_key()
    ecdsa_sig = ALICE.test_sig
    wots_sig = wots_plus_sign(sha256(ecdsa_sig), kp)
    make_wallet(kp).spend(wots_sig=wots_sig, wots_pub_key=kp.pub_key, sig=ecdsa_sig, pub_key=ALICE.pub_key)


def test_tampered_wots_plus_sig():
    kp = make_key()
    ecdsa_sig = ALICE.test_sig
    wots_sig = bytearray(wots_plus_sign(sha256(ecdsa_sig), kp))
    wots_sig[100] ^= 0xFF
    with pytest.raises(AssertionError):
        make_wallet(kp).spend(wots_sig=bytes(wots_sig), wots_pub_key=kp.pub_key, sig=ecdsa_sig, pub_key=ALICE.pub_key)


def test_wots_plus_signed_wrong_digest():
    kp = make_key()
    wots_sig = wots_plus_sign(b'\x77' * 32, kp)
    with pytest.raises(AssertionError):
        make_wallet(kp).spend(wots_sig=wots_sig, wots_pub_key=kp.pub_key, sig=ALICE.test_sig, pub_key=ALICE.pub_key)


def test_compile():
    from runar import compile_check
    with open(Path(__file__).parent / "PostQuantumWOTSPlusWallet.runar.py") as f:
        source = f.read()
    compile_check(source, "PostQuantumWOTSPlusWallet.runar.py")
