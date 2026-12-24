import pytest
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).parent.parent))
from conftest import load_contract

contract_mod = load_contract(str(Path(__file__).parent / "OraclePriceFeed.runar.py"))
OraclePriceFeed = contract_mod.OraclePriceFeed

from runar import ALICE

# Rabin test keypair (same primes as TypeScript rabin.ts)
# p = 1361129467683753853853498429727072846227 (130-bit, 3 mod 4)
# q = 1361129467683753853853498429727082846007 (130-bit, 3 mod 4)
# n = p * q
_RABIN_N_BYTES = bytes.fromhex('950b36f00000000000000000000000002863620200000000000000000000000010')

# Pre-computed Rabin signature for price=60000 (num2bin(60000,8) = 60ea000000000000)
# Equation: (sig^2 + padding) mod n == SHA256(msg) mod n
_RABIN_SIG_60000 = bytes.fromhex('35f75f63384cae3c1f874e64d0d4692ea1cb595df52fe14930745c43e16f6eb001')
_RABIN_PAD_60000 = bytes.fromhex('040000000000000000000000000000000000000000000000000000000000000000')


def test_settle():
    c = OraclePriceFeed(
        oracle_pub_key=_RABIN_N_BYTES,
        receiver=ALICE.pub_key,
    )
    c.settle(60000, _RABIN_SIG_60000, _RABIN_PAD_60000, ALICE.test_sig)


# Pre-computed Rabin signature for price=50000 (num2bin(50000,8) = 50c3000000000000),
# the threshold itself. Satisfies (sig^2 + padding) mod n == SHA256(msg) mod n,
# so the oracle layer passes and only the strict `price > 50000` comparison can
# reject it (F-0499; the 60000 proof does NOT satisfy the equation for 50000).
_RABIN_SIG_50000 = bytes.fromhex('60de12b98ed790be19c8dc1993570a577501167f2a22d5c5797ae03e88095adc02')
_RABIN_PAD_50000 = bytes.fromhex('010000000000000000000000000000000000000000000000000000000000000000')


def test_settle_price_too_low_fails(monkeypatch):
    """With a VALID oracle proof for exactly 50000 and a valid receiver sig,
    settle must fail at the strict price comparison.

    Proves the threshold layer is what rejects: the Rabin check returns True
    for this proof, the failure is an AssertionError, and the receiver-sig
    layer after the threshold is never reached. Does not prove the on-chain
    script (host run only)."""
    rabin_results = []
    real_rabin = contract_mod.verify_rabin_sig

    def spy_rabin(*args):
        result = real_rabin(*args)
        rabin_results.append(result)
        return result

    def spy_check_sig(*args):
        raise AssertionError("reached the receiver-signature layer: threshold did not reject")

    monkeypatch.setattr(contract_mod, "verify_rabin_sig", spy_rabin)
    monkeypatch.setattr(contract_mod, "check_sig", spy_check_sig)

    c = OraclePriceFeed(
        oracle_pub_key=_RABIN_N_BYTES,
        receiver=ALICE.pub_key,
    )
    with pytest.raises(AssertionError) as excinfo:
        c.settle(50000, _RABIN_SIG_50000, _RABIN_PAD_50000, ALICE.test_sig)

    assert rabin_results == [True], "the oracle proof for 50000 must itself be valid"
    assert "receiver-signature layer" not in str(excinfo.value)


def test_proof_for_60000_does_not_verify_price_50000():
    """Guards the F-0499 premise: the 60000 proof is not a proof for 50000."""
    msg = (50000).to_bytes(8, "little")
    assert not contract_mod.verify_rabin_sig(msg, _RABIN_SIG_60000, _RABIN_PAD_60000, _RABIN_N_BYTES)
    assert contract_mod.verify_rabin_sig(msg, _RABIN_SIG_50000, _RABIN_PAD_50000, _RABIN_N_BYTES)


def test_compile():
    from pathlib import Path
    from runar import compile_check
    source_path = str(Path(__file__).parent / "OraclePriceFeed.runar.py")
    with open(source_path) as f:
        source = f.read()
    compile_check(source, "OraclePriceFeed.runar.py")
