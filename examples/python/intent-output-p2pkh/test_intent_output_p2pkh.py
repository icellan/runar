from pathlib import Path

from conftest import load_contract
from runar import build_change_output, mock_pub_key, hash160, set_mock_serialised_outputs
import pytest

contract_mod = load_contract(str(Path(__file__).parent / "IntentOutputP2PKH.runar.py"))
IntentOutputP2PKH = contract_mod.IntentOutputP2PKH


def test_pay_bond_runs_natively():
    """F-0498: payBond calls requireOutputP2PKH under its camelCase DSL
    spelling. The module must bind that name, otherwise the native call
    raises NameError before reaching the output predicate.

    Proves: the call passes when output 0 pays the bond, and fails without
    outputs or with one satoshi less (F-0977: the host stub was a no-op). Does
    not prove that the outputs are those of the spending transaction; that is
    covered by the compiler/integration tiers."""
    pkh = hash160(mock_pub_key())
    c = IntentOutputP2PKH(bondPKH=pkh, bondAmount=1000, count=0)
    with pytest.raises(AssertionError):
        c.payBond()
    try:
        set_mock_serialised_outputs(build_change_output(pkh, 1000))
        c.payBond()
        set_mock_serialised_outputs(build_change_output(pkh, 999))
        with pytest.raises(AssertionError):
            c.payBond()
    finally:
        set_mock_serialised_outputs(b"")


def test_module_binds_the_dsl_spelling_to_the_sdk_callable():
    import runar
    assert contract_mod.requireOutputP2PKH is runar.require_output_p2pkh
