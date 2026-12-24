from pathlib import Path

from conftest import load_contract
from runar import mock_pub_key, hash160

contract_mod = load_contract(str(Path(__file__).parent / "IntentOutputP2PKH.runar.py"))
IntentOutputP2PKH = contract_mod.IntentOutputP2PKH


def test_pay_bond_runs_natively():
    """F-0498: payBond calls requireOutputP2PKH under its camelCase DSL
    spelling. The module must bind that name, otherwise the native call
    raises NameError before reaching the (test-mode no-op) output predicate.

    Proves: ordinary module import + one native call succeeds. Does not
    prove the on-chain output binding (the host stub is a no-op); that is
    covered by the compiler/integration tiers."""
    c = IntentOutputP2PKH(bondPKH=hash160(mock_pub_key()), bondAmount=1000, count=0)
    c.payBond()


def test_module_binds_the_dsl_spelling_to_the_sdk_callable():
    import runar
    assert contract_mod.requireOutputP2PKH is runar.require_output_p2pkh
