"""F-1197: the P-256 / P-384 example contracts run natively, and accept and refuse
the spends that conformance/witnesses/real-crypto executes on the compiled script."""

import json
import re
from pathlib import Path

import pytest

from conftest import load_contract

ROOT = Path(__file__).resolve().parents[3]


def _value(text: str):
    return int(text[:-1]) if text.endswith("n") else bytes.fromhex(text[2:])


@pytest.mark.parametrize("curve", ["p256", "p384"])
def test_the_native_example_answers_as_the_script_does(curve):
    witness = json.loads((ROOT / f"conformance/witnesses/real-crypto/{curve}-primitives.json").read_text())
    name = curve.upper() + "Primitives"
    contract = getattr(load_contract(str(ROOT / f"examples/python/{curve}-primitives/{name}.runar.py")), name)
    expected_point = _value(witness["constructorArgs"]["expectedPoint"])

    outcomes = set()
    for spend in witness["spends"]:
        method = getattr(contract(expected_point), re.sub(r"(?=[A-Z])", "_", spend["method"]).lower())
        args = [_value(a) for a in spend["args"]]
        outcomes.add(spend["expect"])
        if spend["expect"] == "accept":
            method(*args)
        else:
            with pytest.raises((AssertionError, ValueError)):
                method(*args)
    assert outcomes == {"accept", "reject"}
