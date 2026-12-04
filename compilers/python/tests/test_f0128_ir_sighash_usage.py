"""F-0128 -- load_ir enforces the @sighash field-usage rules (#123) that the
source validator applies, with the diagnostics shared by all seven tiers
(conformance/runner/__tests__/f0128-ir-sighash-usage-cases.json, also driven
through every tier's CLI by f0128-ir-sighash-usage.test.ts there).

Before: IR declaring sigHashType 0x42 (NONE|FORKID) with extractOutputHash or a
state continuation, 0xc1 with extractHashPrevouts, 0x43 with two add_outputs,
... loaded and compiled, because --ir never runs the validator.

Proves: every refuse case is refused with its exact diagnostic, and the sound
modes still load. Does not prove: anything about an IR that rebuilds
extractPrevOutputScript / requireOutputP2PKH under other parameter names, or a
relaxed check_preimage flag hidden in a private helper of a method that
declares no sigHashType.
"""

import json
from pathlib import Path

import pytest

from runar_compiler.ir.loader import load_ir

_CORPUS = json.loads(
    (Path(__file__).resolve().parents[3] / "conformance" / "runner" / "__tests__"
     / "f0128-ir-sighash-usage-cases.json").read_text(encoding="utf-8")
)


def test_corpus_is_not_empty():
    assert len(_CORPUS["refuse"]) >= 9
    assert len(_CORPUS["accept"]) >= 4


@pytest.mark.parametrize("case", _CORPUS["accept"], ids=lambda c: c["name"])
def test_accepts(case):
    load_ir(json.dumps(case["ir"]))


@pytest.mark.parametrize("case", _CORPUS["refuse"], ids=lambda c: c["name"])
def test_refuses_with_shared_diagnostic(case):
    with pytest.raises(ValueError) as exc:
        load_ir(json.dumps(case["ir"]))
    assert str(exc.value) == case["error"]
