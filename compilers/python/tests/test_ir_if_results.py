"""Rule S5 of ir/ref_scope.py: compile_from_ir_bytes refuses an `if` whose results
do not list a property one of its arms writes. Every tier dropped that write and
compiled a script that accepted the old value.

Proves: each case of conformance/negatives/ir-if-results-cases.json is refused with
the shared diagnostic and the unedited programs compile. Does not prove cross-tier
agreement (conformance/negatives/ir-if-results.test.ts does).
"""

import json
from pathlib import Path

import pytest

from runar_compiler.compiler import compile_from_ir_bytes

_CORPUS = json.loads(
    (Path(__file__).resolve().parents[3] / "conformance" / "negatives"
     / "ir-if-results-cases.json").read_text(encoding="utf-8")
)


def test_corpus_is_non_empty():
    assert len(_CORPUS["cases"]) >= 10
    assert len(_CORPUS["accept"]) >= 10


@pytest.mark.parametrize("case", _CORPUS["accept"], ids=lambda c: c["name"])
def test_unedited_program_compiles(case):
    compile_from_ir_bytes(json.dumps(case["ir"]).encode())


@pytest.mark.parametrize("case", _CORPUS["cases"], ids=lambda c: c["name"])
def test_property_write_missing_from_results_is_refused(case):
    with pytest.raises(ValueError) as exc:
        compile_from_ir_bytes(json.dumps(case["ir"]).encode())
    assert str(exc.value) == case["error"]
