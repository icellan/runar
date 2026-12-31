"""An `if` whose arms write properties through a private method they call. The
frontend left those properties out of the node's results, so stack lowering dropped
the write and the script accepted a continuation with the old value.

Proves: every case of conformance/negatives/helper-write-in-if-cases.json compiles
from source, and its `if` nodes have the hand-written results lists. Does not prove
what the scripts accept (packages/runar-testing/src/__tests__/helper-write-in-if.test.ts
spends them) or cross-tier agreement (conformance/negatives/helper-write-in-if.test.ts
does).
"""

import json
from pathlib import Path

import pytest

from runar_compiler.compiler import compile_from_source, compile_source_to_ir

_CASES = json.loads(
    (Path(__file__).resolve().parents[3] / "conformance" / "negatives"
     / "helper-write-in-if-cases.json").read_text(encoding="utf-8")
)["cases"]


def _lists_in(bindings):
    for b in bindings or []:
        v = b.value
        if v.results:
            yield v.results
        for block in (v.then, v.else_, v.body):
            yield from _lists_in(block)


def test_corpus_is_non_empty():
    assert len(_CASES) >= 33


@pytest.mark.parametrize("case", _CASES, ids=lambda c: c["name"])
def test_a_write_in_a_called_method_is_a_result(case, tmp_path):
    path = tmp_path / "Two.runar.ts"
    path.write_text(case["source"], encoding="utf-8")
    program = compile_source_to_ir(str(path))
    assert [r for m in program.methods for r in _lists_in(m.body)] == case["results"]
    compile_from_source(str(path))
