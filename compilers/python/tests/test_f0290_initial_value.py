"""F-0290: a property's initial value past 2^53 - 1 was written as a bare JSON
number, in the artifact (``anf.properties`` and ``stateFields``) and by
``--emit-ir``. A reader that parses numbers as doubles, the TS SDK included,
rounds it.

Proves: compiling the source of the shared vector
``conformance/negatives/f0290-initial-value-shapes.json`` writes each initial
value as recorded there, from the source, from the IR this compiler writes, and
from the older IR that has the integers as bare numbers.
Does not prove: how an SDK reads them.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from runar_compiler.__main__ import main
from runar_compiler.compiler import artifact_to_json, compile_from_ir_bytes, compile_from_source

VECTOR = Path(__file__).parents[3] / "conformance/negatives/f0290-initial-value-shapes.json"
CASES = json.loads(VECTOR.read_text())["cases"]


def _texts(fields):
    """The JSON text of every initialValue; an array stays an array."""
    def text(v):
        return [text(i) for i in v] if isinstance(v, list) else json.dumps(v)

    return [text(f["initialValue"]) for f in fields]


def _check(case, artifact_json):
    artifact = json.loads(artifact_json)
    assert _texts(artifact["anf"]["properties"]) == case["properties"]
    assert _texts(artifact["stateFields"]) == case["stateFields"]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_initial_values_past_2p53_are_quoted(case, tmp_path, monkeypatch, capsys):
    source = tmp_path / f"{case['name']}.runar.ts"
    source.write_text(case["source"])
    direct = compile_from_source(str(source), disable_constant_folding=True)
    _check(case, artifact_to_json(direct))

    monkeypatch.setattr(
        "sys.argv", ["runar", "--source", str(source), "--emit-ir", "--disable-constant-folding"],
    )
    main()
    ir_text = capsys.readouterr().out
    assert _texts(json.loads(ir_text)["properties"]) == case["properties"]

    bare, count = re.subn(r'"initialValue": "(-?\d+)n"', r'"initialValue": \1', ir_text)
    assert count > 0
    for ir_json in (ir_text, bare):
        via_ir = compile_from_ir_bytes(ir_json.encode(), disable_constant_folding=True)
        assert via_ir.script == direct.script
        _check(case, artifact_to_json(via_ir))
