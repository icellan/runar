"""F-0204 / F-0250: the artifact records which part of the locking script each
Sig and SigHashPreimage param is checked against.

Proves: the exact JSON text of ``scriptCodeParams`` and ``scriptCodePaths``
(key order included), or their absence, for every contract in the ``shapes`` list of
conformance/sdk-call/script-code-params.json, whose expectations are written by
hand.
Does not prove: what an SDK does with the field.
"""
import json
from pathlib import Path

import pytest

from runar_compiler.compiler import artifact_to_json, compile_from_source_str_with_result

VECTOR = Path(__file__).resolve().parents[3] / "conformance/sdk-call/script-code-params.json"
SHAPES = json.loads(VECTOR.read_text())["shapes"]


@pytest.mark.parametrize("shape", SHAPES, ids=[s["name"] for s in SHAPES])
def test_script_code_params(shape):
    r = compile_from_source_str_with_result(shape["source"], "C.runar.ts")
    assert r.artifact is not None, [d.message for d in r.diagnostics]
    artifact = json.loads(artifact_to_json(r.artifact))
    for field in ("scriptCodeParams", "scriptCodePaths"):
        got = artifact.get(field)
        text = None if got is None else json.dumps(got, separators=(",", ":"))
        assert text == shape[field], field
