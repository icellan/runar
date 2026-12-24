"""F-0164 (part A) -- S1 (unique property names) and S2 (def-before-use;
parameters are always in scope; the method_call object is not checked;
F-0164 R2 is KNOWN OPEN and not asserted here) through the library entry points
``compile_from_ir_bytes`` and ``compile_from_program``. Each case mutates the
oracle-price golden IR.

What this proves: both IR entry points refuse each hostile shape with the
shared diagnostic, and the golden, an unshadowed bare-parameter ref and a
method_call with an unbound object still compile.
What it does NOT prove: anything about F-0164 R1 / R3 / R4, or cross-tier
agreement (conformance/negatives/ir-def-before-use.test.ts covers that).
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from runar_compiler.compiler import compile_from_ir_bytes, compile_from_program
from runar_compiler.ir.loader import load_ir
from runar_compiler.ir.ref_scope import duplicate_property_message, undefined_ref_message

REPO = Path(__file__).resolve().parents[3]
GOLDEN = json.loads((REPO / "conformance" / "tests" / "oracle-price" / "expected-ir.json").read_text())


def _settle(p):
    return next(m for m in p["methods"] if m["name"] == "settle")


def _index(m, name):
    return next(i for i, b in enumerate(m["body"]) if b["name"] == name)


def _forward():
    p = copy.deepcopy(GOLDEN)
    s = _settle(p)
    s["body"][_index(s, "t10")]["value"]["left"] = "t12"
    return p


def _dup_prop():
    p = copy.deepcopy(GOLDEN)
    p["properties"].append({"name": "receiver", "type": "PubKey", "readonly": True})
    return p


CASES = [
    (_forward, undefined_ref_message("settle", "t10", "t12")),
    (_dup_prop, duplicate_property_message("receiver")),
]


@pytest.mark.parametrize("build,message", CASES)
def test_compile_from_ir_bytes_refuses(build, message):
    with pytest.raises(ValueError) as e:
        compile_from_ir_bytes(json.dumps(build()).encode("utf-8"))
    assert str(e.value) == message


def test_compile_from_program_refuses_duplicate_property():
    # load_ir runs S2 only; S1 runs after stack lowering in the compile step.
    program = load_ir(json.dumps(_dup_prop()))
    with pytest.raises(ValueError) as e:
        compile_from_program(program)
    assert str(e.value) == duplicate_property_message("receiver")


def test_controls_still_compile():
    compile_from_ir_bytes(json.dumps(GOLDEN).encode("utf-8"))
    p = copy.deepcopy(GOLDEN)
    s = _settle(p)
    s["body"][_index(s, "t10")]["value"]["left"] = "price"
    compile_from_ir_bytes(json.dumps(p).encode("utf-8"))
    p = copy.deepcopy(GOLDEN)
    s = _settle(p)
    i = _index(s, "t11")
    s["body"][i + 1:i + 1] = [
        {"name": "hc", "value": {"kind": "method_call", "object": "c", "method": "h", "args": ["t10"]}},
        {"name": "ha", "value": {"kind": "assert", "value": "hc"}},
    ]
    p["methods"].append({"name": "h", "params": [{"name": "q", "type": "boolean"}], "isPublic": False,
                         "body": [{"name": "r", "value": {"kind": "load_param", "name": "q"}}]})
    compile_from_ir_bytes(json.dumps(p).encode("utf-8"))
