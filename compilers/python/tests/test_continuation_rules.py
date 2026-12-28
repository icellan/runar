"""#199 (release-trap warning) and D18 (dropped-continuation error), Python tier.

Corpora: conformance/negatives/release-trap-cases.json and
dropped-continuation-cases.json, shared with the other six tiers and the
conformance gates (gk-frontend-parity.test.ts, ir-release-trap.test.ts).
Mirrors packages/runar-compiler/src/passes/continuation-rules.ts.

Proves: every warn case compiles and carries the shared non-fatal warning, no
nowarn case does; every refuse case fails the source compile with the shared
D18 text, every accept case compiles; on the --ir path the loader refuses each
refuse case's unchecked ANF with the same text, and still accepts each accept
case's own ANF.
Does not prove: the other six tiers (conformance/negatives covers them).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from runar_compiler.__main__ import _anf_to_camel_dict
from runar_compiler.compiler import (
    CompilationError,
    compile_from_ir_bytes,
    compile_from_source,
    compile_from_source_collecting_warnings,
    compile_source_to_ir,
)
from runar_compiler.frontend.anf_lower import lower_to_anf
from runar_compiler.frontend.continuation_binding import inject_continuation_binding
from runar_compiler.frontend.expand_fixed_arrays import expand_fixed_arrays
from runar_compiler.frontend.parser_dispatch import parse_source

_REPO = Path(__file__).resolve().parents[3]
_TRAP = json.loads((_REPO / "conformance/negatives/release-trap-cases.json").read_text())
_D18 = json.loads((_REPO / "conformance/negatives/dropped-continuation-cases.json").read_text())


def _write(tmp_path: Path, case: dict) -> str:
    path = tmp_path / case["file"]
    path.write_text(case["src"])
    return str(path)


def _ir_bytes(program) -> bytes:
    return json.dumps(_anf_to_camel_dict(program), default=str).encode()


@pytest.mark.parametrize("case", _TRAP["warn"], ids=[c["name"] for c in _TRAP["warn"]])
def test_199_warns(case, tmp_path):
    artifact, warnings = compile_from_source_collecting_warnings(
        _write(tmp_path, case), disable_constant_folding=True)
    assert artifact.script
    assert any(case["warning"] in w for w in warnings), warnings


@pytest.mark.parametrize("case", _TRAP["nowarn"], ids=[c["name"] for c in _TRAP["nowarn"]])
def test_199_does_not_warn(case, tmp_path):
    artifact, warnings = compile_from_source_collecting_warnings(
        _write(tmp_path, case), disable_constant_folding=True)
    assert artifact.script
    assert not any(case["warning_absent"] in w for w in warnings), warnings


@pytest.mark.parametrize("case", _D18["refuse"], ids=[c["name"] for c in _D18["refuse"]])
def test_d18_source_refuses(case, tmp_path):
    with pytest.raises(CompilationError) as exc:
        compile_from_source(_write(tmp_path, case))
    assert case["error"] in str(exc.value)


@pytest.mark.parametrize("case", _D18["accept"], ids=[c["name"] for c in _D18["accept"]])
def test_d18_source_accepts(case, tmp_path):
    assert compile_from_source(_write(tmp_path, case)).script


@pytest.mark.parametrize("case", _D18["refuse"], ids=[c["name"] for c in _D18["refuse"]])
def test_d18_ir_refuses(case):
    parsed = parse_source(case["src"], case["file"])
    assert parsed.contract is not None, parsed.errors
    # Pass 3b, as the real pipeline runs it before ANF lowering.
    expanded = expand_fixed_arrays(parsed.contract)
    assert not expanded.errors, expanded.errors
    try:
        program = lower_to_anf(expanded.contract)
    except Exception as e:  # noqa: BLE001
        # The lowerer itself refuses a write inside an output-declaring
        # branch: that refusal is this case's expected outcome here; the IR
        # shape is hand-built in test_d18_ir_refuses_write_on_raw_branch.
        if "both declares outputs and assigns contract properties" in str(e):
            return
        raise
    data = _ir_bytes(program)
    text = data.decode()
    assert '"update_prop"' in text
    assert '"add_raw_output"' in text or '"add_output"' in text
    with pytest.raises(Exception) as exc:
        compile_from_ir_bytes(data)
    assert case["error"] in str(exc.value)


def test_d18_ir_refuses_write_on_raw_branch():
    """The per-path shape only a hand-written IR can carry: the unchecked
    terminal-branch-writes-nothing program with an update_prop added to its
    raw-output branch (mirrors writeOnRawBranchIr in ir-release-trap.test.ts)."""
    base = next(c for c in _D18["refuse_unbound_output_explicit"] if c["name"] == "terminal-branch-writes-nothing")
    want = next(c for c in _D18["refuse"] if c["name"] == "write-on-raw-branch-sibling-add-output")
    ir = json.loads(_unchecked_ir(base))
    pay = next(m for m in ir["methods"] if m["name"] == "pay")
    ifb = next(
        b for b in pay["body"]
        if b["value"]["kind"] == "if"
        and any(x["value"]["kind"] == "add_raw_output" for x in b["value"].get("then") or [])
    )
    ifb["value"]["then"][:0] = [
        {"name": "d18w0", "value": {"kind": "load_const", "value": 7}},
        {"name": "d18w1", "value": {"kind": "update_prop", "name": "count", "value": "d18w0"}},
    ]
    with pytest.raises(Exception) as exc:
        compile_from_ir_bytes(json.dumps(ir).encode())
    assert want["error"] in str(exc.value)


@pytest.mark.parametrize("case", _D18["accept"], ids=[c["name"] for c in _D18["accept"]])
def test_d18_ir_accepts(case, tmp_path):
    program = compile_source_to_ir(_write(tmp_path, case), disable_constant_folding=True)
    assert compile_from_ir_bytes(_ir_bytes(program)).script


# ---------------------------------------------------------------------------
# D27: a state write after the path's last addOutput is dead on chain.
# ---------------------------------------------------------------------------

_D27 = _D18["refuse_after_last"]


def _unchecked_ir(case) -> bytes:
    parsed = parse_source(case["src"], case["file"])
    assert parsed.contract is not None, parsed.errors
    # As the pipeline does: a mixed contract carries the hidden outpoint field.
    expanded = expand_fixed_arrays(inject_continuation_binding(parsed.contract))
    assert not expanded.errors, expanded.errors
    return _ir_bytes(lower_to_anf(expanded.contract))


@pytest.mark.parametrize("case", _D27, ids=[c["name"] for c in _D27])
def test_d27_source_refuses(case, tmp_path):
    with pytest.raises(CompilationError) as exc:
        compile_from_source(_write(tmp_path, case))
    assert case["error"] in str(exc.value)


@pytest.mark.parametrize("case", _D27, ids=[c["name"] for c in _D27])
def test_d27_ir_refuses(case):
    with pytest.raises(Exception) as exc:
        compile_from_ir_bytes(_unchecked_ir(case))
    assert case["error"] in str(exc.value)


# ---------------------------------------------------------------------------
# F-0163: a path that declares a raw or data output and reaches no addOutput names
# no input; a SIGHASH_SINGLE method is exempt unless another method can claim its
# output.
# ---------------------------------------------------------------------------

_F0163 = [
    c
    for key in ("refuse_unbound_output", "refuse_unbound_output_explicit", "refuse_aliased_output")
    for c in _D18[key]
]


@pytest.mark.parametrize("case", _F0163, ids=[c["name"] for c in _F0163])
def test_f0163_source_refuses(case, tmp_path):
    with pytest.raises(CompilationError) as exc:
        compile_from_source(_write(tmp_path, case))
    assert case["error"] in str(exc.value)


@pytest.mark.parametrize("case", _F0163, ids=[c["name"] for c in _F0163])
def test_f0163_ir_refuses(case):
    with pytest.raises(Exception) as exc:
        compile_from_ir_bytes(_unchecked_ir(case))
    assert case["error"] in str(exc.value)


# ---------------------------------------------------------------------------
# D26: a lower-bound locktime gate must pin the locktime domain on its path.
# Corpus: conformance/negatives/locktime-domain-cases.json; mirrors
# packages/runar-compiler/src/passes/locktime-domain.ts.
# ---------------------------------------------------------------------------

_D26 = json.loads((_REPO / "conformance/negatives/locktime-domain-cases.json").read_text())


@pytest.mark.parametrize("case", _D26["refuse"], ids=[c["name"] for c in _D26["refuse"]])
def test_d26_source_refuses(case, tmp_path):
    with pytest.raises(CompilationError) as exc:
        compile_from_source(_write(tmp_path, case))
    assert case["error"] in str(exc.value)


@pytest.mark.parametrize("case", _D26["accept"], ids=[c["name"] for c in _D26["accept"]])
def test_d26_source_accepts(case, tmp_path):
    assert compile_from_source(_write(tmp_path, case)).script


@pytest.mark.parametrize("case", _D26["refuse"], ids=[c["name"] for c in _D26["refuse"]])
def test_d26_ir_refuses(case):
    data = _unchecked_ir(case)
    assert b'"extractLocktime"' in data
    with pytest.raises(Exception) as exc:
        compile_from_ir_bytes(data)
    assert case["error"] in str(exc.value)


@pytest.mark.parametrize("case", _D26["accept"], ids=[c["name"] for c in _D26["accept"]])
def test_d26_ir_accepts(case, tmp_path):
    program = compile_source_to_ir(_write(tmp_path, case), disable_constant_folding=True)
    assert compile_from_ir_bytes(_ir_bytes(program)).script


def test_d26_does_not_mask_d14(tmp_path):
    """N534 is both a D26 gate and a D14 unchecked-extractor refusal: both
    diagnostics are reported."""
    src = (_REPO / "conformance/negatives/N534-ts-extractor-bytestring-property.runar.ts").read_text()
    path = tmp_path / "N534.runar.ts"
    path.write_text(src)
    with pytest.raises(CompilationError) as exc:
        compile_from_source(str(path))
    msg = str(exc.value)
    assert "extractLocktime() needs a checked SigHashPreimage" in msg
    assert "compares extractLocktime against a lower bound without pinning" in msg
