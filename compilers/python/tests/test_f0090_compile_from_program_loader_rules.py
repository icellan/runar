"""F-0090 (AG-BUG-018, Python tier): ``compile_from_program`` takes an
already-built ``ANFProgram`` and ran none of the rules ``load_ir`` applies to
an IR file (reserved names, unique method names, ``validate_ir``'s known
kinds / builtin arity / add_output arity / terminal assert / N-101 scaffold,
N-096 synthetic array chains, N-205 Rabin key provenance, D15 preimage rules,
D26 locktime domain, D25 continuation binding). A library caller handing it a
program the loader refuses got a locking script.

Each probe starts from a checked-in conformance IR and applies one adversarial
edit twice: once to the JSON (fed to ``load_ir``) and once to the loaded
object (fed to ``compile_from_program``). The object path must fail with the
loader's exact diagnostic.

Proves: ``compile_from_program`` refuses a truncated add_output state list
(R-126), a verifyRabinSig key taken from a spending parameter (N-205), a
builtin called with the wrong arity (R-163), a public method with no
terminal assert (N-071, the anyone-can-spend case), a reserved parameter name
(N-060 / N-065) and a stateful method missing its checkPreimage prologue
(N-101), with the loader's words;
and a valid program still compiles to the checked-in golden hex.
The value rules of the required-fields layer (sighashFlag, bindingVariant,
parentClass) and N-131 float syntax are probed further down.
Does NOT prove: anything about the source path (it lowers its own ANF and does
not re-run these rules), the loader's size and nesting bounds (they guard the
JSON decoder, which the object path never enters), or any other tier.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from runar_compiler.compiler import compile_from_program
from runar_compiler.ir.loader import load_ir

_TESTS = Path(__file__).resolve().parents[3] / "conformance" / "tests"


def _read_ir(fixture: str) -> str:
    return (_TESTS / fixture / "expected-ir.json").read_text()


def _json_binding(doc: dict, method: str, name: str) -> dict:
    m = next(m for m in doc["methods"] if m["name"] == method)
    return next(b for b in m["body"] if b["name"] == name)


def _obj_binding(program, method: str, name: str):
    m = next(m for m in program.methods if m.name == method)
    return next(b for b in m.body if b.name == name)


def _trunc_json(b):
    b["value"]["stateValues"] = b["value"]["stateValues"][:1]


def _trunc_obj(b):
    b.value.state_values = b.value.state_values[:1]


def _rabin_json(b):
    b["value"]["args"][3] = "t4"


def _rabin_obj(b):
    b.value.args[3] = "t4"


def _arity_json(b):
    b["value"]["args"].append("t5")


def _arity_obj(b):
    b.value.args = [*b.value.args, "t5"]


def _no_assert_json(doc, method):
    m = next(m for m in doc["methods"] if m["name"] == method)
    m["body"] = m["body"][:-1]


def _no_assert_obj(program, method):
    m = next(m for m in program.methods if m.name == method)
    m.body = m.body[:-1]


PROBES = [
    ("r126-add-output-one-state-value", "cond-write-multi-field", "bump", "t25", _trunc_json, _trunc_obj, "state value"),
    ("n205-rabin-key-from-param", "oracle-price", "settle", "t6", _rabin_json, _rabin_obj, "verifyRabinSig"),
    ("r163-rabin-five-args", "oracle-price", "settle", "t6", _arity_json, _arity_obj, "argument"),
]


def _expect_loader_parity(raw: str, doc: dict, mutate_obj, want: str) -> None:
    with pytest.raises(ValueError) as loader_exc:
        load_ir(json.dumps(doc))
    loader_msg = str(loader_exc.value)
    assert want in loader_msg, loader_msg

    program = load_ir(raw)
    mutate_obj(program)
    try:
        art = compile_from_program(program, disable_constant_folding=True)
    except ValueError as exc:
        assert str(exc) == loader_msg
        return
    pytest.fail(
        f"compile_from_program accepted a program the loader refuses ({loader_msg}); "
        f"emitted {art.script!r}"
    )


@pytest.mark.parametrize("probe", PROBES, ids=[p[0] for p in PROBES])
def test_compile_from_program_runs_loader_rules(probe) -> None:
    _, fixture, method, binding, edit_json, edit_obj, want = probe
    raw = _read_ir(fixture)
    doc = json.loads(raw)
    edit_json(_json_binding(doc, method, binding))
    _expect_loader_parity(raw, doc, lambda p: edit_obj(_obj_binding(p, method, binding)), want)


def test_compile_from_program_refuses_public_method_without_terminal_assert() -> None:
    # oracle-price's settle ends with an assert; dropping it leaves the checkSig
    # result as the script result (CL-BUG-072's anyone-can-spend shape).
    raw = _read_ir("oracle-price")
    doc = json.loads(raw)
    _no_assert_json(doc, "settle")
    _expect_loader_parity(raw, doc, lambda p: _no_assert_obj(p, "settle"), "assert")


@pytest.mark.parametrize("fixture", ["cond-write-multi-field", "oracle-price"])
def test_valid_program_matches_golden(fixture: str) -> None:
    art = compile_from_program(load_ir(_read_ir(fixture)), disable_constant_folding=True)
    assert art.script == (_TESTS / fixture / "expected-script.hex").read_text().strip()


def test_compile_from_program_refuses_reserved_parameter_name() -> None:
    # N-060 / N-065: a parameter spelled like a stack-lowering slot.
    from runar_compiler.ir.types import ANFParam

    raw = _read_ir("oracle-price")
    doc = json.loads(raw)
    next(m for m in doc["methods"] if m["name"] == "settle")["params"].append(
        {"name": "__param_x", "type": "bigint"}
    )
    _expect_loader_parity(
        raw,
        doc,
        lambda p: next(m for m in p.methods if m.name == "settle").params.append(
            ANFParam(name="__param_x", type="bigint")
        ),
        "__param_x",
    )


def test_compile_from_program_refuses_stateful_method_without_preimage_prologue() -> None:
    # N-101: a stateful public method whose injected checkPreimage prologue
    # (load_param txPreimage / check_preimage / assert) has been cut.
    raw = _read_ir("cond-write-multi-field")
    doc = json.loads(raw)
    m = next(m for m in doc["methods"] if m["name"] == "bump")
    m["body"] = m["body"][3:]

    def cut(p):
        pm = next(m for m in p.methods if m.name == "bump")
        pm.body = pm.body[3:]

    _expect_loader_parity(raw, doc, cut, "")


# F-0090 r2: the loader's required-fields layer (ir/required_fields.py) also
# carries rules about VALUES, not just field presence: the check_preimage
# sighashFlag set, a public method's flag against its declared sigHashType,
# bindingVariant, the parentClass enum and non-empty identifiers. Each has an
# object form, so the object path must refuse them with the loader's words.
# The probes edit covenant-vault, a stateless SmartContract whose public
# ``spend`` calls checkPreimage itself (binding t5); for a
# StatefulSmartContract the N-101 / D25 scaffold checks already refuse a bad
# flag, with other words.
#
# Proves: compile_from_program refuses sighashFlag 999999 (truncated to 0x3f,
# no FORKID: an unspendable covenant), sighashFlag 0x42 under a declared
# sigHashType 65 (the SDK would sign a preimage the script rejects), an
# unknown bindingVariant, an unknown parentClass, and a float constant (N-131),
# each with the loader's exact diagnostic; the unedited program still compiles
# to the golden.
# Does NOT prove: the size and nesting bounds (they guard the JSON decoder,
# which the object path never enters), or required-field presence and JSON
# type, which these probes do not exercise (they do run over the program's
# serialization).


def _cp_json(doc):
    return _json_binding(doc, "spend", "t5")["value"]


def _cp_obj(p):
    return _obj_binding(p, "spend", "t5").value


def _set_declared_65(doc, p):
    next(m for m in doc["methods"] if m["name"] == "spend")["sigHashType"] = 65
    next(m for m in p.methods if m.name == "spend").sighash_type = 65


VALUE_PROBES = [
    (
        "sighash-flag-999999",
        lambda d: _cp_json(d).__setitem__("sighashFlag", 999999),
        lambda p: setattr(_cp_obj(p), "sighash_flag", 999999),
        "no BSV spend can satisfy",
    ),
    (
        "sighash-flag-0x42-vs-declared-65",
        lambda d: (
            next(m for m in d["methods"] if m["name"] == "spend").__setitem__("sigHashType", 65),
            _cp_json(d).__setitem__("sighashFlag", 0x42),
        ),
        lambda p: (
            setattr(next(m for m in p.methods if m.name == "spend"), "sighash_type", 65),
            setattr(_cp_obj(p), "sighash_flag", 0x42),
        ),
        "the SDK signs a preimage the script rejects",
    ),
    (
        "binding-variant-bogus",
        lambda d: _cp_json(d).__setitem__("bindingVariant", "bogus"),
        lambda p: setattr(_cp_obj(p), "binding_variant", "bogus"),
        "invalid bindingVariant",
    ),
    (
        "parent-class-bogus",
        lambda d: d.__setitem__("parentClass", "Bogus"),
        lambda p: setattr(p, "parent_class", "Bogus"),
        "parentClass must be one of",
    ),
]


@pytest.mark.parametrize("probe", VALUE_PROBES, ids=[p[0] for p in VALUE_PROBES])
def test_compile_from_program_runs_required_fields_value_rules(probe) -> None:
    _, edit_json, edit_obj, want = probe
    raw = _read_ir("covenant-vault")
    doc = json.loads(raw)
    edit_json(doc)
    _expect_loader_parity(raw, doc, edit_obj, want)


def test_stateless_valid_program_matches_golden() -> None:
    art = compile_from_program(load_ir(_read_ir("covenant-vault")), disable_constant_folding=True)
    assert art.script == (_TESTS / "covenant-vault" / "expected-script.hex").read_text().strip()


def test_compile_from_program_refuses_float_constant() -> None:
    # N-131: the loader refuses float syntax while parsing; a caller-built
    # program can still carry a float in a load_const.
    raw = _read_ir("oracle-price")
    doc = json.loads(raw)
    mname, idx = next(
        (m["name"], i)
        for m in doc["methods"]
        for i, b in enumerate(m["body"])
        if b["value"]["kind"] == "load_const"
    )
    next(m for m in doc["methods"] if m["name"] == mname)["body"][idx]["value"]["value"] = 1.5

    def edit(p):
        v = next(m for m in p.methods if m.name == mname).body[idx].value
        v.raw_value = 1.5
        v.const_big_int = None
        v.const_int = None

    _expect_loader_parity(raw, doc, edit, "floating-point")


# F-0090 r3: ``validate_program`` checks the program's serialization, which
# carries a constant's RAW value (``raw_value``), while codegen reads the
# DECODED twin (``const_bool`` / ``const_int`` / ``const_string``; the rule
# modules read ``const_big_int``) and pushes 0 when it is empty. The loader
# fills the twin (``decode_constants``); a caller who builds the program with
# ``anf_program_from_dict`` alone, or edits a loaded one, may not. The object
# entry must then refuse, or compile the bytes the IR-file entry compiles for
# the same JSON -- never a different script.
#
# The probe is asm-raw-script's UnsafeSmartContract with ``unlock`` rewritten
# to two constants and a terminal raw_script OP_NUMEQUAL: no assert, so an
# undecoded constant reaches the push-0 fallback silently (``00009c`` against
# the file path's ``57579c``).
#
# Proves: compile_from_program does not emit a script that differs from the
# IR-file path's for an undecoded bigint / ByteString / bool constant, refuses
# a ``1e30`` constant, and refuses a constant whose decoded twins are
# incomplete (``const_int`` cleared, ``const_big_int`` kept: the rules and
# codegen would read different values) or disagree with the raw value.
# Does NOT prove: assert / update_prop ``value_ref`` (an undecoded one has no
# stack slot and stack lowering already fails loudly), loop ``start`` (Python
# holds it decoded only, there is no raw twin), or any other tier.

from runar_compiler.compiler import compile_from_ir_bytes  # noqa: E402
from runar_compiler.ir.types import anf_program_from_dict  # noqa: E402


def _raw_script_ir(a, b) -> str:
    return json.dumps({
        "contractName": "Anyone",
        "parentClass": "UnsafeSmartContract",
        "properties": [],
        "methods": [
            {"name": "constructor", "isPublic": False, "params": [],
             "body": [{"name": "t0", "value": {"kind": "call", "func": "super", "args": []}}]},
            {"name": "unlock", "isPublic": True, "params": [],
             "body": [
                 {"name": "t0", "value": {"kind": "load_const", "value": a}},
                 {"name": "t1", "value": {"kind": "load_const", "value": b}},
                 {"name": "t2", "value": {"kind": "raw_script", "bytes": "9c",
                                          "in_arity": 2, "out_arity": 1}},
             ]},
        ],
    })


@pytest.mark.parametrize("const", [7, "aabb", True], ids=["bigint", "bytestring", "bool"])
def test_compile_from_program_undecoded_constants(const) -> None:
    text = _raw_script_ir(const, const)
    file_hex = compile_from_ir_bytes(text.encode()).script
    program = anf_program_from_dict(json.loads(text))
    try:
        art = compile_from_program(program, disable_constant_folding=True)
    except ValueError as exc:
        assert str(exc).startswith("IR validation:"), str(exc)
        return
    assert art.script == file_hex, (
        f"compile_from_program compiled an undecoded program to {art.script}; "
        f"the IR-file entry gives {file_hex}"
    )


def test_compile_from_program_undecoded_float_constant() -> None:
    text = _raw_script_ir(7, 7).replace('"value": 7}', '"value": 1e30}', 1)
    assert "1e30" in text
    with pytest.raises(ValueError):
        load_ir(text)
    program = anf_program_from_dict(json.loads(text))
    with pytest.raises(ValueError):
        compile_from_program(program, disable_constant_folding=True)


def _edit_t0(edit):
    program = load_ir(_raw_script_ir(7, 7))
    edit(_obj_binding(program, "unlock", "t0").value)
    with pytest.raises(ValueError, match="^IR validation:"):
        art = compile_from_program(program, disable_constant_folding=True)
        pytest.fail(f"compile_from_program accepted it; emitted {art.script}")


def test_compile_from_program_refuses_incomplete_decoded_twins() -> None:
    _edit_t0(lambda v: setattr(v, "const_int", None))


def test_compile_from_program_refuses_decoded_twin_disagreeing_with_raw() -> None:
    _edit_t0(lambda v: (setattr(v, "const_int", 8), setattr(v, "const_big_int", 8)))
