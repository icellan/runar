"""F-1177 (CL-DOC-145): the README API reference disagreed with the code it documents.

Every ``#### `name(args) -> ret` `` heading in README.md whose name is a plain
function exported by ``runar`` must list the parameter names, in order, that
``inspect.signature`` reports, and (when both sides state one) the same return
type. The prose checks pin the semantics the finding listed: ``mul_div``
truncates toward zero, ``percent_of`` divides by 10000 (basis points),
``divmod_`` returns the quotient only, ``find_last_op_return`` finds the first
OP_RETURN, ``blake3_compress`` returns bytes, the 192/256 SLH-DSA sets are not
FIPS 205, and ``addRawOutput`` is folded into hashOutputs.

Proves: heading signatures match the code on parameter names and return type
for every function heading the parser can read, and the stale phrases are gone.
Does not prove: parameter types or defaults, headings written as ``name(...)``
or grouped with ``/`` aliases that carry no argument list, or prose beyond the
phrases checked.
"""
import inspect
import os
import re

import runar

README = os.path.join(os.path.dirname(__file__), "..", "README.md")
with open(README, encoding="utf-8") as _f:
    TEXT = _f.read()

HEADING = re.compile(r"^#### (.+)$", re.M)
SEGMENT = re.compile(r"`([^`]+)`")
CALL = re.compile(r"^(\w+)\((.*)\)(?:\s*->\s*(.+))?$")


def _split_params(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch in "[(":
            depth += 1
        elif ch in "])":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur)
    return [p.strip() for p in out]


def _param_name(p):
    return re.split(r"[:=]", p, maxsplit=1)[0].strip().lstrip("*")


def _norm_type(t):
    t = str(t).strip().strip("'\"")
    t = re.sub(r"<class '([^']+)'>", r"\1", t)
    t = re.sub(r"\b(?:\w+\.)+(\w+)", r"\1", t)
    return t.replace(" ", "")


def _headings():
    for m in HEADING.finditer(TEXT):
        for seg in SEGMENT.findall(m.group(1)):
            c = CALL.match(seg.strip())
            if not c:
                continue
            name, params, ret = c.group(1), c.group(2), c.group(3)
            if "..." in params:
                continue
            fn = getattr(runar, name, None)
            if fn is None or not inspect.isfunction(fn):
                continue
            yield name, params, ret, fn


def test_lint_finds_headings():
    # Guard against a vacuous pass if the README format changes.
    assert len(list(_headings())) >= 40


def test_heading_parameter_names_match_inspect_signature():
    bad = []
    for name, params, _ret, fn in _headings():
        doc = [n for n in (_param_name(p) for p in _split_params(params)) if n]
        real = list(inspect.signature(fn).parameters)
        if doc != real:
            bad.append(f"{name}: README {doc} != code {real}")
    assert not bad, "\n".join(bad)


def test_heading_return_types_match_inspect_signature():
    bad = []
    for name, _params, ret, fn in _headings():
        ann = inspect.signature(fn).return_annotation
        if ret is None or ann is inspect.Signature.empty:
            continue
        if _norm_type(ret) != _norm_type(ann):
            bad.append(f"{name}: README -> {ret} != code -> {ann}")
    assert not bad, "\n".join(bad)


def _flat():
    return re.sub(r"\s+", " ", TEXT)


def test_stale_semantics_are_gone():
    t = _flat()
    for phrase in [
        "(a*b)//c",
        "(value*percent)//100",
        "ec_mod_reduce(x)",
        "Real FIPS 205",
        "computes the OP_PUSH_TX signature",
        "Find the last OP_RETURN",
        "Not part of the continuation hash",
    ]:
        assert phrase not in t, phrase
