"""F-0272 (CX-BUG-039) -- a .runar.go parameter or local whose camelCase name
equals the method receiver's is refused at the binding.

Selector resolution compares against one method-wide receiver name, so
``c := a + 1; runar.Assert(c.K == 2)`` inside a branch compiled as a read of
the contract property K.

What this proves: every binding form (``:=``, ``var``, ``for`` initializer,
parameter, the case-folded spelling ``C``) is refused by this tier's parser
with the shared sentence; a renamed binding is not.
What it does NOT prove: other tiers (see
conformance/negatives/f0272-go-receiver-shadow-parity.test.ts).
"""
from __future__ import annotations

import pytest

from runar_compiler.frontend.parser_dispatch import parse_source


def go_src(sig: str, body: str) -> str:
    return (
        'package contract\n\nimport runar "github.com/icellan/runar/packages/runar-go"\n\n'
        "type Shadow struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n"
        f"func (c *Shadow) Unlock({sig}) {{\n{body}\n\trunar.Assert(c.K == a)\n}}\n"
    )


def msg(name: str) -> str:
    return (
        f"'{name}' shadows the method receiver 'c' (names are compared after camelCase conversion); "
        "shadowing the receiver is not supported in .runar.go source, rename it"
    )


@pytest.mark.parametrize(
    "sig,body,bound",
    [
        ("a runar.Bigint", "\tif a > 0 {\n\t\tc := a + 1\n\t\trunar.Assert(c.K == 2)\n\t}", "c"),
        ("a runar.Bigint", "\tif a > 0 {\n\t\tC := a + 1\n\t\trunar.Assert(C == 2)\n\t}", "C"),
        ("a runar.Bigint", "\tif a > 0 {\n\t\tvar c runar.Bigint = a\n\t\trunar.Assert(c == 2)\n\t}", "c"),
        ("a runar.Bigint", "\tfor c := 0; c < 2; c++ {\n\t\trunar.Assert(a == a)\n\t}", "c"),
        ("a runar.Bigint, C runar.Bigint", "\trunar.Assert(C == 2)", "C"),
    ],
)
def test_receiver_shadow_is_refused(sig: str, body: str, bound: str) -> None:
    messages = [e.message for e in parse_source(go_src(sig, body), "Shadow.runar.go").errors]
    assert msg(bound) in messages, messages


def test_renamed_binding_is_accepted() -> None:
    src = go_src("a runar.Bigint", "\tif a > 0 {\n\t\tx := a + 1\n\t\trunar.Assert(x == 2)\n\t}")
    assert parse_source(src, "Shadow.runar.go").errors == []


# F-0272 round 2: a named result is a binding like a parameter. Before this,
# ``func (c *P) pick(x runar.Bigint) (C runar.Bigint) { return C.K }`` compiled
# in this tier as a read of the contract property (76007b9c77).
def _named_result_src(results: str, body: str) -> str:
    return (
        'package contract\n\nimport runar "github.com/icellan/runar/packages/runar-go"\n\n'
        "type P struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n"
        "func (c *P) Unlock(a runar.Bigint) {\n\trunar.Assert(c.pick(a) == a)\n}\n\n"
        f"func (c *P) pick(x runar.Bigint) {results} {{\n\t{body}\n}}\n"
    )


@pytest.mark.parametrize("results,body", [("(C runar.Bigint)", "return C.K"), ("(C runar.Bigint)", "return x")])
def test_named_result_shadowing_the_receiver_is_refused(results: str, body: str) -> None:
    messages = [e.message for e in parse_source(_named_result_src(results, body), "P.runar.go").errors]
    assert msg("C") in messages, messages
