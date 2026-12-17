"""F-0274 (CX-BUG-045) -- a .runar.go binding spelled ``true`` or ``false`` is
refused with the shared sentence. In Go those are predeclared constants, not
keywords, so the binding is legal Go; this tier accepted it and then read every
later ``true`` / ``false`` as the literal (``func pick(true runar.Bool)
runar.Bool { return true }`` returned the constant).

What this proves: each binding form is refused by this tier's parser with the
shared sentence; a parameter spelled ``True`` is an ordinary name.
What it does NOT prove: other tiers (see
conformance/negatives/f0274-go-predeclared-bool-shadow-parity.test.ts).
"""
from __future__ import annotations

import pytest

from runar_compiler.frontend.parser_dispatch import parse_source


def go_src(helper: str, body: str) -> str:
    return (
        'package contract\n\nimport runar "github.com/icellan/runar/packages/runar-go"\n\n'
        "type B struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n"
        f"{helper}\nfunc (c *B) Unlock(a runar.Bigint, b runar.Bool) {{\n{body}\n\trunar.Assert(a == c.K)\n}}\n"
    )


def msg(n: str) -> str:
    return (
        f"'{n}' shadows the predeclared constant '{n}'; "
        "shadowing true or false is not supported in .runar.go source, rename it"
    )


@pytest.mark.parametrize(
    "helper,body,bound",
    [
        ("\nfunc pick(true runar.Bool) runar.Bool {\n\treturn true\n}\n", "\trunar.Assert(pick(b))", "true"),
        ("", "\tfalse := b\n\trunar.Assert(false)", "false"),
        ("", "\tvar true runar.Bool = b\n\trunar.Assert(true)", "true"),
        ("", "\tfor true := 0; true < 2; true++ {\n\t\trunar.Assert(b)\n\t}", "true"),
    ],
)
def test_predeclared_binding_is_refused(helper: str, body: str, bound: str) -> None:
    messages = [e.message for e in parse_source(go_src(helper, body), "B.runar.go").errors]
    assert msg(bound) in messages, messages


def test_capitalised_true_is_an_ordinary_name() -> None:
    src = go_src("\nfunc pick(True runar.Bool) runar.Bool {\n\treturn True\n}\n", "\trunar.Assert(pick(b))")
    assert parse_source(src, "B.runar.go").errors == []


# F-0274 round 2 (review): a package-scope const, var, type or func spelled
# ``true`` / ``false`` shadows the predeclared constant for the whole file. The
# parser skipped package-scope const/var, so ``const true = false`` compiled
# with every later ``true`` read as the literal.
def _pkg(decl: str, body: str) -> str:
    return (
        'package contract\n\nimport runar "github.com/icellan/runar/packages/runar-go"\n\n'
        f"{decl}\n\n"
        "type B struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n"
        f"func (c *B) Unlock(a runar.Bigint, b runar.Bool) {{\n{body}\n\trunar.Assert(a == c.K)\n}}\n"
    )


@pytest.mark.parametrize(
    "decl,body,bound",
    [
        ("const true = false", "\trunar.Assert(true == b)", "true"),
        ("var false = true", "\trunar.Assert(false == b)", "false"),
        ("const (\n\tx    = 1\n\ttrue = false\n)", "\trunar.Assert(true == b)", "true"),
        ("func true() runar.Bool {\n\treturn false\n}", "\trunar.Assert(b)", "true"),
        ("type true = runar.Bool", "\trunar.Assert(b)", "true"),
    ],
)
def test_package_scope_predeclared_is_refused(decl: str, body: str, bound: str) -> None:
    messages = [e.message for e in parse_source(_pkg(decl, body), "B.runar.go").errors]
    assert msg(bound) in messages, messages
