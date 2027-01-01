"""F-0218 -- TypeScript allows no line break before a postfix ``++`` / ``--``
or between ``return`` and its value.

This tier dropped line breaks, so ``this.last = a`` followed by a line
``++this.uses`` parsed as ``this.last = a++; this.uses``: the increment was
lost and a use-limited covenant could be spent past its limit.

Proves: each semicolon-free source compiles to the hex of the same source
written with semicolons (a line break inside a comment counts), and
``return`` followed by a line break returns nothing.
Does not prove: the other tiers
(conformance/negatives/f0218-ts-line-break-restricted-productions-parity.test.ts).
"""

import pytest

from runar_compiler.compiler import compile_from_source_str_with_result


def _hex(body: str, helper: str = "") -> str:
    src = (
        "import { StatefulSmartContract, assert } from 'runar-lang'\n"
        "class Uses extends StatefulSmartContract {\n"
        "  last: bigint\n  uses: bigint\n"
        "  constructor(last: bigint, uses: bigint) { super(last, uses); this.last = last; this.uses = uses }\n"
        f"{helper}"
        f"  public use(a: bigint) {{\n{body}\n  }}\n}}\n"
    )
    r = compile_from_source_str_with_result(src, "Uses.runar.ts")
    if not r.success:
        raise ValueError("; ".join(d.message for d in r.diagnostics))
    return r.script_hex


@pytest.mark.parametrize("op", ["++", "--"])
@pytest.mark.parametrize("gap", ["\n    ", " /* c\n */ ", " // c\n    "])
def test_line_break_ends_the_statement_before_increment(op, gap):
    tail = "\n    assert(this.uses <= 3n)"
    want = _hex(f"    this.last = a;\n    {op}this.uses;{tail};")
    assert _hex(f"    this.last = a{gap}{op}this.uses{tail}") == want


def test_postfix_on_the_operand_line_still_binds():
    tail = "\n    assert(this.uses <= 3n)"
    assert _hex(f"    this.uses++\n    this.last = a{tail}") == _hex(f"    this.uses++;\n    this.last = a;{tail};")


def test_return_does_not_take_a_value_from_the_next_line():
    helper = "  private f(a: bigint): bigint {\n    return%sa + 1n\n  }\n"
    body = "    this.last = this.f(a)\n    assert(this.uses <= 3n)"
    assert _hex(body, helper % " ")
    with pytest.raises(ValueError, match="expression value has no effect"):
        _hex(body, helper % "\n    ")
