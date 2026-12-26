"""F-0458 (CL-BUG-374): the string of a .runar.java ``new BigInteger(str[, radix])`` is
one optional sign and one or more ASCII digits of the radix, as
java.math.BigInteger reads it (which also takes non-ASCII digits; no tier does).
This tier used int(), which also takes white space, ``_``, non-ASCII digits and a
prefix that matches the radix.

What this proves, for this tier: the listed strings are refused with a ``cannot
parse`` diagnostic, and signed, upper-case and leading-zero strings keep their
value. What it does not prove: the other tiers and the emitted script
(conformance/negatives/f0458-java-biginteger-string-digits-parity.test.ts).
"""

from __future__ import annotations

import pytest

from runar_compiler.frontend.parser_dispatch import parse_source

SRC = """\
import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import java.math.BigInteger;
import static runar.lang.Builtins.assertThat;
class Probe extends SmartContract {
    @Public
    void unlock(BigInteger r) { assertThat(r == new BigInteger(ARGS)); }
}
"""


def parse(args: str):
    return parse_source(SRC.replace("ARGS", args), "Probe.runar.java")


@pytest.mark.parametrize(
    "args",
    [
        '"0x10"',
        '"0b11"',
        '"0o17"',
        '"12L"',
        '""',
        '" 16 "',
        '"1_6"',
        '"_5"',
        '"5_"',
        '"0x1f", 16',
        '"0b101", 2',
        '"0o17", 8',
        '"f_f", 16',
        '"\u0661\u0662"',
        '"\uff11\uff12", 16',
        '"\\u0031", 36',
        '"\\b1", 16',
    ],
)
def test_refused(args: str) -> None:
    errors = [e.message for e in parse(args).errors]
    assert any("cannot parse 'new BigInteger(" in m for m in errors), errors


@pytest.mark.parametrize(
    "args,value",
    [
        ('"16"', 16),
        ('"012"', 12),
        ('"+5"', 5),
        ('"-5"', -5),
        ('"FF", 16', 255),
        ('"0b1", 16', 177),
        ('"-ff", 16', -255),
        ('"-101", 2', -5),
        ('"-z", 36', -35),
        ('"-123456789012345678901234567890"', -123456789012345678901234567890),
    ],
)
def test_accepted(args: str, value: int) -> None:
    result = parse(args)
    assert not result.errors
    assert result.contract.methods[0].body[0].expr.args[0].right.value == value
