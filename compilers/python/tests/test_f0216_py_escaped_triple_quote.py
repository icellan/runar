"""F-0216: a backslash escapes the next character in a .runar.py triple-quoted
string, as in CPython, so an escaped quote never closes it.

The string used to end at the escaped quote, and the next docstring then
swallowed the ``check_sig``. CPython's own parser is the oracle here. The other
six tiers: conformance/negatives/f0216-py-escaped-triple-quote-parity.test.ts.
"""
from __future__ import annotations

import ast

import pytest

from runar_compiler.frontend.parser_dispatch import parse_source

HEAD = '''from runar import SmartContract, PubKey, Sig, public, assert_, check_sig

class T(SmartContract):
    pk: PubKey

    def __init__(self, pk: PubKey):
        super().__init__(pk)
        self.pk = pk

    @public
    def unlock(self, sig: Sig):
'''
CHECK = "        assert_(check_sig(sig, self.pk))\n"


@pytest.mark.parametrize("doc", [
    '        """a \\""" """\n',
    '        """a\n        b \\"""\n        """\n',
    '        """a \\"\\"\\" b"""\n',
    '        """a\\\\"""\n',
])
def test_the_check_after_the_docstring_stays(doc):
    src = HEAD + doc + CHECK + '        """# end"""\n'
    method = ast.parse(src).body[1].body[-1]
    calls = [s for s in method.body if isinstance(s.value, ast.Call)]
    result = parse_source(src, "T.runar.py")
    assert result.error_strings() == []
    assert len(result.contract.methods[0].body) == len(calls) == 1


def test_an_escaped_quote_is_not_the_closing_one():
    src = HEAD + '        """a \\"""\n' + CHECK
    with pytest.raises(SyntaxError):
        ast.parse(src)
    assert "unterminated string literal" in parse_source(src, "T.runar.py").error_strings()[0]
