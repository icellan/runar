"""F-0183 (CL-BUG-142): .runar.rs and .runar.move block comments nest, as in
rustc and the Move compiler.

Pre-fix, both lexers ended a block comment at the first ``*/``. A method
commented out around an inner comment (``/* x /* y */ <method> */``) was
lexed as live code and became a public spending entry point; with an
``assert!(true)`` body it compiled to an always-true dispatch arm in every
tier. An unclosed ``/*`` was accepted silently.

What this proves: the commented-out ``debug`` method is not in the parsed
method list on either surface (only ``unlock`` is), with no errors; boundary
shapes (``/*/``, ``/**/``, a ``/*`` inside a line comment) lex as rustc does;
an unclosed comment is refused with "unterminated block comment" at the line
and 0-based column of the outermost ``/*``.
What it does not prove: the emitted bytes and the other six tiers
(conformance/negatives/f0183-nested-block-comment-parity.test.ts pins those
against the control contract, fold ON and OFF).
"""

from __future__ import annotations

import pytest

from runar_compiler.frontend.parser_dispatch import parse_source

MSG = "unterminated block comment"

RS_HEAD = """use runar::prelude::*;
#[runar::contract]
pub struct RsNest2 {
    #[readonly]
    pub pk: PubKey,
}
impl RsNest2 {
    pub fn unlock(&self, sig: &Sig) {
        assert!(check_sig(sig, self.pk));
    }
}
"""

RS_DEBUG = """impl RsNest2 {
    pub fn debug(&self) {
        assert!(true);
    }
}
"""


def mv(inner: str) -> str:
    return (
        """module MvNest {
    use runar::types::{PubKey, Sig};
    use runar::crypto::{check_sig};

    struct MvNest {
        pk: PubKey,
    }

    public fun unlock(contract: &MvNest, sig: Sig) {
        assert!(check_sig(sig, contract.pk), 0);
    }
"""
        + inner
        + "}\n"
    )


MV_DEBUG = """    public fun debug(contract: &MvNest) {
        assert!(true, 0);
    }
"""

HIDDEN = {
    "rs probe": (RS_HEAD + "/* disabled /* nested */\n" + RS_DEBUG + "// */\n", "RsNest2.runar.rs"),
    "rs three deep": (RS_HEAD + "/* a /* b /* c */ d */\n" + RS_DEBUG + "*/\n", "RsNest2.runar.rs"),
    "rs doc comment": (RS_HEAD + "/** doc /* inner */\n" + RS_DEBUG + "*/\n", "RsNest2.runar.rs"),
    "rs /*/ opens": (RS_HEAD + "/* /*/ */\n" + RS_DEBUG + "*/\n", "RsNest2.runar.rs"),
    "rs /**/ closed": ("/**/" + RS_HEAD + "/***/\n", "RsNest2.runar.rs"),
    "rs // in block": (RS_HEAD + "/* // */\n", "RsNest2.runar.rs"),
    "move probe": (mv("    /* disabled /* nested */\n" + MV_DEBUG + "    // */\n"), "MvNest.runar.move"),
    "move /*/ opens": (mv("    /* /*/ */\n" + MV_DEBUG + "    */\n"), "MvNest.runar.move"),
}


@pytest.mark.parametrize("name", list(HIDDEN))
def test_nested_comment_hides_method(name: str) -> None:
    src, file = HIDDEN[name]
    r = parse_source(src, file)
    assert [e.format_message() for e in r.errors] == []
    assert [m.name for m in r.contract.methods] == ["unlock"]


def test_line_comment_opener_is_not_a_comment() -> None:
    r = parse_source(RS_HEAD + "// /* not an opener\n" + RS_DEBUG, "RsNest2.runar.rs")
    assert [e.format_message() for e in r.errors] == []
    assert [m.name for m in r.contract.methods] == ["unlock", "debug"]


UNTERMINATED = {
    "rs plain": (RS_HEAD + "/* tail", "RsNest2.runar.rs", "12:0"),
    "rs one level open": (RS_HEAD + "/* a /* b */\n", "RsNest2.runar.rs", "12:0"),
    "rs lone opener": (RS_HEAD + "/*", "RsNest2.runar.rs", "12:0"),
    "rs in a body": (RS_HEAD.replace("assert!(check_sig", "/* assert!(check_sig", 1), "RsNest2.runar.rs", "9:8"),
    "move plain": (mv("") + "/* tail", "MvNest.runar.move", "13:0"),
    "move one level open": (mv("") + "/* a /* b */\n", "MvNest.runar.move", "13:0"),
    "move in a body": (mv("").replace("assert!(check_sig", "/* assert!(check_sig", 1), "MvNest.runar.move", "10:8"),
}


@pytest.mark.parametrize("name", list(UNTERMINATED))
def test_unterminated_block_comment_is_refused(name: str) -> None:
    src, file, at = UNTERMINATED[name]
    errs = [e.format_message() for e in parse_source(src, file).errors]
    assert f"{file}:{at}: {MSG}" in errs, errs
