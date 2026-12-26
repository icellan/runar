"""F-0481 (CL-BUG-459): everything after a top-level OP_RETURN is data, never
executed, but the analyzers matched OP_IF/OP_ENDIF and looked for OP_CHECKSIG
in it. A data byte 0x63 gave a false UNBALANCED_IF_ENDIF and lost every path;
a data byte 0xac hid a missing signature check.

Proves: control flow and signature opcodes after a top-level OP_RETURN do not
count, the unreachable opcodes are still reported, and an OP_RETURN inside an
OP_IF does not end the script.
"""

import pytest

from runar.analyzer import analyze_script


def _codes(script):
    return [f.code for f in analyze_script(script).findings]


@pytest.mark.parametrize("script", ["51ac6a63", "6a68", "6a67", "51635168ac6a6363"])
def test_control_flow_in_the_data_is_balanced(script):
    assert "UNBALANCED_IF_ENDIF" not in _codes(script)


def test_the_data_adds_no_path_and_no_signature_check():
    assert len(analyze_script("516a635168").paths) == 1
    assert not analyze_script("516aac").paths[0].has_check_sig
    assert {"NO_SIG_CHECK", "UNREACHABLE_AFTER_RETURN"} <= set(_codes("516aac"))


def test_return_inside_an_if_does_not_end_the_script():
    assert "UNBALANCED_IF_ENDIF" in _codes("636a63")
    assert analyze_script("636a68ac").paths[0].has_check_sig
