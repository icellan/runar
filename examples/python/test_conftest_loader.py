"""Registry behaviour of conftest.load_contract (F-0492).

Proves: two same-named contract files in different directories keep distinct
sys.modules entries, each pointing at its own module. Does not prove anything
about contract semantics.
"""
import sys

from conftest import load_contract


def test_same_filename_in_different_directories_keeps_distinct_registry_entries(tmp_path):
    a_dir, b_dir = tmp_path / "a", tmp_path / "b"
    a_dir.mkdir()
    b_dir.mkdir()
    a_file = a_dir / "sample.runar.py"
    b_file = b_dir / "sample.runar.py"
    a_file.write_text("WHO = 'a'\n")
    b_file.write_text("WHO = 'b'\n")

    mod_a = load_contract(str(a_file))
    mod_b = load_contract(str(b_file))
    try:
        assert mod_a.WHO == "a" and mod_b.WHO == "b"
        assert mod_a.__name__ != mod_b.__name__
        assert sys.modules[mod_a.__name__] is mod_a
        assert sys.modules[mod_b.__name__] is mod_b
    finally:
        sys.modules.pop(mod_a.__name__, None)
        sys.modules.pop(mod_b.__name__, None)
