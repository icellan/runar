"""Registry behaviour of conftest.load_contract (F-0696).

Mirrors examples/python/test_conftest_loader.py (F-0492, F-0493).

Proves: a load whose module-level code raises propagates the original
exception and leaves no entry behind; a failed reload of a file that had loaded
successfully restores that earlier entry; two same-named contract files in
different directories keep distinct sys.modules entries.
Does not prove anything about contract semantics.
"""
import sys
from pathlib import Path

import pytest

from conftest import load_contract


def _registered_for(path: Path):
    """Every sys.modules key whose module was loaded from `path`."""
    target = str(path.resolve())
    return [
        key for key, mod in list(sys.modules.items())
        if getattr(mod, "__file__", None) == target
    ]


def test_failed_load_leaves_no_partial_module_registered(tmp_path):
    bad = tmp_path / "ExplodesAtImport_f0696.runar.py"
    bad.write_text("raise RuntimeError('boom at module scope')\n")

    with pytest.raises(RuntimeError, match="boom at module scope"):
        load_contract(str(bad))

    assert _registered_for(bad) == []


def test_failed_reload_restores_the_previous_registry_entry(tmp_path):
    f = tmp_path / "Reloaded_f0696.runar.py"
    f.write_text("GOOD = True\n")
    good = load_contract(str(f))
    try:
        assert sys.modules[good.__name__] is good

        f.write_text("raise RuntimeError('second version is broken')\n")
        with pytest.raises(RuntimeError, match="second version is broken"):
            load_contract(str(f))

        assert sys.modules[good.__name__] is good
        assert good.GOOD is True
    finally:
        sys.modules.pop(good.__name__, None)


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
