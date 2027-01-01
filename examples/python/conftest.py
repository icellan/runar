"""Import helper for .runar.py contract files."""

import hashlib
import importlib.util
import os
import sys
from pathlib import Path

import pytest

import runar

# Ensure `runar_compiler` (compilers/python) is importable for tests that
# exercise `compile_check`, independent of what any other collected module
# has already put on sys.path. Mirrors packages/runar-py/tests/conftest.py.
_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
_COMPILER_PATH = os.path.join(_REPO_ROOT, "compilers", "python")

# Always put the checkout first: an entry that is already on sys.path but behind
# another `runar_compiler` candidate would otherwise keep its losing position.
sys.path[:] = [p for p in sys.path if p != _COMPILER_PATH]
sys.path.insert(0, _COMPILER_PATH)


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "slow: marks tests as slow (deselect with -m 'not slow')",
    )


def load_contract(file_path: str):
    """Import a .runar.py file as a Python module.

    The module is registered in sys.modules under a name derived from the
    file's resolved path, so same-named contracts in different directories do
    not displace each other (F-0492). It is registered before its code runs
    (dataclasses and similar need that); if execution raises, the registry is
    rolled back to what it held before and the original exception propagates
    (F-0493).
    """
    path = Path(file_path).resolve()
    digest = hashlib.sha256(str(path).encode("utf-8")).hexdigest()[:12]
    module_name = f"{path.stem.replace('.', '_')}_{digest}"
    spec = importlib.util.spec_from_file_location(module_name, path)
    module = importlib.util.module_from_spec(spec)
    missing = object()
    previous = sys.modules.get(module_name, missing)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        if previous is missing:
            sys.modules.pop(module_name, None)
        else:
            sys.modules[module_name] = previous
        raise
    return module


@pytest.fixture(autouse=True)
def _reset_runar_mocks():
    """A mock value that one test sets does not reach the next test (F-0977)."""
    yield
    runar.reset_mocks()
