"""Import helper for .runar.py contract files."""

import hashlib
import importlib.util
import os
import sys
from pathlib import Path

import pytest

# Ensure `runar_compiler` (compilers/python) is importable for tests that
# exercise `compile_check`, independent of what any other collected module
# has already put on sys.path. Mirrors packages/runar-py/tests/conftest.py.
_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
_COMPILER_PATH = os.path.join(_REPO_ROOT, "compilers", "python")

if _COMPILER_PATH not in sys.path:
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
    not displace each other (F-0492).
    """
    path = Path(file_path).resolve()
    digest = hashlib.sha256(str(path).encode("utf-8")).hexdigest()[:12]
    module_name = f"{path.stem.replace('.', '_')}_{digest}"
    spec = importlib.util.spec_from_file_location(module_name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module
