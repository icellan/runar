"""Ensure `runar_compiler` is importable for tests that exercise `compile_check`."""

import os
import sys

import pytest

import runar


_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
_COMPILER_PATH = os.path.join(_REPO_ROOT, "compilers", "python")

if _COMPILER_PATH not in sys.path:
    sys.path.insert(0, _COMPILER_PATH)


@pytest.fixture(autouse=True)
def _reset_runar_mocks():
    """A mock value that one test sets does not reach the next test (F-0977)."""
    yield
    runar.reset_mocks()
