"""Test fixtures: load the contract .runar.py file as a Python module."""

import hashlib
import importlib.util
import sys
from pathlib import Path


def load_contract(file_path: str):
    """Import a .runar.py file as a Python module.

    The module is registered in sys.modules under a name derived from the
    file's resolved path, so same-named contracts in different directories do
    not displace each other. It is registered before its code runs (dataclasses
    and similar need that); if execution raises, the registry is rolled back to
    what it held before and the original exception propagates (F-0696; same
    shape as examples/python/conftest.py, F-0492/F-0493).
    """
    path = Path(file_path).resolve()
    digest = hashlib.sha256(str(path).encode("utf-8")).hexdigest()[:12]
    module_name = f"{path.stem.replace('.', '_')}_{digest}"
    spec = importlib.util.spec_from_file_location(module_name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to build importlib spec for {path}")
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
