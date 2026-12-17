"""Host annotation resolution for the NIST point-type Python fixtures.

F-0500 / F-0501: the P-256 and P-384 fixtures annotate parameters and
properties with `P256Point` / `P384Point` without importing them. On
CPython 3.14+ (deferred annotations) the module still loads, but resolving the
public method type hints raises NameError; on earlier versions the module does
not load at all.

The fixtures cannot be imported against the real `runar` package: they import
p256_*/p384_* functions the Python runtime does not expose as host functions
(see test_p256_primitives.py). So this test loads each fixture against a proxy
of `runar` that delegates every name the package really has and answers any
other name with a placeholder callable. Names the fixture must get from the
package (the point types) therefore still come from the real package: a missing
import still raises NameError.

Proves: every annotation on the contract's public methods and properties
resolves, and the point-typed ones resolve to the SDK's point type.
Does not prove: that the stubbed p256_*/p384_* functions run natively, nor
anything about the compiled script (covered by compile_check and conformance).
"""
import inspect
import sys
import types
import typing
from pathlib import Path

import pytest

import runar
from conftest import load_contract

HERE = Path(__file__).parent

# (fixture dir, file, contract class, SDK type that must resolve)
POINT_FIXTURES = [
    ("p256-encode-negate", "P256EncodeNegate.runar.py", "P256EncodeNegate", "P256Point"),
    ("p256-primitives", "P256Primitives.runar.py", "P256Primitives", "P256Point"),
    ("p384-encode-negate", "P384EncodeNegate.runar.py", "P384EncodeNegate", "P384Point"),
    ("p384-primitives", "P384Primitives.runar.py", "P384Primitives", "P384Point"),
]


class _RunarProxy(types.ModuleType):
    def __getattr__(self, name):
        try:
            return getattr(runar, name)
        except AttributeError:
            if name.startswith("__"):
                raise
            return lambda *a, **k: None


def _load_against_proxy(monkeypatch, dirname, filename):
    monkeypatch.setitem(sys.modules, "runar", _RunarProxy("runar"))
    return load_contract(str(HERE / dirname / filename))


@pytest.mark.parametrize("dirname,filename,cls_name,type_name", POINT_FIXTURES)
def test_public_method_and_property_annotations_resolve(
    monkeypatch, dirname, filename, cls_name, type_name
):
    module = _load_against_proxy(monkeypatch, dirname, filename)
    cls = getattr(module, cls_name)
    sdk_type = getattr(runar, type_name)

    typing.get_type_hints(cls)  # property annotations
    point_params = 0
    for name, fn in inspect.getmembers(cls, inspect.isfunction):
        if name.startswith("_"):
            continue
        hints = typing.get_type_hints(fn)  # raises NameError if a name is unbound
        point_params += sum(1 for h in hints.values() if h is sdk_type)
    assert point_params > 0, f"{cls_name} has no {type_name}-typed parameter to resolve"
