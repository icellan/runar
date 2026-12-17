"""F-0687: the example conftest must give the checkout compiler precedence.

The conftest comment promises `runar_compiler` is importable "independent of
what any other collected module has already put on sys.path". It only prepended
the compiler directory when it was absent, so a directory that was already on
sys.path BEHIND another `runar_compiler` candidate kept its losing position and
`import runar_compiler` resolved to the other candidate.

Proves: in a fresh interpreter whose sys.path lists a stub `runar_compiler`
directory ahead of the already-listed checkout compiler directory, executing the
conftest makes a fresh `import runar_compiler` resolve to the checkout.
Does not prove: anything about a `runar_compiler` that was already imported
(sys.modules) before the conftest ran; that is out of scope for a path fix.
"""

import os
import subprocess
import sys
import textwrap

_HERE = os.path.dirname(os.path.abspath(__file__))
_CHECKOUT_COMPILER = os.path.abspath(os.path.join(_HERE, "..", "..", "compilers", "python"))
_CONFTEST = os.path.join(_HERE, "conftest.py")

_SCRIPT = textwrap.dedent(
    """
    import importlib.util, sys
    stub, checkout, conftest = sys.argv[1:4]
    # Stub AHEAD of the checkout directory, which is already listed.
    sys.path.insert(0, checkout)
    sys.path.insert(0, stub)
    assert sys.path.index(stub) < sys.path.index(checkout)
    spec = importlib.util.spec_from_file_location("example_conftest_under_test", conftest)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    import runar_compiler
    print(runar_compiler.__file__)
    """
)


def test_checkout_compiler_wins_over_an_earlier_candidate_already_on_sys_path(tmp_path):
    stub_pkg = tmp_path / "stub" / "runar_compiler"
    stub_pkg.mkdir(parents=True)
    (stub_pkg / "__init__.py").write_text("")

    result = subprocess.run(
        [sys.executable, "-c", _SCRIPT, str(tmp_path / "stub"), _CHECKOUT_COMPILER, _CONFTEST],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    resolved = os.path.realpath(result.stdout.strip())
    assert resolved.startswith(os.path.realpath(_CHECKOUT_COMPILER) + os.sep), resolved
