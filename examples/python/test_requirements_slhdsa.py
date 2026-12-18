"""F-0854: the examples/python requirements must install the optional ``slh-dsa``
package so the SLH-DSA example tests run instead of skipping.

The SPHINCSWallet tests (valid spend, tampered signature, wrong message,
multiple messages) and the naive-INSECURE anyone-can-spend test are gated on
``runar.slhdsa_impl._HAS_SLHDSA`` and skip silently without the package. CI
installs it by hand (``pip install pytest slh-dsa bsv-sdk``), but a local
``pip install -r requirements.txt`` did not, so the only positive SPHINCSWallet
spend never ran for a developer following the documented setup.

Proves: requirements.txt names ``slh-dsa`` (any version specifier).
Does not prove: that the package installs on a given platform, or that the
gated tests pass; those run in CI and in a venv built from this file.
"""
import re
from pathlib import Path

REQUIREMENTS = Path(__file__).parent / "requirements.txt"


def _requirement_names(text: str) -> set[str]:
    names = set()
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", line)
        if m:
            names.add(m.group(0).lower().replace("_", "-"))
    return names


def test_requirements_install_the_slh_dsa_package():
    names = _requirement_names(REQUIREMENTS.read_text())
    assert "slh-dsa" in names, (
        "examples/python/requirements.txt does not list slh-dsa, so a local "
        "`pip install -r requirements.txt` run silently skips the SLH-DSA example "
        f"tests; found: {sorted(names)}"
    )
