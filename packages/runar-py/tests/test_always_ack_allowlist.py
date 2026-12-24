"""Testing-gap remediation Phase A5 (Python tier): machine-checked gate on the
always-ack ``MockProvider`` escape hatches (``MockProvider.always_ack``,
``disable_broadcast_validation()``, ``enable_broadcast_validation(False)``).

A test file may only use one of those escape hatches if it has a matching entry
in ``always_ack_allowlist.json``. Enforced in BOTH directions: it fails on
unlisted always-ack usage (someone quietly re-disabling the fund-safety net)
AND on stale entries (a file that no longer needs always-ack, or that was
deleted) — so the list can only shrink.

Mirrors ``packages/runar-sdk/src/__tests__/always-ack-allowlist.test.ts``,
``packages/runar-go/always_ack_allowlist_test.go``,
``packages/runar-rs/tests/always_ack_allowlist.rs`` and
``packages/runar-rb/spec/sdk/always_ack_allowlist_spec.rb``.

Known gaps (F-0082). The scan parses with ``ast``, so it cannot lose sync.
Helper tracking covers ONLY top-level named functions (``def``) called by name,
in the same file or imported (``from m import f``, ``import m as a``,
``from . import m``), plus pytest fixtures defined in the same file or a
``conftest.py`` in the file's directory or above and received as a parameter.
These are NOT tracked, so a file that opts out through them is not flagged:
  - module-level constants or lambdas (``PROV = MockProvider(...)``,
    ``mk = lambda: ...``) and class members (``@staticmethod`` helpers, a base
    class ``setup_method`` inherited by a test class) defined in another file;
  - fixtures renamed with ``@pytest.fixture(name=...)``, requested through
    ``@pytest.mark.usefixtures("...")``, or loaded through ``pytest_plugins``;
  - ``from x import *``, ``importlib.import_module``, ``exec``, names built at
    run time (``'always' + '_ack'``), monkeypatching ``_validate_broadcast``,
    and subclasses or hand-rolled providers that override ``broadcast``;
  - ``functools.partial(MockProvider, 'testnet')(False)`` and other
    higher-order wrappers that pass the positional opt-out later.
A file that does not parse is checked by the regex only.
"""

from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
ALLOWLIST_PATH = PACKAGE_ROOT / 'always_ack_allowlist.json'
SELF_REL = 'tests/test_always_ack_allowlist.py'
VALID_CATEGORIES = {'structure-only', 'negative-api', 'fixture-shape', 'pending-a3'}

# Call-site patterns only. The DEFINITIONS live in runar/sdk/provider.py; the
# scan walks the whole package but excludes that file explicitly (PROVIDER_REL),
# so the provider is never self-referentially allowlisted.
ALWAYS_ACK_PATTERN = re.compile(
    r'MockProvider\.always_ack'
    r'|\.disable_broadcast_validation\(\)'
    r'|\.enable_broadcast_validation\(\s*False\s*\)'
)


def _allowlist() -> list[dict]:
    return json.loads(ALLOWLIST_PATH.read_text())['entries']


# F-0082: the regex alone missed the constructor opt-out, field writes,
# aliases, getattr/setattr by name, and helpers defined in one file and called
# from another. The AST checks below catch those; the regex stays so the
# scan is a superset of what it was.
PROVIDER_REL = 'runar/sdk/provider.py'
SKIP_DIRS = {'.venv', 'venv', '.git', '__pycache__', 'build', 'dist', 'node_modules', '.pytest_cache'}
HATCH_NAMES = {'always_ack', 'disable_broadcast_validation'}
FLAG_NAMES = {'validate_broadcasts', '_validate_broadcasts'}
DYNAMIC_NAMES = HATCH_NAMES | FLAG_NAMES | {'enable_broadcast_validation'}

# MAX_ALLOWLIST_ENTRIES ratchet, as in the TS tier: lower it when an entry is
# removed, never raise it to admit a new one.
MAX_ALLOWLIST_ENTRIES = 8


def _is_true(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _callee_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _direct_hit(node: ast.AST, providers: frozenset[str] = frozenset({'MockProvider'})) -> bool:
    """True when the subtree opts out of broadcast validation by itself.
    ``providers`` holds every name bound to MockProvider or a subclass of it."""
    for n in ast.walk(node):
        if isinstance(n, ast.Attribute) and n.attr in HATCH_NAMES:
            return True
        if isinstance(n, ast.Name) and n.id in HATCH_NAMES:
            return True
        if isinstance(n, ast.alias) and n.name in HATCH_NAMES:
            return True
        # getattr(MockProvider, 'always_ack'), setattr(p, '_validate_broadcasts', ..),
        # MockProvider(**{'validate_broadcasts': False})
        if isinstance(n, ast.Constant) and n.value in DYNAMIC_NAMES:
            return True
        # `super().__init__('testnet', False)` inside a provider subclass
        if isinstance(n, ast.ClassDef) and any(_callee_name(b) in providers for b in n.bases):
            for c in ast.walk(n):
                if (
                    isinstance(c, ast.Call)
                    and _callee_name(c.func) == '__init__'
                    and isinstance(c.func.value, ast.Call)
                    and _callee_name(c.func.value.func) == 'super'
                    and len(c.args) >= 2
                    and not _is_true(c.args[1])
                ):
                    return True
        if isinstance(n, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            if any(isinstance(t, ast.Attribute) and t.attr in FLAG_NAMES for t in targets):
                return True
        if isinstance(n, ast.Call):
            name = _callee_name(n.func)
            if any(k.arg in FLAG_NAMES and not _is_true(k.value) for k in n.keywords):
                return True
            if name in providers and len(n.args) >= 2 and not _is_true(n.args[1]):
                return True
            # `MockProvider.__init__(self, 'testnet', False)`
            if (
                name == '__init__'
                and isinstance(n.func, ast.Attribute)
                and _callee_name(n.func.value) in providers
                and len(n.args) >= 3
                and not _is_true(n.args[2])
            ):
                return True
            # `*args` / `**kwargs` into a provider: cannot be proved to pass True
            if name in providers and (
                any(isinstance(a, ast.Starred) for a in n.args) or any(k.arg is None for k in n.keywords)
            ):
                return True
            if name == 'enable_broadcast_validation':
                if n.args and not _is_true(n.args[0]):
                    return True
                if any(not _is_true(k.value) for k in n.keywords):
                    return True
    return False


def _module_suffixes(rel: str) -> list[str]:
    """Dotted names a file can be imported under: tests/foo.py is importable
    as ``foo`` (tests/ is on sys.path) and as ``tests.foo``."""
    parts = rel[: -len('.py')].split('/')
    if parts[-1] == '__init__':
        parts = parts[:-1]
    return ['.'.join(parts[i:]) for i in range(len(parts))]


def _provider_names(trees: dict[str, ast.Module]) -> frozenset[str]:
    """MockProvider, every import or assignment alias of it and every subclass
    of either (package-wide: a subclass defined in one file is used from another)."""
    names = {'MockProvider'}
    while True:
        more = set(names)
        for tree in trees.values():
            for n in ast.walk(tree):
                if isinstance(n, ast.ImportFrom):
                    more |= {a.asname for a in n.names if a.name in names and a.asname}
                elif isinstance(n, ast.ClassDef) and any(_callee_name(b) in names for b in n.bases):
                    more.add(n.name)
                elif isinstance(n, ast.Assign) and isinstance(n.value, (ast.Name, ast.Attribute)) \
                        and _callee_name(n.value) in names:
                    # F-0082 r3: `MP = MockProvider` / `MP = pr.MockProvider`
                    more |= {t.id for t in n.targets if isinstance(t, ast.Name)}
        if more == names:
            return frozenset(names)
        names = more


def _is_fixture(f: ast.AST) -> bool:
    return any('fixture' in ast.unparse(d) for d in getattr(f, 'decorator_list', []))


def _params(f: ast.AST) -> set[str]:
    a = f.args
    return {x.arg for x in a.posonlyargs + a.args + a.kwonlyargs}


def _files_using_always_ack() -> set[str]:
    found = set()
    trees: dict[str, ast.Module] = {}
    for path in sorted(PACKAGE_ROOT.rglob('*.py')):
        rel = path.relative_to(PACKAGE_ROOT).as_posix()
        if rel in (SELF_REL, PROVIDER_REL) or rel.split('/')[0] in SKIP_DIRS:
            continue
        text = path.read_text()
        if ALWAYS_ACK_PATTERN.search(text):
            found.add(rel)
        try:
            trees[rel] = ast.parse(text)
        except SyntaxError:
            continue
    providers = _provider_names(trees)
    for rel, tree in trees.items():
        if _direct_hit(tree, providers):
            found.add(rel)

    by_module: dict[str, list[str]] = {}
    for rel in trees:
        for name in _module_suffixes(rel):
            by_module.setdefault(name, []).append(rel)

    # Top-level functions that hand out an always-ack provider, closed over
    # calls into other such functions, in this file or imported from another.
    ack_funcs: dict[str, set[str]] = {
        rel: {
            f.name
            for f in tree.body
            if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)) and _direct_hit(f, providers)
        }
        for rel, tree in trees.items()
    }

    def imported_ack(rel: str) -> tuple[set[str], dict[str, list[str]]]:
        """(names bound to an always-ack helper, module alias -> its files)."""
        names, modules = set(), {}
        for n in ast.walk(trees[rel]):
            if isinstance(n, ast.ImportFrom) and not n.module and n.level:
                # `from . import mod` / `from .. import mod`: a sibling module
                base = rel.split('/')[:-1]
                base = base[: len(base) - (n.level - 1)] if n.level > 1 else base
                for a in n.names:
                    sub = by_module.get('.'.join(base + [a.name]))
                    if sub:
                        modules[a.asname or a.name] = sub
            elif isinstance(n, ast.ImportFrom) and n.module:
                for a in n.names:
                    if any(a.name in ack_funcs[src] for src in by_module.get(n.module, [])):
                        names.add(a.asname or a.name)
                    sub = by_module.get(f'{n.module}.{a.name}')
                    if sub:
                        modules[a.asname or a.name] = sub
            elif isinstance(n, ast.Import):
                for a in n.names:
                    if a.name in by_module:
                        modules[a.asname or a.name] = by_module[a.name]
        return names, modules

    def uses(node: ast.AST, rel: str, names: set[str], modules: dict[str, list[str]]) -> bool:
        for n in ast.walk(node):
            if isinstance(n, ast.Name) and (n.id in names or n.id in ack_funcs[rel]):
                return True
            if isinstance(n, ast.Attribute):
                srcs = modules.get(ast.unparse(n.value), [])
                if any(n.attr in ack_funcs[src] for src in srcs):
                    return True
        return False

    def fixtures(rel: str) -> set[str]:
        """Always-ack pytest fixtures a function in ``rel`` can receive as a
        parameter: those in ``rel`` itself and in any conftest.py in its
        directory or above."""
        out = set()
        for src, tree in trees.items():
            d = src.rpartition('/')[0]
            if src == rel or (src.endswith('conftest.py') and (d == '' or rel.startswith(d + '/'))):
                out |= {f.name for f in tree.body if _is_fixture(f) and f.name in ack_funcs[src]}
        return out

    changed = True
    while changed:
        changed = False
        for rel, tree in trees.items():
            names, modules = imported_ack(rel)
            fx = fixtures(rel)
            for f in tree.body:
                if (
                    isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and f.name not in ack_funcs[rel]
                    and (uses(f, rel, names, modules) or _params(f) & fx)
                ):
                    ack_funcs[rel].add(f.name)
                    changed = True
            if rel not in found and (
                ((names or modules) and uses(tree, rel, names, modules))
                or any(
                    isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)) and _params(f) & fx
                    for f in ast.walk(tree)
                )
            ):
                found.add(rel)
                changed = True
    return found


def test_allowlist_entries_are_well_formed():
    for e in _allowlist():
        assert e.get('file', '').strip(), f'allowlist entry with an empty file: {e}'
        assert e.get('reason', '').strip(), f"allowlist entry {e['file']} has no reason"
        assert e.get('category') in VALID_CATEGORIES, (
            f"allowlist entry {e['file']} has invalid category {e.get('category')!r} "
            f'(want one of {sorted(VALID_CATEGORIES)})'
        )


def test_allowlist_is_under_the_ratchet_ceiling():
    n = len(_allowlist())
    assert n <= MAX_ALLOWLIST_ENTRIES, (
        f'always_ack_allowlist.json grew to {n} entries, above the ceiling of '
        f'{MAX_ALLOWLIST_ENTRIES}. Lower the ceiling only when removing an entry; '
        'never raise it to admit a new one.'
    )


def test_every_allowlist_entry_names_an_existing_file():
    missing = [e['file'] for e in _allowlist() if not (PACKAGE_ROOT / e['file']).exists()]
    assert missing == [], (
        'always_ack_allowlist.json names files that no longer exist; remove them: '
        f'{missing}'
    )


def test_no_stale_allowlist_entries():
    usage = _files_using_always_ack()
    stale = [
        e['file']
        for e in _allowlist()
        if (PACKAGE_ROOT / e['file']).exists() and e['file'] not in usage
    ]
    assert stale == [], (
        'always_ack_allowlist.json has entries for files that no longer use '
        'MockProvider.always_ack / disable_broadcast_validation / '
        'enable_broadcast_validation(False) — remove them (the allowlist must only '
        f'shrink): {stale}'
    )


def test_no_ungoverned_always_ack_usage():
    listed = {e['file'] for e in _allowlist()}
    unlisted = sorted(_files_using_always_ack() - listed)
    assert unlisted == [], (
        'Unlisted always-ack MockProvider usage:\n  - ' + '\n  - '.join(unlisted) + '\n'
        'Add an entry to always_ack_allowlist.json with a file, reason and category '
        f'({" | ".join(sorted(VALID_CATEGORIES))}), or fix the test to run under the '
        'default validating provider instead.'
    )


# F-0082: the scan above used to be a per-file regex over tests/ only. Each
# fixture below is a shape that opted out of broadcast validation without
# matching it. Fixtures live in a temp dir, never in tests/, so they cannot
# trip the real gate.
_BYPASS_FIXTURES = {
    # constructor opt-out (AG-BUG-064)
    'tests/test_ctor_kwarg.py': (
        'from runar.sdk.provider import MockProvider\n'
        'p = MockProvider(validate_broadcasts=False)\n'
    ),
    'tests/test_ctor_positional.py': (
        'from runar.sdk.provider import MockProvider\n'
        "p = MockProvider('testnet', False)\n"
    ),
    'tests/test_ctor_kwargs_dict.py': (
        'from runar.sdk.provider import MockProvider\n'
        "p = MockProvider(**{'validate_broadcasts': False})\n"
    ),
    # direct field write
    'tests/test_field_write.py': (
        'from runar.sdk.provider import MockProvider\n'
        'p = MockProvider()\n'
        'p._validate_broadcasts = False\n'
    ),
    # aliasing the class / the classmethod
    'tests/test_alias_class.py': (
        'from runar.sdk.provider import MockProvider as MP\n'
        'p = MP.always_ack()\n'
    ),
    # regression control: the original regex already flags this shape
    'tests/test_alias_method.py': (
        'from runar.sdk.provider import MockProvider\n'
        'make = MockProvider.always_ack\n'
    ),
    # dynamic access by name
    'tests/test_getattr.py': (
        'from runar.sdk.provider import MockProvider\n'
        "p = getattr(MockProvider, 'always_ack')()\n"
    ),
    'tests/test_setattr.py': (
        'from runar.sdk.provider import MockProvider\n'
        'p = MockProvider()\n'
        "setattr(p, '_validate_broadcasts', False)\n"
    ),
    # enable_broadcast_validation with a non-literal-True argument
    'tests/test_enable_var.py': (
        'from runar.sdk.provider import MockProvider\n'
        'off = False\n'
        'p = MockProvider()\n'
        'p.enable_broadcast_validation(off)\n'
    ),
    'tests/test_enable_kw.py': (
        'from runar.sdk.provider import MockProvider\n'
        'p = MockProvider()\n'
        'p.enable_broadcast_validation(enabled=False)\n'
    ),
    # a non-test-named helper module in a subdirectory (not only tests/)
    'helpers/ack.py': (
        'from runar.sdk.provider import MockProvider\n'
        'ANSWER = 42\n'
        'def make_provider():\n'
        '    return MockProvider(validate_broadcasts=False)\n'
    ),
    # a file importing an always-ack helper defined in another file
    # (CL-GAP-263's setupContractAndDeploy shape)
    'tests/test_uses_helper.py': (
        'from helpers.ack import make_provider\n'
        'p = make_provider()\n'
    ),
    'tests/test_uses_helper_module.py': (
        'import helpers.ack as ack\n'
        'p = ack.make_provider()\n'
    ),
    # a directory whose name is skipped at the package root is still scanned
    # below it
    'tests/build/test_nested.py': (
        'from runar.sdk.provider import MockProvider\n'
        'p = MockProvider(validate_broadcasts=False)\n'
    ),
    # subclassing
    'tests/test_subclass.py': (
        'from runar.sdk.provider import MockProvider\n'
        'class Acking(MockProvider):\n'
        '    def __init__(self):\n'
        '        super().__init__(validate_broadcasts=False)\n'
    ),
    # and through a second hop
    'tests/relay.py': (
        'from helpers.ack import make_provider\n'
        'def relay():\n'
        '    return make_provider()\n'
    ),
    'tests/test_uses_relay.py': (
        'from relay import relay\n'
        'p = relay()\n'
    ),
    # F-0082 r2: the positional opt-out through an alias or a subclass
    'tests/test_alias_positional.py': (
        'from runar.sdk.provider import MockProvider as MP\n'
        "p = MP('testnet', False)\n"
    ),
    # F-0082 r3: an alias bound by assignment, not by import
    'tests/test_assign_alias_positional.py': (
        'from runar.sdk.provider import MockProvider\n'
        'MPA = MockProvider\n'
        "p = MPA('testnet', False)\n"
    ),
    'tests/test_assign_attr_alias_positional.py': (
        'import runar.sdk.provider as pr\n'
        'MPB = pr.MockProvider\n'
        "p = MPB('testnet', False)\n"
    ),
    'tests/test_subclass_super_positional.py': (
        'from runar.sdk.provider import MockProvider\n'
        'class B(MockProvider):\n'
        '    def __init__(self):\n'
        "        super().__init__('testnet', False)\n"
    ),
    'tests/test_explicit_init_positional.py': (
        'from runar.sdk.provider import MockProvider\n'
        'class B(MockProvider):\n'
        '    def __init__(self):\n'
        "        MockProvider.__init__(self, 'testnet', False)\n"
    ),
    'tests/test_subclass_positional.py': (
        'from runar.sdk.provider import MockProvider\n'
        'class B(MockProvider):\n'
        '    pass\n'
        "p = B('testnet', False)\n"
    ),
    # F-0082 r2: argument expansion cannot be proved to pass True
    'tests/test_star_args.py': (
        'from runar.sdk.provider import MockProvider\n'
        "args = ('testnet', 0)\n"
        'p = MockProvider(*args)\n'
    ),
    'tests/test_star_kwargs.py': (
        'from runar.sdk.provider import MockProvider\n'
        'opts = dict(network="testnet")\n'
        'p = MockProvider(**opts)\n'
    ),
    # F-0082 r2: `from . import module` resolves to the sibling module
    'tests/pkg/ackmod.py': (
        'from runar.sdk.provider import MockProvider\n'
        'def mk():\n'
        '    return MockProvider(validate_broadcasts=False)\n'
    ),
    'tests/pkg/test_relative_import.py': (
        'from . import ackmod\n'
        'p = ackmod.mk()\n'
    ),
    # F-0082 r2: a conftest.py fixture that opts out, consumed as a test
    # parameter (directly, through a second fixture, and from a subdirectory)
    'tests/fx/conftest.py': (
        'import pytest\n'
        'from runar.sdk.provider import MockProvider\n'
        '@pytest.fixture\n'
        'def ackprov():\n'
        '    return MockProvider(validate_broadcasts=False)\n'
        '@pytest.fixture\n'
        'def wrapped(ackprov):\n'
        '    return ackprov\n'
    ),
    'tests/fx/test_uses_fixture.py': (
        'def test_x(ackprov):\n'
        '    ackprov.broadcast(None)\n'
    ),
    'tests/fx/sub/test_uses_wrapped_fixture.py': (
        'class TestY:\n'
        '    def test_y(self, wrapped):\n'
        '        wrapped.broadcast(None)\n'
    ),
}

# Negative controls: none of these opt out, so none may be flagged.
_CLEAN_FIXTURES = {
    'tests/test_clean_default.py': (
        'from runar.sdk.provider import MockProvider\n'
        'p = MockProvider()\n'
        "q = MockProvider('testnet', validate_broadcasts=True)\n"
        "r = MockProvider('testnet', True)\n"
        'p.enable_broadcast_validation()\n'
        'p.enable_broadcast_validation(True)\n'
        '# a comment naming always_ack_allowlist.json is not a usage\n'
    ),
    # NON-always-ack names from a module that also defines an always-ack helper
    'tests/test_clean_import_other.py': (
        'from helpers.ack import ANSWER\n'
        'x = ANSWER\n'
    ),
    'tests/test_clean_module_attr.py': (
        'import helpers.ack as ack\n'
        'x = ack.ANSWER\n'
    ),
    # a package marker next to an always-ack module is not itself a use
    'tests/pkg/__init__.py': '',
    # a parameter named like an always-ack fixture, outside that conftest's
    # directory, is not a use of it; a subclass with literal-True is clean
    'tests/test_clean_fixture_name_elsewhere.py': (
        'from runar.sdk.provider import MockProvider\n'
        'class C(MockProvider):\n'
        '    pass\n'
        "q = C('testnet', True)\n"
        'def test_z(ackprov):\n'
        '    pass\n'
    ),
}


def test_scan_flags_every_bypass_shape(tmp_path, monkeypatch):
    for rel, body in {**_BYPASS_FIXTURES, **_CLEAN_FIXTURES}.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body)
    monkeypatch.setattr(sys.modules[__name__], 'PACKAGE_ROOT', tmp_path, raising=True)
    found = _files_using_always_ack()
    missed = sorted(set(_BYPASS_FIXTURES) - found)
    assert missed == [], f'always-ack bypass shapes the gate does not flag: {missed}'
    false_hits = sorted(set(_CLEAN_FIXTURES) & found)
    assert false_hits == [], f'clean files the gate wrongly flags: {false_hits}'
