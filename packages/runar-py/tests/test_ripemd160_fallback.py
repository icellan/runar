"""F-135: RIPEMD-160 must work when OpenSSL 3 has no legacy provider.

OpenSSL 3 builds (Ubuntu 22.04+, Fedora) disable RIPEMD-160 in the default
provider, so ``hashlib.new('ripemd160')`` raises ``ValueError``. Before this
fix every RIPEMD-160 path in runar-py called ``hashlib.new`` bare, and
``runar.test_keys`` hashes the test keys at import time, so ``import runar``
itself died on those platforms.

What these tests prove:
  * the pure-Python RIPEMD-160 in ``runar._ripemd160`` matches the official
    RIPEMD-160 test vectors (Dobbertin/Bosselaers/Preneel) and hashlib;
  * in a fresh interpreter where ``hashlib.new('ripemd160')`` raises
    ``ValueError`` (simulated OpenSSL 3 without the legacy provider),
    ``import runar`` succeeds and hash160 / ripemd160 / test keys /
    LocalSigner / WalletSigner / build_p2pkh_script / the ANF interpreter all
    produce the known digests;
  * no module in the package calls ``hashlib.new('ripemd160', ...)`` outside
    the shared helper (covers call sites such as contract.py that are hard to
    reach in isolation).

What they do not prove: behaviour on a real OpenSSL 3 host. The legacy-provider
failure is simulated by patching ``hashlib.new``; a host that fails differently
(for example raising something other than ValueError) is not covered.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import textwrap

import pytest

from runar._ripemd160 import _ripemd160_pure, ripemd160_digest

_PKG_ROOT = pathlib.Path(__file__).resolve().parent.parent

# Official RIPEMD-160 test vectors (https://homes.esat.kuleuven.be/~bosselae/ripemd160.html).
_OFFICIAL_VECTORS = [
    (b'', '9c1185a5c5e9fc54612808977ee8f548b2258d31'),
    (b'a', '0bdc9d2d256b3ee9daae347be6f4dc835a467ffe'),
    (b'abc', '8eb208f7e05d987a9b044a8e98c6b087f15a0bfc'),
    (b'message digest', '5d0689ef49d2fae572b881b123a85ffa21595f36'),
    (b'abcdefghijklmnopqrstuvwxyz', 'f71c27109c692c1b56bbdceb5b9d2865b3708dbc'),
    (b'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq',
     '12a053384a9c0c88e405a06c27dcf49ada62eb2b'),
    (b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789',
     'b0e20b6e3116640286ed3a87a5713079b21f5189'),
    (b'1234567890' * 8, '9b752e45573d4b39f4dbd3323cab82bf63326bfb'),
]


@pytest.mark.parametrize('msg,expected', _OFFICIAL_VECTORS)
def test_pure_python_official_vectors(msg, expected):
    assert _ripemd160_pure(msg).hex() == expected


def test_pure_python_one_million_a():
    assert _ripemd160_pure(b'a' * 1_000_000).hex() == '52783243c1697bdbe16d37f97f68f08325dc1528'


def test_pure_python_matches_frozen_oracle_across_padding_boundaries():
    # Lengths 0..200 cross every padding case (55/56/63/64/119/120/...). The
    # expected digests are a frozen snapshot of hashlib.new('ripemd160')
    # output, captured once on a host with the OpenSSL legacy provider (see
    # tests/testdata/ripemd160_padding_vectors.json), so this test runs
    # unconditionally instead of skipping on hosts whose hashlib lacks
    # ripemd160 (F-135-FU).
    vectors_path = _PKG_ROOT / 'tests' / 'testdata' / 'ripemd160_padding_vectors.json'
    digests = json.loads(vectors_path.read_text())['digests']
    assert len(digests) == 201
    for n, expected in enumerate(digests):
        msg = bytes((i * 7 + n) & 0xFF for i in range(n))
        assert _ripemd160_pure(msg).hex() == expected, n


def test_helper_returns_official_digest():
    for msg, expected in _OFFICIAL_VECTORS:
        assert ripemd160_digest(msg).hex() == expected


_PRELUDE = textwrap.dedent('''
    import hashlib
    _orig_new = hashlib.new
    def _no_legacy_new(name, *args, **kwargs):
        if str(name).lower().replace('-', '') in ('ripemd160', 'rmd160'):
            raise ValueError('unsupported hash type ' + str(name))
        return _orig_new(name, *args, **kwargs)
    hashlib.new = _no_legacy_new
''')

_PROBE = textwrap.dedent('''
    import json
    import runar
    from runar import hash160, ripemd160
    from runar.test_keys import ALICE
    from runar.sdk.local_signer import LocalSigner
    from runar.sdk.wallet import WalletSigner
    from runar.sdk.deployment import build_p2pkh_script
    from runar.sdk.anf_interpreter import _hash_fn

    class _Wallet:
        def get_public_key(self, protocol_id, key_id):
            return ALICE.pub_key.hex()

    print(json.dumps({
        'hash160_test': hash160(b'test').hex(),
        'ripemd160_abc': ripemd160(b'abc').hex(),
        'alice_pkh': ALICE.pub_key_hash.hex(),
        'local_signer_address': LocalSigner(ALICE.priv_key).get_address(),
        'wallet_address': WalletSigner(_Wallet(), (2, 'x'), '1').get_address(),
        'p2pkh': build_p2pkh_script(ALICE.pub_key.hex()),
        'anf_ripemd160': _hash_fn('ripemd160', b'abc'.hex()),
        'anf_hash160': _hash_fn('hash160', b'test'.hex()),
    }))
''')


def test_import_and_hash_paths_work_without_hashlib_ripemd160():
    env = dict(os.environ)
    env['PYTHONPATH'] = os.pathsep.join(
        [str(_PKG_ROOT)] + ([env['PYTHONPATH']] if env.get('PYTHONPATH') else [])
    )
    proc = subprocess.run(
        [sys.executable, '-c', _PRELUDE + _PROBE],
        capture_output=True, text=True, env=env, cwd=str(_PKG_ROOT),
    )
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout.strip().splitlines()[-1])

    # hash160(b'test') = RIPEMD160(SHA256('test')), cross-checked with
    # the official-vector-verified pure implementation.
    expected_h160_test = _ripemd160_pure(hashlib.sha256(b'test').digest()).hex()
    assert expected_h160_test == 'cebaa98c19807134434d107b0d3e5692a516ea66'
    assert out['hash160_test'] == expected_h160_test
    assert out['ripemd160_abc'] == '8eb208f7e05d987a9b044a8e98c6b087f15a0bfc'

    from runar.test_keys import ALICE
    alice_pkh = _ripemd160_pure(hashlib.sha256(ALICE.pub_key).digest()).hex()
    assert out['alice_pkh'] == alice_pkh
    # F-146: WalletSigner.get_address is now a Base58Check address; decoding
    # it must still yield exactly the fallback-computed hash160.
    from runar.sdk.deployment import build_p2pkh_script
    assert build_p2pkh_script(out['wallet_address']) == '76a914' + alice_pkh + '88ac'
    assert out['p2pkh'] == '76a914' + alice_pkh + '88ac'
    assert out['anf_ripemd160'] == '8eb208f7e05d987a9b044a8e98c6b087f15a0bfc'
    assert out['anf_hash160'] == expected_h160_test

    from runar.sdk.local_signer import LocalSigner
    assert out['local_signer_address'] == LocalSigner(ALICE.priv_key).get_address()


def test_no_bare_hashlib_ripemd160_outside_helper():
    pattern = re.compile(r"hashlib\.new\(\s*['\"]ripemd160['\"]")
    offenders = []
    for path in (_PKG_ROOT / 'runar').rglob('*.py'):
        if path.name == '_ripemd160.py':
            continue
        if pattern.search(path.read_text(encoding='utf-8')):
            offenders.append(str(path.relative_to(_PKG_ROOT)))
    assert offenders == []


def _bare_ripemd160_calls(source: str) -> list[int]:
    """Line numbers of real ``hashlib.new('ripemd160', ...)`` calls in *source*.

    Parsed rather than regex-matched so that docstrings and comments that
    describe the failure (this file does) are not counted as calls.
    """
    import ast

    lines = []
    for node in ast.walk(ast.parse(source)):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == 'new'
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == 'hashlib'
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
            and node.args[0].value.lower() == 'ripemd160'
        ):
            lines.append(node.lineno)
    return lines


def test_no_bare_hashlib_ripemd160_in_tests():
    """F-0371: the guard above only scanned ``runar/``, so a test helper that
    hashed with a bare ``hashlib.new('ripemd160', ...)`` (test_wallet.py did)
    raised ValueError on exactly the OpenSSL-3 hosts F-135 targets. Tests use
    ``runar._ripemd160.ripemd160_digest`` (or ``runar.ripemd160``)."""
    offenders = []
    for path in (_PKG_ROOT / 'tests').rglob('*.py'):
        for lineno in _bare_ripemd160_calls(path.read_text(encoding='utf-8')):
            offenders.append(f"{path.relative_to(_PKG_ROOT)}:{lineno}")
    assert offenders == []


def test_bare_call_detector_sees_calls_and_ignores_prose():
    # The scan above is only as good as this detector: it must flag a call
    # (either quote style, either case) and must not flag docstrings/comments.
    assert _bare_ripemd160_calls("import hashlib\nhashlib.new('ripemd160', b'')\n") == [2]
    assert _bare_ripemd160_calls('import hashlib\nx = hashlib.new( "RIPEMD160" )\n') == [2]
    assert _bare_ripemd160_calls('"hashlib.new(\'ripemd160\')"\n# hashlib.new("ripemd160")\n') == []
    assert _bare_ripemd160_calls("import hashlib\nhashlib.new('sha256', b'')\n") == []
