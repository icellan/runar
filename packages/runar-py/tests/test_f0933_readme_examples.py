"""F-0933: README examples that run, and README claims about the mock crypto.

The Quick Start, the "Deploying contracts" example and the typed-wrapper example
funded their transactions from a P2PKH coin locked to
``"76a914" + "00" * 20 + "88ac"`` (a hash nobody holds) and signed with
``MockSigner``, whose signature no OP_CHECKSIG verifies. MockProvider validates
broadcasts by default (bsv-sdk >= 2.5.0), so ``deploy`` was refused with
``BroadcastRejected: ... OP_EQUALVERIFY``. The README also said ``check_sig``
returns ``True`` (it verifies real ECDSA over a fixed test digest), said
``mock_sig`` / ``mock_pub_key`` are placeholders (they are ALICE's real
signature and key), and imported ``artifact_to_json`` from the wrong module.

Proves: the Quick Start and the deploy example execute against the real SDK and
compiler, and the UTXO they fund from is the P2PKH of the signer's own key (an
assertion that holds whether or not bsv-sdk is installed, so it does not depend
on the validation backend); no README python block funds from the unspendable
``00 * 20`` hash; the README no longer says ``check_sig`` returns ``True`` or
that ``mock_sig`` is a placeholder; the compile import resolves.
Does not prove: the typed-wrapper example (it needs a generated module, so only
its funding pattern is checked), or the other README snippets.
"""
import json
import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
PKG = os.path.abspath(os.path.join(HERE, '..'))
REPO = os.path.abspath(os.path.join(PKG, '..', '..'))
README = os.path.join(PKG, 'README.md')
COUNTER = os.path.join(REPO, 'examples', 'python', 'stateful-counter', 'Counter.runar.py')


def _readme() -> str:
    with open(README, encoding='utf-8') as f:
        return f.read()


def _python_blocks(text: str) -> list[str]:
    return re.findall(r'```python\n(.*?)```', text, flags=re.S)


def _section(text: str, heading: str) -> str:
    start = text.index(f'\n{heading}\n')
    nxt = text.find('\n## ', start + 1)
    return text[start:nxt if nxt != -1 else len(text)]


def _artifact_json() -> str:
    from runar_compiler.compiler import compile_from_source, artifact_to_json
    return artifact_to_json(compile_from_source(COUNTER))


def _funding_is_signer_p2pkh(ns: dict) -> None:
    from runar.sdk import build_p2pkh_script
    signer = ns['signer']
    provider = ns['provider']
    utxos = provider.get_utxos(signer.get_address())
    assert utxos, 'the example funds nothing from the signer address'
    want = build_p2pkh_script(signer.get_public_key())
    assert any(u.script == want for u in utxos), (
        'the funding UTXO is not the P2PKH of the signer key: '
        f'{[u.script for u in utxos]} vs {want}'
    )


def test_quick_start_runs(tmp_path, monkeypatch):
    block = _python_blocks(_section(_readme(), '## Quick start'))[0]
    (tmp_path / 'Counter.artifact.json').write_text(_artifact_json())
    monkeypatch.chdir(tmp_path)
    ns: dict = {}
    exec(compile(block, 'README:quick-start', 'exec'), ns)
    assert ns['contract'].get_state()['count'] == 2
    _funding_is_signer_p2pkh(ns)


def test_deploy_example_runs():
    from runar.sdk import RunarArtifact
    block = _python_blocks(_section(_readme(), '## Deploying contracts'))[0]
    ns: dict = {'artifact': RunarArtifact.from_dict(json.loads(_artifact_json()))}
    exec(compile(block, 'README:deploy', 'exec'), ns)
    assert ns['utxo'].satoshis == 5_000
    _funding_is_signer_p2pkh(ns)


def test_no_example_funds_from_unspendable_hash():
    offenders = [b.strip().splitlines()[0] for b in _python_blocks(_readme())
                 if re.search(r'76a914"\s*\+\s*"00"\s*\*\s*20', b)]
    assert offenders == []


def test_compile_import_resolves():
    text = _readme()
    assert 'from runar_compiler import compile_from_source, artifact_to_json' not in text
    from runar_compiler.compiler import compile_from_source, artifact_to_json  # noqa: F401


def test_mock_crypto_claims_are_accurate():
    text = _readme()
    assert not re.search(r'`check_sig`[^.\n]*\)\s*return `True`', text)
    assert 'check_sig` always True' not in text
    assert 'Deterministic 72-byte placeholder DER signature' not in text
    assert 'Deterministic placeholders for off-chain testing.' not in text
