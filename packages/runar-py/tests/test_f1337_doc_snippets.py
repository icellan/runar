"""F-1337: the Python deploy snippets in the docs run against MockProvider.

Proves the call shapes and imports are valid and the deploys are accepted.
Does not cover the snippets of the other languages except Ruby, which has its
own spec (packages/runar-rb/spec/sdk/f1337_doc_snippets_spec.rb).
"""

import json
import re
from pathlib import Path

import runar_compiler.compiler as compiler  # conftest puts compilers/python on sys.path

from runar.sdk import (
    LocalSigner, MockProvider, RunarArtifact, Utxo, build_p2pkh_script,
)

ROOT = Path(__file__).resolve().parents[3]


def _block(doc: str, after: str) -> str:
    text = (ROOT / doc).read_text()
    return re.search(r'```python\n(.*?)```', text[text.index(after):], re.S).group(1)


def _artifact_json(example: str) -> dict:
    source = (ROOT / 'examples' / 'ts' / example).read_text()
    name = example.split('/')[-1]
    result = compiler.compile_from_source_str_with_result(source, name)
    return json.loads(compiler.artifact_to_json(result.artifact))


def test_ordinals_guide_deploy_with_inscription():
    signer = LocalSigner('11' * 32)
    provider = MockProvider('testnet')
    provider.add_utxo(signer.get_address(), Utxo(
        txid='aa' * 32, output_index=0, satoshis=100_000,
        script=build_p2pkh_script(signer.get_public_key()),
    ))
    scope = {
        'artifact': RunarArtifact.from_dict(_artifact_json('p2pkh/P2PKH.runar.ts')),
        'pub_key_hash': '22' * 20,
        'png_hex_data': '89504e47',
        'provider': provider,
        'signer': signer,
    }
    exec(_block('docs/ordinals-guide.md', '**Deploy with inscription'), scope)


def test_integration_guide_uses_the_artifact_name_the_cli_writes():
    text = (ROOT / 'docs/integration-guide.md').read_text()
    assert 'artifacts/Counter.json' not in text


def test_go_and_rust_snippets_say_they_show_call_shapes_only():
    text = (ROOT / 'docs/integration-guide.md').read_text()
    for heading in ('### Go SDK', '### Rust SDK'):
        section = text[text.index(heading):]
        section = section[:section.index('\n### ', 4)]
        assert 'call shapes only' in section, heading


def test_integration_guide_python_sdk(tmp_path, monkeypatch):
    (tmp_path / 'artifacts').mkdir()
    # `runar compile Counter.runar.ts` writes artifacts/Counter.runar.json.
    (tmp_path / 'artifacts' / 'Counter.runar.json').write_text(
        json.dumps(_artifact_json('stateful-counter/Counter.runar.ts')))
    monkeypatch.chdir(tmp_path)
    scope: dict = {}
    exec(_block('docs/integration-guide.md', '### Python SDK'), scope)
    assert scope['contract'].get_state()['count'] == 1
