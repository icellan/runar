"""F-0227: the cross-SDK vectors for on-chain authoritative mode over compiled
stateful methods (conformance/sdk-preimage/vectors.json).

Proves: the right preimage of a real spend is accepted, with the state
unchanged; a preimage that hashes to the given sighash but carries another
state, sighash type, field or script is refused, and so is any preimage
without the artifact; a method with a continuation is refused. Does not prove: that the recorded transactions are valid (the
TypeScript test runs Spend on them).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from runar.sdk.anf_interpreter import (
    AssertionFailureError,
    OnChainCryptoContext,
    OnChainUnverifiableError,
    execute_on_chain_authoritative,
)
from runar.sdk.types import RunarArtifact

VECTORS = json.loads(
    (Path(__file__).resolve().parents[3] / 'conformance' / 'sdk-preimage' / 'vectors.json').read_text()
)


def _revive(v):
    if isinstance(v, dict):
        return {k: _revive(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_revive(x) for x in v]
    return int(v[:-1]) if isinstance(v, str) and re.fullmatch(r'-?\d+n', v) else v


@pytest.mark.parametrize(
    ('program', 'case'),
    [pytest.param(p, c, id=f"{p['anf']['contractName']}.{c['method']}: {c['name']}")
     for p in (VECTORS, VECTORS['stateless'], VECTORS['asm']) for c in p['cases']],
)
def test_vector(program, case):
    state = _revive(case['state'])
    artifact = RunarArtifact.from_dict({
        **program['artifact'],
        **({'scriptCodeParams': case['scriptCodeParams']} if 'scriptCodeParams' in case else {}),
    })

    def run(artifact=artifact):
        return execute_on_chain_authoritative(
            program['anf'], case['method'], state, _revive(case['args']),
            _revive(program['constructorArgs']), OnChainCryptoContext(case['sighash'], artifact),
        )

    refused = case['refused']
    if refused is None:
        assert run() == (state, [], [])
        with pytest.raises(OnChainUnverifiableError, match='the artifact is needed'):
            run(artifact=None)
        return
    expected = {
        'assert': (AssertionFailureError, 'assert failed'),
        'abort': (ValueError, 'abort'),
        'state': (OnChainUnverifiableError, 'does not carry the state'),
        'continuation': (OnChainUnverifiableError, 'cannot be rebuilt off-chain'),
        'script': (OnChainUnverifiableError, 'is not the script of this contract'),
        'build': (OnChainUnverifiableError, 'script cannot be built'),
        'argument': (OnChainUnverifiableError, 'is not a SigHashPreimage argument of the method'),
        'recompile': (OnChainUnverifiableError, 'compile the contract again with a current compiler'),
        'digest': (OnChainUnverifiableError, 'covers another digest than the supplied sighash'),
        'version': (OnChainUnverifiableError, 'needs a transaction with nVersion greater than 1'),
        'asm': (OnChainUnverifiableError, r'asm\(\) span of the method cannot be checked off-chain'),
    }[refused]
    with pytest.raises(expected[0], match=expected[1]):
        run()
