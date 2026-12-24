"""F-0182 (CL-BUG-125) -- state fields are seeded from constructor_args[ctorParamIndex].

``stateFields[].index`` is the declaration position among ALL properties
(initialized ones included), so it is not a constructor-argument position once
an initialized property precedes the field; a name match is not one either
(the parameter may be renamed, ``this.count = c``, or cross another property,
``this.limit = count; this.count = x``). Before the fix this SDK matched by
name and fell back to ``index``: the renamed contract deployed count = 99 for
args (1, 99), and the crossed contract count = 99 for args (99, 1).

The artifacts in ``testdata/f0182/`` were produced by the Python compiler
(``python3 -m runar_compiler --source <Name>.runar.ts``) from the sources in
``packages/runar-go/sdk_f0182_state_ctor_param_index_test.go``.

What this proves: the Python SDK seeds state and the deployed locking script
from ``ctorParamIndex`` for the four reviewer shapes, an initializer overridden
by a constructor parameter and a FixedArray field preceding the seeded field;
it refuses a field with neither ``initialValue`` nor a valid
``ctorParamIndex``, and still restores such an artifact from a UTXO. What it
does not prove: the other SDKs, or anything on a node.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from runar.sdk.contract import RunarContract
from runar.sdk.types import RunarArtifact, Utxo

_DATA = Path(__file__).parent / 'testdata' / 'f0182'

A = '02' + '11' * 32
B = '03' + '22' * 32
COUNT_ONE_TAIL = '6a0100000000000000'


def _raw(name: str) -> dict:
    return json.loads((_DATA / f'{name}.json').read_text())


def _art(name: str, mutate=None) -> RunarArtifact:
    d = copy.deepcopy(_raw(name))
    if mutate:
        mutate(d['stateFields'])
    return RunarArtifact.from_dict(d)


def test_compiler_declares_ctor_param_index():
    want = {
        'Idx': {'count': (1, 0)},
        'Own': {'owner': (1, 0), 'n': (3, None)},
        'Ren': {'count': (1, 0)},
        'Crs': {'count': (1, 1)},
        'Dflt': {'count': (1, 0)},
        'Arr': {'slots': (0, None), 'count': (2, 0)},
    }
    for name, fields in want.items():
        got = {f['name']: (f['index'], f.get('ctorParamIndex')) for f in _raw(name)['stateFields']}
        assert got == fields, name


@pytest.mark.parametrize('name,args,tail', [
    ('Idx', [1, 99], COUNT_ONE_TAIL),
    ('Ren', [1, 99], COUNT_ONE_TAIL),
    # Crossed: parameter "count" seeds limit, parameter "x" seeds count.
    ('Crs', [99, 1], COUNT_ONE_TAIL),
    ('Dflt', [1, 99], COUNT_ONE_TAIL),
    # State order: slots[0], slots[1], count.
    ('Arr', [1, 99], '6a' + '00' * 16 + '0100000000000000'),
    # PubKey state is serialized raw; n = 0 follows it.
    ('Own', [A, B], '6a' + A + '0000000000000000'),
])
def test_seeds_from_ctor_param_index(name, args, tail):
    c = RunarContract(_art(name), args)
    assert c.get_locking_script().endswith(tail)


def _drop_cpi(fields):
    fields[0].pop('ctorParamIndex', None)


def test_refuses_legacy_field():
    with pytest.raises(ValueError, match="state field 'count' of Idx has neither initialValue nor ctorParamIndex"):
        RunarContract(_art('Idx', _drop_cpi), [1, 99])


@pytest.mark.parametrize('bad', [-1, 2, 1.5, '0', True])
def test_refuses_bad_ctor_param_index(bad):
    def m(fields):
        fields[0]['ctorParamIndex'] = bad
    with pytest.raises(ValueError, match='not a constructor argument position'):
        RunarContract(_art('Idx', m), [1, 99])


def test_refuses_both_initial_value_and_ctor_param_index():
    def m(fields):
        fields[0]['initialValue'] = 0
    with pytest.raises(ValueError, match='carries both initialValue and ctorParamIndex'):
        RunarContract(_art('Idx', m), [1, 99])


def test_refuses_fixed_array_with_both_initial_value_and_ctor_param_index():
    def m(fields):
        fields[0]['ctorParamIndex'] = 0
    with pytest.raises(ValueError, match="state field 'slots' of Arr carries both initialValue and ctorParamIndex"):
        RunarContract(_art('Arr', m), [1, 99])


def test_refuses_fixed_array_without_initial_value():
    def m(fields):
        fields[0].pop('initialValue')
    with pytest.raises(ValueError, match="FixedArray state field 'slots' of Arr has no array initialValue"):
        RunarContract(_art('Arr', m), [1, 99])


def test_from_utxo_restores_legacy_artifact():
    deployed = RunarContract(_art('Idx'), [1, 99]).get_locking_script()
    restored = RunarContract.from_utxo(
        _art('Idx', _drop_cpi),
        Utxo(txid='00' * 32, output_index=0, satoshis=1000, script=deployed),
    )
    assert restored.get_state()['count'] == 1


# The cross-SDK fixtures carry TS-compiled artifacts, whose ABI names the
# constructor parameters from the constructor signature (`c`, `l`; `count`,
# `x`). This tier's own compiler names them after the properties, which hides
# the name-match defect for the renamed and crossed shapes above, so the
# fixtures are replayed here as well: the deployed script must equal the
# golden byte for byte.
_SDK_OUTPUT = Path(__file__).resolve().parents[3] / 'conformance' / 'sdk-output' / 'tests'


@pytest.mark.parametrize('name', [
    'state-index-after-initializer',
    'state-index-owner-backup',
    'state-index-renamed-param',
    'state-index-crossed-param',
])
def test_sdk_output_fixture(name):
    d = json.loads((_SDK_OUTPUT / name / 'input.json').read_text())
    args = [int(a['value']) if a['type'] == 'bigint' else a['value'] for a in d['constructorArgs']]
    c = RunarContract(RunarArtifact.from_dict(d['artifact']), args)
    assert c.get_locking_script() == (_SDK_OUTPUT / name / 'expected-locking.hex').read_text().strip()
