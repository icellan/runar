"""#244: the SDK keeps ``stateFields[].invariant``. Only a literal ``true`` sets
it; an absent flag (an older artifact, or a field that may change) reads as
``False``, and so does a malformed one."""

from runar.sdk.types import RunarArtifact


def test_state_field_invariant_is_loaded():
    base = {'type': 'bigint', 'index': 0, 'ctorParamIndex': 0}
    artifact = RunarArtifact.from_dict({'contractName': 'C', 'stateFields': [
        {'name': 'keep', **base, 'invariant': True},
        {'name': 'n', **base},
        {'name': 'bad', **base, 'invariant': 'true'},
    ]})
    assert [f.invariant for f in artifact.state_fields] == [True, False, False]
