"""F-0162 (CL-BUG-019 / sdk-b-003 / crypto-070): a constructor or method arg
for a numeric (bigint / int / RabinSig / RabinPubKey) or boolean param must be
a native ``int`` / ``bool``. ``_encode_arg`` dispatched on the runtime value
and treated every ``str`` as hex, so the decimal string ``"800001"`` for a
deadline baked the push 03 80 00 01 (65664) instead of 03 01 35 0c (800001),
a decimal Rabin modulus string became raw bytes, and ``None`` became the text
``"None"``.

Proves: ``RunarContract(...)`` refuses a str / bytes / None / float / dict for
those params (scalar and FixedArray leaf) with ``InvalidConstructorArgError``
naming the param; ``call`` refuses a str / None numeric method arg; native
``int`` / ``bool`` still encode as before (800001 -> 0301350c); ``from_utxo``
still restores.
Does NOT prove: ByteString-family method-arg hex validation (out of scope),
bool/int cross-typing (byte-identical, left alone), on-chain execution.
"""

import pytest

from runar.sdk.contract import RunarContract
from runar.sdk.deployment import build_p2pkh_script
from runar.sdk.errors import InvalidConstructorArgError
from runar.sdk.local_signer import LocalSigner
from runar.sdk.provider import MockProvider
from runar.sdk.types import (
    Abi, AbiMethod, AbiParam, ConstructorSlot, DeployOptions, RunarArtifact, Utxo,
)

PK = '02' + '11' * 32
KEY = '00' * 31 + '01'


def _artifact(type_='bigint', method_type='bigint') -> RunarArtifact:
    return RunarArtifact(
        contract_name='Price',
        script='00006d7551',
        abi=Abi(
            constructor_params=[AbiParam(name='deadline', type=type_), AbiParam(name='owner', type='PubKey')],
            methods=[AbiMethod(name='unlock', params=[AbiParam(name='x', type=method_type)], is_public=True)],
        ),
        constructor_slots=[ConstructorSlot(param_index=0, byte_offset=0),
                           ConstructorSlot(param_index=1, byte_offset=1)],
    )


def test_item_assertion_800001_never_bakes_03800001():
    try:
        script = RunarContract(_artifact(), ['800001', PK]).get_locking_script()
    except InvalidConstructorArgError as e:
        assert "constructor arg 'deadline' (bigint) of Price must be an integer" in str(e)
        return
    assert '03800001' not in script and script.startswith('0301350c')
    pytest.fail(f'want refusal, got {script}')


@pytest.mark.parametrize('type_', ['bigint', 'RabinPubKey', 'RabinSig'])
@pytest.mark.parametrize('arg', ['800001', '0c3501', b'\x0c\x35\x01', None, 1.5, {'v': 1}],
                         ids=['decimal-str', 'hex-str', 'bytes', 'None', 'float', 'dict'])
def test_non_native_numeric_ctor_arg_is_refused(type_, arg):
    with pytest.raises(InvalidConstructorArgError,
                       match=rf"constructor arg 'deadline' \({type_}\) of Price must be an integer"):
        RunarContract(_artifact(type_), [arg, PK])


@pytest.mark.parametrize('arg', ['true', '01', None], ids=['str-true', 'hex-01', 'None'])
def test_non_native_boolean_ctor_arg_is_refused(arg):
    with pytest.raises(InvalidConstructorArgError,
                       match=r"constructor arg 'deadline' \(boolean\) of Price must be a boolean"):
        RunarContract(_artifact('boolean'), [arg, PK])


def test_fixed_array_string_leaf_is_refused():
    a = RunarArtifact(
        contract_name='Fa',
        script='00006d51',
        abi=Abi(constructor_params=[AbiParam(
            name='xs', type='FixedArray<bigint, 2>',
            fixed_array={'elementType': 'bigint', 'length': 2, 'syntheticNames': ['xs__0', 'xs__1']})],
            methods=[]),
        constructor_slots=[ConstructorSlot(param_index=0, byte_offset=0)],
    )
    with pytest.raises(InvalidConstructorArgError,
                       match=r"constructor arg 'xs' \(FixedArray<bigint, 2>\) of Fa must be an integer"):
        RunarContract(a, [[1, '2']])
    RunarContract(a, [[1, 2]])


def test_native_values_encode_as_before():
    tail = '21' + PK + '6d7551'
    assert RunarContract(_artifact(), [800001, PK]).get_locking_script() == '0301350c' + tail
    assert RunarContract(_artifact('RabinPubKey'), [800001, PK]).get_locking_script() == '0301350c' + tail
    assert RunarContract(_artifact('boolean'), [True, PK]).get_locking_script() == '51' + tail


def test_from_utxo_still_restores():
    script = RunarContract(_artifact('RabinPubKey'), [800001, PK]).get_locking_script()
    r = RunarContract.from_utxo(_artifact('RabinPubKey'),
                                Utxo(txid='bb' * 32, output_index=0, satoshis=1000, script=script))
    assert r.get_locking_script() == script


def _deployed(method_type):
    provider = MockProvider('testnet')
    signer = LocalSigner(KEY)
    provider.add_utxo(signer.get_address(), Utxo(
        txid='aa' * 32, output_index=0, satoshis=100_000,
        script=build_p2pkh_script(signer.get_public_key())))
    c = RunarContract(_artifact('bigint', method_type), [800001, PK])
    c.deploy(provider, signer, DeployOptions(satoshis=50_000))
    return c, provider, signer


@pytest.mark.parametrize('arg', ['1000', None], ids=['decimal-str', 'None'])
def test_non_native_numeric_method_arg_is_refused(arg):
    c, p, s = _deployed('bigint')
    with pytest.raises(ValueError, match=r"method 'unlock' arg 'x' \(bigint\) must be an integer"):
        c.call('unlock', [arg], p, s)


def test_non_native_boolean_method_arg_is_refused():
    c, p, s = _deployed('boolean')
    with pytest.raises(ValueError, match=r"method 'unlock' arg 'x' \(boolean\) must be a boolean"):
        c.call('unlock', ['01'], p, s)


def test_native_numeric_method_arg_still_calls():
    c, p, s = _deployed('bigint')
    c.call('unlock', [1000], p, s)


def test_null_non_auto_param_in_additional_contract_input_args_is_refused():
    """F-0162 residual: a None for a non-numeric param (here an Addr) in a
    merge's per-input args was not auto-resolved and reached _encode_arg's
    str() fallback as the text "None". The MergeCounter vector's `increment`
    ABI gets one extra user param, `note: Addr`; the refusal fires while the
    per-input args are resolved, before anything is signed."""
    import json
    from pathlib import Path
    from runar.sdk.types import CallOptions
    v = json.loads((Path(__file__).resolve().parents[3] / 'conformance' / 'sdk-call'
                    / 'stateful-merge-prepared.json').read_text())
    m = next(x for x in v['artifact']['abi']['methods'] if x['name'] == 'increment')
    m['params'].insert(1, {'name': 'note', 'type': 'Addr'})
    art = RunarArtifact.from_dict(v['artifact'])

    def u(d):
        return Utxo(txid=d['txid'], output_index=d['outputIndex'], satoshis=d['satoshis'], script=d['script'])

    signer = LocalSigner(v['privKeyHex'])
    provider = MockProvider('testnet')
    provider.add_utxo(signer.get_address(), u(v['fundingUtxo']))
    c = RunarContract.from_utxo(art, u(v['contractUtxo']))
    with pytest.raises(ValueError, match=r"method 'increment' arg 'note' \(Addr\) must not be None"):
        c.call('increment', [None, '11' * 20], provider, signer, CallOptions(
            additional_contract_inputs=[u(v['extraContractUtxo'])], new_state={'count': 1},
            additional_contract_input_args=[[None, None]]))
