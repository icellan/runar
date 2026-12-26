"""F-0451: small input-validation defects of the Python SDK.

Each case is one item of the finding. The key-range check of the pure-Python
fallback was already fixed by F-0226; the case here covers the bsv-sdk backend
too, whichever of the two this interpreter has.

Does NOT prove: that a generated wrapper runs against a node.
"""

from __future__ import annotations

import pytest

from runar.sdk.codegen import generate_python
from runar.sdk.contract import _encode_arg
from runar.sdk.deployment import build_p2pkh_script
from runar.sdk.local_signer import LocalSigner
from runar.sdk.provider import MockProvider
from runar.sdk.signer import MockSigner
from runar.sdk.token_wallet import TokenWallet
from runar.sdk.types import (
    Abi,
    AbiMethod,
    AbiParam,
    CodePartLenSlot,
    CodeSepIndexSlot,
    RunarArtifact,
    StateField,
    Utxo,
)

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


@pytest.mark.parametrize('key', [
    '00' * 32, f'{N:064x}', f'{N + 1:064x}', 'ff' * 32,  # out of [1, n-1]; bsv-sdk refuses these itself
    '01', ' ' + '01' * 32, '01 ' * 32,  # not 64 hex digits
])
def test_local_signer_refuses_a_bad_key(key):
    with pytest.raises(ValueError):
        LocalSigner(key)


def test_local_signer_takes_the_range_ends():
    assert LocalSigner(f'{1:064x}').get_public_key()[2:] == LocalSigner(f'{N - 1:064x}').get_public_key()[2:]


@pytest.mark.parametrize('value', [
    '0x' + '1' * 38, '1_' * 19 + '11', '+' + '1' * 39, ' ' + '1' * 39, '1' * 39 + '\n',
    '0x' + '2' * 64, '02' + '1_' * 31 + '11',
])
def test_build_p2pkh_script_refuses_text_that_is_not_hex(value):
    with pytest.raises(ValueError):
        build_p2pkh_script(value)


@pytest.mark.parametrize('slots, script, deployed', [
    # codeSepIndex 1 is baked as OP_1 over the OP_0 placeholder.
    ({'code_sep_index_slots': [CodeSepIndexSlot(byte_offset=2, code_sep_index=1)]}, '76a900ac', '76a951ac'),
    # The deployed code part is 8 bytes long.
    ({'code_part_len_slots': [CodePartLenSlot(byte_offset=3)]}, '76a90400000000ac', '76a90408000000ac'),
])
def test_token_wallet_finds_an_instance_without_constructor_slots(slots, script, deployed):
    artifact = RunarArtifact(
        contract_name='Token', script=script,
        state_fields=[StateField(name='balance', type='bigint', index=0)], **slots,
    )
    signer = MockSigner()

    def discover(code: str) -> int:
        provider = MockProvider()
        provider.add_utxo(signer.get_address(), Utxo(
            txid='aa' * 32, output_index=0, satoshis=1000, script=code + '6a0100'))
        return len(TokenWallet(artifact, provider, signer).get_utxos())

    assert discover(deployed) == 1
    assert discover(deployed[:-2] + 'ad') == 0


def test_encode_arg_refuses_none():
    with pytest.raises(ValueError, match='None'):
        _encode_arg(None)


def test_script_vm_puts_the_error_on_the_opcode_that_failed():
    pytest.importorskip('bsv')
    from runar.sdk.script_vm import ScriptVM

    vm = ScriptVM()
    vm.load_hex('51', '0069')  # OP_1 | OP_0 OP_VERIFY
    steps = []
    while (step := vm.step()) is not None:
        steps.append((step.context, step.offset, step.opcode, bool(step.error)))
    assert steps == [
        ('unlocking', 0, 'OP_TRUE', False),
        ('locking', 0, 'OP_FALSE', False),
        ('locking', 1, 'OP_VERIFY', True),
    ]

    vm.load_hex('', '69')  # the very first opcode fails
    step = vm.step()
    assert step is not None and step.opcode == 'OP_VERIFY' and step.error


# ---------------------------------------------------------------------------
# Code generator
# ---------------------------------------------------------------------------

def _artifact(contract='Vault', ctor=('owner',), methods=(('spend', ('amount',)),), stateful=False):
    return RunarArtifact(
        contract_name=contract,
        abi=Abi(
            constructor_params=[AbiParam(name=n, type='bigint') for n in ctor],
            methods=[
                AbiMethod(name=m, params=[  # 'sig' and 'Sig:<name>' are Sig params
                    AbiParam(name=p.removeprefix('Sig:'), type='Sig' if p == 'sig' or p.startswith('Sig:') else 'bigint')
                    for p in ps
                ])
                for m, ps in methods
            ],
        ),
        state_fields=[StateField(name='count', type='bigint', index=0)] if stateful else [],
    )


HOSTILE = ["X:\n    pass\nimport os\nclass Y", "a'); evil('", 'a b', '', 'a\n', '1a', '$x']


@pytest.mark.parametrize('name', HOSTILE)
@pytest.mark.parametrize('where', ['contract', 'ctor', 'method', 'param'])
def test_codegen_refuses_a_name_that_is_not_an_identifier(where, name):
    artifact = {
        'contract': lambda: _artifact(contract=name),
        'ctor': lambda: _artifact(ctor=(name,)),
        'method': lambda: _artifact(methods=((name, ()),)),
        'param': lambda: _artifact(methods=(('spend', (name,)),)),
    }[where]()
    with pytest.raises(ValueError, match='not an identifier'):
        generate_python(artifact)


@pytest.mark.parametrize('artifact', [
    _artifact(ctor=('from',)),
    _artifact(ctor=('artifact',)),
    _artifact(ctor=('self',)),
    _artifact(ctor=('ownerKey', 'owner_key')),
    _artifact(methods=(('import', ()),)),
    _artifact(methods=(('fromTxid', ()),)),
    _artifact(methods=(('connect', ()), ('callConnect', ()))),
    _artifact(methods=(('spend', ('sig',)), ('prepareSpend', ()))),
    _artifact(methods=(('spend', ('from',)),)),
    _artifact(methods=(('spend', ('provider',)),)),
    _artifact(methods=(('spend', ('signer',)),)),
    _artifact(methods=(('spend', ('outputs',)),)),
    _artifact(methods=(('spend', ('callOpts',)),)),
    # finalize_<method>(self, prepared, <Sig params>, provider)
    _artifact(methods=(('spend', ('Sig:prepared',)),)),
    _artifact(methods=(('spend', ('Sig:provider',)),)),
    _artifact(methods=(('spend', ('Sig:self',)),)),
    _artifact(methods=(('spend', ('Sig:from',)),)),
    _artifact(methods=(('spend', ('Sig:mySig', 'Sig:my_sig')),)),
])
def test_codegen_refuses_a_name_the_wrapper_cannot_carry(artifact):
    with pytest.raises(ValueError, match='Python keyword|collides'):
        generate_python(artifact)


def test_codegen_still_takes_ordinary_names():
    # `outputs` is a wrapper argument of a terminal method only, `options` of a
    # state-mutating one only.
    source = generate_python(_artifact(
        methods=(('connect', ()), ('spend', ('sig', 'fromKey', 'options', '_x1')))))
    compile(source, 'wrapper.py', 'exec')


class _Recorder:
    """Stands in for RunarContract: returns the call it was given."""

    def __getattr__(self, name):
        return lambda *args: (name, *args)


def _load_wrapper(artifact):
    scope: dict = {}
    exec(compile(generate_python(artifact), 'wrapper.py', 'exec'), scope)
    wrapper = object.__new__(scope['VaultContract'])
    wrapper._inner = _Recorder()
    return wrapper


def test_a_user_param_named_prepared_reaches_the_contract():
    # `prepared` is an argument of finalize_spend, which takes Sig params only.
    w = _load_wrapper(_artifact(methods=(('spend', ('sig', 'prepared')),)))
    assert w.spend(prepared=5) == ('call', 'spend', [None, 5], None, None, None)
    assert w.prepare_spend(prepared=5) == ('prepare_call', 'spend', [None, 5], None, None, None)
    assert w.finalize_spend('p', sig='aa') == ('finalize_call', 'p', {0: 'aa'}, None)


@pytest.mark.parametrize('name', ['signer', 'options', 'outputs', 'call_opts'])
def test_a_sig_param_may_use_a_name_finalize_does_not(name):
    w = _load_wrapper(_artifact(methods=(('spend', (f'Sig:{name}', 'x')),)))
    assert w.spend(5) == ('call', 'spend', [None, 5], None, None, None)
    assert w.finalize_spend('p', **{name: 'aa'}) == ('finalize_call', 'p', {0: 'aa'}, None)
