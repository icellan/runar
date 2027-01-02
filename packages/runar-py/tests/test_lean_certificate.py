"""Tests for Lean 4 proof certificate verification in runar-py."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from pathlib import Path

from runar.sdk.contract import RunarContract
from runar.sdk.lean_certificate import (
    VerifyLeanCertificateOptions,
    assert_valid_lean_certificate,
    build_lean_deployed_verify_spec,
    compute_artifact_script_sha256,
    verify_deployed_locking_script,
    verify_lean_certificate,
)
from runar.sdk.types import (
    Abi,
    AbiParam,
    CodePartLenSlot,
    CodeSepIndexSlot,
    ConstructorSlot,
    LeanCertificate,
    RunarArtifact,
    StateField,
)


def test_shared_lean_certificate_vectors() -> None:
    vec_path = Path(__file__).resolve().parents[3] / 'conformance' / 'lean-certificate-vectors.json'
    data = json.loads(vec_path.read_text(encoding='utf-8'))
    assert data['vectors'], 'expected non-empty shared certificate vectors'
    for vec in data['vectors']:
        art = RunarArtifact.from_dict(vec['artifact'])
        raw_opts = vec.get('options', {})
        opts = VerifyLeanCertificateOptions(
            require_script_sha256=raw_opts.get('requireScriptSha256', True),
            expected_fold=raw_opts.get('expectedFold'),
            require_direct=raw_opts.get('requireDirect', False),
        )
        res = verify_lean_certificate(art, opts)
        assert res.valid == vec['expectValid'], f"{vec['name']}: reasons={res.reasons}"
        if 'expectScope' in vec:
            assert res.scope == vec['expectScope'], f"{vec['name']}: got scope={res.scope}"


def test_deployed_locking_script_coverage_levels() -> None:
    sha = compute_artifact_script_sha256('51')
    cert = LeanCertificate(
        theorem='RunarVerification.Stack.CompSim.compileSafe_compSim_cf_acceptAgrees',
        deployment='direct',
        fold='fold-off',
        compiler_axioms=0,
        native_decide_in_tcb=False,
        script_sha256=sha,
    )
    art = RunarArtifact(version='runar-v0.4.4', contract_name='AlwaysTrue', script='51', lean_certificate=cert)
    assert assert_valid_lean_certificate(art) == cert
    dep = verify_deployed_locking_script(art, [], VerifyLeanCertificateOptions(require_exact_locking_script=True))
    assert dep.valid and dep.exact_locking_script_covered and dep.coverage_level == 'deployed-exact'

    st_sha = compute_artifact_script_sha256('517551')
    st_art = RunarArtifact(
        version='runar-v0.4.4',
        contract_name='StatefulCounter',
        script='517551',
        abi=Abi(constructor_params=[AbiParam(name='count', type='bigint')]),
        state_fields=[StateField(name='count', type='bigint', index=0, ctor_param_index=0)],
        lean_certificate=LeanCertificate(
            theorem=cert.theorem,
            deployment='direct',
            fold='fold-off',
            compiler_axioms=0,
            native_decide_in_tcb=False,
            script_sha256=st_sha,
        ),
    )
    strict = verify_deployed_locking_script(st_art, [1], VerifyLeanCertificateOptions(require_exact_locking_script=True))
    assert not strict.valid and strict.coverage_level == 'direct-stateful-prefix'
    allowed = verify_deployed_locking_script(
        st_art,
        [1],
        VerifyLeanCertificateOptions(require_exact_locking_script=True, allow_stateful_op_return_suffix=True),
    )
    assert allowed.valid and allowed.coverage_level == 'direct-stateful-prefix'


def test_build_lean_deployed_verify_spec_fixed_array() -> None:
    tpl_hex = '00ab000400000000819c6951'
    art = RunarArtifact(
        version='runar-v0.4.4',
        contract_name='SampleGrid',
        script=tpl_hex,
        abi=Abi(constructor_params=[AbiParam(name='tag', type='ByteString')]),
        constructor_slots=[ConstructorSlot(param_index=0, byte_offset=0)],
        code_sep_index_slots=[CodeSepIndexSlot(byte_offset=2, code_sep_index=1)],
        code_part_len_slots=[CodePartLenSlot(byte_offset=4)],
        state_fields=[
            StateField(
                name='grid',
                type='FixedArray<FixedArray<bigint, 2>, 2>',
                index=1,
                initial_value=[[1, 2], [3, 4]],
                fixed_array={
                    'elementType': 'FixedArray<bigint, 2>',
                    'length': 2,
                    'syntheticNames': ['grid__0', 'grid__1', 'grid__2', 'grid__3'],
                },
            )
        ],
    )
    contract = RunarContract(art, ['aabbcc'])
    spec = build_lean_deployed_verify_spec(contract, ['aabbcc'])
    assert spec['templateHex'] == tpl_hex
    assert spec['deployedHex'] == contract.get_locking_script().lower()
    assert spec['encodedConstructorArgs'] == ['03aabbcc']
    assert spec['stateHex'] == '0100000000000000020000000000000003000000000000000400000000000000'
    assert spec['stateFields'][0]['fixedArray']['syntheticNames'] == ['grid__0', 'grid__1', 'grid__2', 'grid__3']
    assert spec['stateValues']['grid'] == [['1', '2'], ['3', '4']]

    # Wave 91: Live end-to-end check against Lean `runarVerify --verify-deployed` when RUNAR_VERIFY_BIN is set.
    verify_bin = os.environ.get('RUNAR_VERIFY_BIN', '')
    if verify_bin:
        with tempfile.TemporaryDirectory() as tmp:
            spec_path = Path(tmp) / 'sample-grid.json'
            spec_path.write_text(json.dumps(spec), encoding='utf-8')
            proc = subprocess.run(
                [verify_bin, '--allow-assembly-only', '--json', '--verify-deployed', str(spec_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 0, proc.stdout + proc.stderr
            res = json.loads(proc.stdout)
            assert res['ok'] is True and res['deployedByteMatch'] is True and res['assemblyMatch'] is True

            tampered = dict(spec, deployedHex=spec['deployedHex'] + '51')
            t_path = Path(tmp) / 'sample-grid-tampered.json'
            t_path.write_text(json.dumps(tampered), encoding='utf-8')
            t_proc = subprocess.run(
                [verify_bin, '--allow-assembly-only', '--json', '--verify-deployed', str(t_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            assert t_proc.returncode != 0

            p2pkh_dir = Path(__file__).resolve().parents[3] / 'conformance' / 'tests' / 'basic-p2pkh'
            if (p2pkh_dir / 'expected-ir.json').exists():
                tpl = (p2pkh_dir / 'expected-script.hex').read_text(encoding='utf-8').strip()
                pkh_arg = '11' * 20
                p_art = RunarArtifact(
                    version='runar-v0.4.4',
                    contract_name='P2PKH',
                    script=tpl,
                    abi=Abi(constructor_params=[AbiParam(name='pubKeyHash', type='Addr')]),
                    constructor_slots=[ConstructorSlot(param_index=0, byte_offset=2)],
                )
                p_contract = RunarContract(p_art, [pkh_arg])
                p_spec = build_lean_deployed_verify_spec(p_contract, [pkh_arg])
                p_spec['ir'] = json.loads((p2pkh_dir / 'expected-ir.json').read_text(encoding='utf-8'))
                p_path = Path(tmp) / 'p2pkh.json'
                p_path.write_text(json.dumps(p_spec), encoding='utf-8')
                p_proc = subprocess.run(
                    [verify_bin, '--json', '--verify-deployed', str(p_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                assert p_proc.returncode == 0, p_proc.stdout + p_proc.stderr
                p_res = json.loads(p_proc.stdout)
                assert p_res['ok'] is True and p_res['templateVerified'] is True
                assert p_res.get('verificationScope') == 'bound-program-and-assembly'
                assert 'compileHexSafe_complete_cf_acceptAgreesClean' in (p_res.get('theorem') or '')
