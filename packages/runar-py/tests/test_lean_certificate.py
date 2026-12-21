"""Tests for Lean 4 proof certificate verification in runar-py."""

from __future__ import annotations

import json
from pathlib import Path

from runar.sdk.lean_certificate import (
    VerifyLeanCertificateOptions,
    assert_valid_lean_certificate,
    compute_artifact_script_sha256,
    verify_deployed_locking_script,
    verify_lean_certificate,
)
from runar.sdk.types import Abi, AbiParam, LeanCertificate, RunarArtifact, StateField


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
