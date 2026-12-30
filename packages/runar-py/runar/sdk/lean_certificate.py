"""Runtime guard for Lean 4 proof certificates (Wave 62 cross-SDK parity)."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Literal

from runar.sdk.contract import RunarContract, _encode_arg
from runar.sdk.ordinals import build_inscription_envelope
from runar.sdk.types import LeanCertificate, RunarArtifact

VALID_DEPLOYMENTS = frozenset({'direct', 'parametric-ctor', 'canonical-ctor'})
VALID_FOLDS = frozenset({'fold-off', 'fold-on'})
SHA256_HEX_RE = re.compile(r'^[0-9a-f]{64}$')
EVEN_HEX_RE = re.compile(r'^(?:[0-9a-fA-F]{2})*$')

DeployedCoverageLevel = Literal[
    'deployed-exact',
    'direct-stateful-prefix',
    'direct-stateless',
    'template',
]


@dataclass
class VerifyLeanCertificateOptions:
    require_script_sha256: bool = True
    expected_fold: str | None = None
    expected_theorem_prefix: str = 'RunarVerification.'
    require_direct: bool = False
    require_exact_locking_script: bool = False
    allow_stateful_op_return_suffix: bool = False


@dataclass
class LeanCertificateVerificationResult:
    valid: bool
    reasons: list[str] = field(default_factory=list)
    certificate: LeanCertificate | None = None
    computed_script_sha256: str | None = None
    scope: str | None = None  # 'direct' | 'template'


@dataclass
class DeployedLockingScriptVerificationResult(LeanCertificateVerificationResult):
    template_matched: bool = False
    exact_locking_script_covered: bool = False
    coverage_level: DeployedCoverageLevel | None = None
    final_locking_script: str | None = None
    final_locking_script_sha256: str | None = None


def compute_artifact_script_sha256(script_hex: str) -> str:
    if not isinstance(script_hex, str) or not EVEN_HEX_RE.match(script_hex):
        raise ValueError('compute_artifact_script_sha256: artifact.script must be an even-length hex string')
    return hashlib.sha256(bytes.fromhex(script_hex)).hexdigest()


def verify_lean_certificate(
    artifact: RunarArtifact,
    options: VerifyLeanCertificateOptions | None = None,
) -> LeanCertificateVerificationResult:
    opts = options or VerifyLeanCertificateOptions()
    cert = artifact.lean_certificate if artifact is not None else None
    if cert is None:
        return LeanCertificateVerificationResult(
            valid=False,
            reasons=['artifact.leanCertificate is missing'],
        )

    reasons: list[str] = []

    if not isinstance(cert.theorem, str) or not cert.theorem.strip():
        reasons.append('leanCertificate.theorem must be a non-empty string')
    elif opts.expected_theorem_prefix and not cert.theorem.startswith(opts.expected_theorem_prefix):
        reasons.append(
            f'leanCertificate.theorem must start with "{opts.expected_theorem_prefix}", got "{cert.theorem}"'
        )

    if not isinstance(cert.deployment, str) or cert.deployment not in VALID_DEPLOYMENTS:
        reasons.append(
            f'leanCertificate.deployment must be "direct", "parametric-ctor", or "canonical-ctor", got {cert.deployment!r}'
        )
    elif opts.require_direct and cert.deployment != 'direct':
        reasons.append(
            f'leanCertificate.deployment must be "direct" when requireDirect=true, got "{cert.deployment}"'
        )

    if not isinstance(cert.fold, str) or cert.fold not in VALID_FOLDS:
        reasons.append(
            f'leanCertificate.fold must be "fold-off" or "fold-on", got {cert.fold!r}'
        )
    elif opts.expected_fold and cert.fold != opts.expected_fold:
        reasons.append(
            f'leanCertificate.fold expected "{opts.expected_fold}", got "{cert.fold}"'
        )

    if type(cert.compiler_axioms) is not int or cert.compiler_axioms != 0:
        reasons.append(
            f'leanCertificate.compilerAxioms must be 0, got {cert.compiler_axioms!r}'
        )

    if cert.native_decide_in_tcb is not False:
        reasons.append(
            f'leanCertificate.nativeDecideInTCB must be false, got {cert.native_decide_in_tcb!r}'
        )

    computed_sha: str | None = None
    if not isinstance(artifact.script, str) or not EVEN_HEX_RE.match(artifact.script):
        reasons.append('artifact.script must be an even-length hex string')
    else:
        computed_sha = compute_artifact_script_sha256(artifact.script)

    if cert.script_sha256 is None:
        if opts.require_script_sha256:
            reasons.append('leanCertificate.scriptSha256 is required but missing')
    elif not isinstance(cert.script_sha256, str) or not SHA256_HEX_RE.match(cert.script_sha256):
        reasons.append(
            f'leanCertificate.scriptSha256 must be a 64-character lowercase hex digest, got {cert.script_sha256!r}'
        )
    elif computed_sha is not None and cert.script_sha256 != computed_sha:
        reasons.append(
            f'leanCertificate.scriptSha256 mismatch: certificate has {cert.script_sha256}, artifact.script hashes to {computed_sha}'
        )

    return LeanCertificateVerificationResult(
        valid=len(reasons) == 0,
        reasons=reasons,
        certificate=cert,
        computed_script_sha256=computed_sha,
        scope='direct' if cert.deployment == 'direct' else 'template',
    )


def _classify_coverage_level(
    artifact: RunarArtifact,
    deployment: str,
    final_locking_script: str,
) -> DeployedCoverageLevel:
    if deployment != 'direct':
        return 'template'
    certified_hex = artifact.script.lower()
    if final_locking_script == certified_hex:
        return 'deployed-exact'
    if artifact.state_fields and final_locking_script.startswith(f'{certified_hex}6a'):
        return 'direct-stateful-prefix'
    return 'direct-stateless'


def verify_contract_instance(
    contract: RunarContract,
    options: VerifyLeanCertificateOptions | None = None,
) -> DeployedLockingScriptVerificationResult:
    opts = options or VerifyLeanCertificateOptions()
    base_opts = VerifyLeanCertificateOptions(
        require_script_sha256=opts.require_script_sha256,
        expected_fold=opts.expected_fold,
        expected_theorem_prefix=opts.expected_theorem_prefix,
        require_direct=opts.require_direct or opts.require_exact_locking_script,
        require_exact_locking_script=opts.require_exact_locking_script,
        allow_stateful_op_return_suffix=opts.allow_stateful_op_return_suffix,
    )
    base = verify_lean_certificate(contract.artifact, base_opts)
    reasons = list(base.reasons)
    template_matched = base.valid

    final_hex: str | None = None
    final_sha: str | None = None
    exact_covered = False
    coverage_level: DeployedCoverageLevel | None = None

    if base.valid and base.certificate is not None:
        final_hex = contract.get_locking_script().lower()
        final_sha = compute_artifact_script_sha256(final_hex)
        coverage_level = _classify_coverage_level(contract.artifact, base.certificate.deployment, final_hex)
        exact_covered = coverage_level == 'deployed-exact'
        stateful_allowed = (
            opts.allow_stateful_op_return_suffix and coverage_level == 'direct-stateful-prefix'
        )
        if opts.require_exact_locking_script and not exact_covered and not stateful_allowed:
            reasons.append(
                f'deployed locking script SHA-256 ({final_sha}, coverageLevel={coverage_level}) differs from certified template artifact.script SHA-256 ({base.computed_script_sha256})'
            )

    return DeployedLockingScriptVerificationResult(
        valid=len(reasons) == 0,
        reasons=reasons,
        certificate=base.certificate,
        computed_script_sha256=base.computed_script_sha256,
        scope=base.scope,
        template_matched=template_matched,
        exact_locking_script_covered=exact_covered,
        coverage_level=coverage_level,
        final_locking_script=final_hex,
        final_locking_script_sha256=final_sha,
    )


def verify_deployed_locking_script(
    artifact: RunarArtifact,
    constructor_args: list[Any],
    options: VerifyLeanCertificateOptions | None = None,
) -> DeployedLockingScriptVerificationResult:
    opts = options or VerifyLeanCertificateOptions()
    base_opts = VerifyLeanCertificateOptions(
        require_script_sha256=opts.require_script_sha256,
        expected_fold=opts.expected_fold,
        expected_theorem_prefix=opts.expected_theorem_prefix,
        require_direct=opts.require_direct or opts.require_exact_locking_script,
    )
    base = verify_lean_certificate(artifact, base_opts)
    if not base.valid or base.certificate is None:
        return DeployedLockingScriptVerificationResult(
            valid=False,
            reasons=list(base.reasons),
            certificate=base.certificate,
            computed_script_sha256=base.computed_script_sha256,
            scope=base.scope,
            template_matched=False,
            exact_locking_script_covered=False,
        )
    contract = RunarContract(artifact, constructor_args)
    return verify_contract_instance(contract, opts)


def assert_valid_lean_certificate(
    artifact: RunarArtifact,
    options: VerifyLeanCertificateOptions | None = None,
) -> LeanCertificate:
    res = verify_lean_certificate(artifact, options)
    if not res.valid or res.certificate is None:
        raise ValueError(f'Invalid Lean 4 certificate: {"; ".join(res.reasons)}')
    return res.certificate


def _unwrap_fixed_array_leaf(ty: str) -> str:
    cur = ty.strip()
    while cur.startswith('FixedArray<') and cur.endswith('>'):
        inner = cur[len('FixedArray<'):-1]
        depth = 0
        split_at = -1
        for i in range(len(inner) - 1, -1, -1):
            ch = inner[i]
            if ch == '>':
                depth += 1
            elif ch == '<':
                depth -= 1
            elif ch == ',' and depth == 0:
                split_at = i
                break
        if split_at < 0:
            break
        cur = inner[:split_at].strip()
    return cur


def _serialize_state_val_for_spec(val: Any, leaf_ty: str) -> Any:
    if isinstance(val, (list, tuple)):
        out = []
        for el in val:
            sv = _serialize_state_val_for_spec(el, leaf_ty)
            if sv is None:
                return None
            out.append(sv)
        return out
    if leaf_ty == 'bigint':
        if isinstance(val, bool):
            return None
        if isinstance(val, int):
            return str(val)
        return None
    if leaf_ty == 'boolean':
        return val if isinstance(val, bool) else None
    if isinstance(val, str):
        return val.lower()
    return None


def build_lean_deployed_verify_spec(
    contract: RunarContract,
    constructor_args: list[Any],
    *,
    name: str | None = None,
    deployed_hex: str | None = None,
    include_ir: bool = True,
) -> dict[str, Any]:
    """Wave 89: Build the exact JSON spec consumed by `runarVerify --verify-deployed`."""
    artifact = contract.artifact
    computed_deployed = contract.get_locking_script().lower()
    code_part_hex = contract._build_code_script().lower()
    if contract.inscription is not None:
        code_part_hex += build_inscription_envelope(
            contract.inscription.content_type,
            contract.inscription.data,
        ).lower()
    final_deployed = (deployed_hex if deployed_hex is not None else computed_deployed).lower()

    state_hex: str | None = None
    if len(computed_deployed) > len(code_part_hex) and computed_deployed.startswith(f'{code_part_hex}6a'):
        state_hex = computed_deployed[len(code_part_hex) + 2:]

    ctor_slots = [
        {'paramIndex': s.param_index, 'byteOffset': s.byte_offset}
        for s in artifact.constructor_slots
    ]
    cs_slots = [
        {'byteOffset': s.byte_offset, 'codeSepIndex': s.code_sep_index}
        for s in artifact.code_sep_index_slots
    ]
    len_slots = [
        {'byteOffset': s.byte_offset}
        for s in artifact.code_part_len_slots
    ]

    max_param_idx = max([s.param_index for s in artifact.constructor_slots] + [len(constructor_args) - 1], default=-1)
    encoded_args: list[str] = []
    for i in range(max_param_idx + 1):
        if i < len(constructor_args) and constructor_args[i] is not None:
            encoded_args.append(_encode_arg(constructor_args[i]).lower())
        else:
            encoded_args.append('00')

    spec: dict[str, Any] = {
        'name': name if name is not None else artifact.contract_name,
        'templateHex': artifact.script.lower(),
        'deployedHex': final_deployed,
        'constructorSlots': ctor_slots,
        'codeSepIndexSlots': cs_slots,
        'codePartLenSlots': len_slots,
        'encodedConstructorArgs': encoded_args,
    }
    if contract.inscription is not None:
        spec['inscription'] = {
            'contentType': contract.inscription.content_type,
            'dataHex': contract.inscription.data.lower(),
        }
    if state_hex:
        spec['stateHex'] = state_hex
        if artifact.state_fields:
            state_record = contract._state
            state_values: dict[str, Any] = {}
            all_ok = True
            for f in artifact.state_fields:
                leaf_ty = _unwrap_fixed_array_leaf(f.type) if f.fixed_array else f.type
                if f.fixed_array:
                    had_grouped = False
                    if f.name in state_record and state_record[f.name] is not None:
                        sv = _serialize_state_val_for_spec(state_record[f.name], leaf_ty)
                        if sv is None:
                            all_ok = False
                            break
                        state_values[f.name] = sv
                        had_grouped = True
                    all_synth = True
                    for sn in f.fixed_array.get('syntheticNames', []):
                        if sn in state_record and state_record[sn] is not None:
                            sv = _serialize_state_val_for_spec(state_record[sn], leaf_ty)
                            if sv is None:
                                all_ok = False
                                break
                            state_values[sn] = sv
                        else:
                            all_synth = False
                    if not all_ok or (not had_grouped and not all_synth):
                        all_ok = False
                        break
                else:
                    sv = _serialize_state_val_for_spec(state_record.get(f.name), leaf_ty)
                    if sv is None:
                        all_ok = False
                        break
                    state_values[f.name] = sv
            if all_ok:
                spec['stateFields'] = [
                    (
                        {
                            'name': f.name,
                            'type': f.type,
                            'index': f.index,
                            'fixedArray': {
                                'elementType': f.fixed_array['elementType'],
                                'length': f.fixed_array['length'],
                                'syntheticNames': list(f.fixed_array['syntheticNames']),
                            },
                        }
                        if f.fixed_array
                        else {'name': f.name, 'type': f.type, 'index': f.index}
                    )
                    for f in artifact.state_fields
                ]
                spec['stateValues'] = state_values
    if include_ir and artifact.anf is not None:
        spec['ir'] = artifact.anf
    return spec
