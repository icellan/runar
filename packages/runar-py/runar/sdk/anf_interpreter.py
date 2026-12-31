"""Lightweight ANF interpreter for auto-computing state transitions.

Given a compiled artifact's ANF IR, the current contract state, and
method arguments, this interpreter walks the ANF bindings and computes
the new state. It handles ``update_prop`` nodes to track state mutations,
while skipping on-chain-only operations like ``check_preimage``,
``deserialize_state``, and ``get_state_script``. ``add_data_output`` and
``add_raw_output`` are surfaced through the result envelope rather than
skipped — see below.

This enables the SDK to auto-compute ``newState`` for stateful contract
calls, so callers don't need to duplicate contract logic.

Three execution modes are exposed:

* **Lenient** (:func:`compute_new_state`, :func:`compute_new_state_and_data_outputs`)
  — skips ``assert`` predicates, deferring enforcement to the on-chain script.
* **Strict** (:func:`execute_strict`) — evaluates every ``assert`` predicate and
  raises :class:`AssertionFailureError` (carrying the contract method + ANF
  binding name) on the first falsy one. Crypto built-ins (``checkSig``,
  ``checkMultiSig``, ``checkPreimage``) still mock-return ``True`` in strict
  mode; only explicit ``assert(...)`` predicates are enforced.
* **On-chain authoritative** (:func:`execute_on_chain_authoritative`) — strict
  assert enforcement PLUS real ECDSA / SHA-256 preimage verification against a
  caller-supplied 32-byte ``sighash`` (BIP-143). ``checkSig(sig, pk)`` only
  passes if the supplied DER signature verifies against the supplied SEC1
  public key over the supplied sighash; ``checkPreimage(preimage)`` only
  passes if ``SHA256(SHA256(preimage)) == sighash``. The signature shape
  requires the caller to provide the sighash up front via
  :class:`OnChainCryptoContext`, so this mode cannot be invoked accidentally
  without the cryptographic inputs.

All three modes return a 3-tuple ``(state, data_outputs, raw_outputs)``.
``raw_outputs`` collects entries from ``this.addRawOutput(satoshis,
scriptBytes)`` in the method body; the script bytes are caller-supplied raw
locking-script hex and the simulator does NOT introspect them — it forwards
them verbatim so an off-chain transaction builder can splice them in at the
correct position.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from runar._ripemd160 import ripemd160_digest


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

class AssertionFailureError(Exception):
    """Raised by :func:`execute_strict` on the first failing ``assert`` predicate.

    Carries enough context to point a developer at the exact ANF binding that
    aborted: the method being executed (``method_name``) and the binding name
    (``binding_name``, e.g. ``t17`` or ``assertPositive``). The string form
    matches the TS / Go / Java / Zig SDKs byte-for-byte so cross-tier diffing
    on the wire is stable.
    """

    def __init__(self, method_name: str, binding_name: str) -> None:
        super().__init__(
            f"assert failed in {method_name}: binding '{binding_name}' "
            f"evaluated to false"
        )
        self.method_name = method_name
        self.binding_name = binding_name

    def __str__(self) -> str:
        return (
            f"assert failed in {self.method_name}: binding "
            f"'{self.binding_name}' evaluated to false"
        )


class OnChainCryptoContext:
    """Cryptographic context for :func:`execute_on_chain_authoritative`.

    Carries the 32-byte BIP-143 sighash digest the on-chain VM would verify
    signatures against (and that the caller would have signed before
    broadcasting). The interpreter:

    * verifies ``checkSig(sig, pk)`` by parsing ``pk`` as SEC1 secp256k1
      (33-byte compressed or 65-byte uncompressed), parsing ``sig`` as DER
      (with the optional trailing sighash byte stripped — Bitcoin convention),
      and ECDSA-verifying against this sighash. Any mismatch returns ``False``,
      tripping the enclosing ``assert(...)`` and raising
      :class:`AssertionFailureError`.
    * verifies ``checkMultiSig(sigs, pks)`` as ``OP_CHECKMULTISIG`` does: last
      signature against last key first, the same encoding gates on every
      examined pair, NULLFAIL on a failing check with a non-empty signature
      (N-259, see :func:`_verify_multi_sig`).
    * verifies ``checkPreimage(preimage)`` by computing
      ``hash256(preimage) == SHA256(SHA256(preimage))`` and byte-comparing it
      to this sighash — the on-chain ``OP_PUSH_TX`` semantic.

    Construct with either a 64-character hex string (with or without ``0x``
    prefix) or a 32-byte ``bytes`` / ``bytearray`` value.

    ``artifact`` is the :class:`RunarArtifact` the ANF belongs to. It is needed
    when the method calls ``checkPreimage``, as every stateful method does: with
    the constructor args it gives the script the preimage must carry. Without
    it such a call is refused.
    """

    __slots__ = ("sighash", "artifact")

    def __init__(self, sighash: Union[str, bytes, bytearray], artifact: Any = None) -> None:
        if isinstance(sighash, str):
            s = sighash[2:] if sighash.startswith("0x") or sighash.startswith("0X") else sighash
            try:
                b = bytes.fromhex(s)
            except ValueError as exc:
                raise ValueError(
                    f"OnChainCryptoContext: invalid sighash hex: {exc}"
                ) from exc
        elif isinstance(sighash, (bytes, bytearray)):
            b = bytes(sighash)
        else:
            raise TypeError(
                "OnChainCryptoContext: sighash must be hex str or bytes, "
                f"got {type(sighash).__name__}"
            )
        if len(b) != 32:
            raise ValueError(
                "OnChainCryptoContext: sighash must be exactly 32 bytes, "
                f"got {len(b)}"
            )
        self.sighash: bytes = b
        self.artifact = artifact


class OnChainUnverifiableError(AssertionFailureError):
    """Raised by :func:`execute_on_chain_authoritative` when a check the
    compiled script performs cannot be reproduced off-chain, or the
    reproduction disagrees with the preimage. A refusal, like an
    :class:`AssertionFailureError`."""

    def __init__(self, method_name: str, binding_name: str, reason: str) -> None:
        super().__init__(method_name, binding_name)
        self.reason = reason

    def __str__(self) -> str:
        return (
            f"on-chain check refused in {self.method_name} at binding "
            f"'{self.binding_name}': {self.reason}"
        )


# F-0227 round 2: (offset, length) of each BIP-143 preimage field the compiled
# extractors split out. A non-negative offset counts from the start, a negative
# one from the end. ``None`` length = variable (scriptCode: offset 104 up to 52
# bytes from the end). ``kind``: 'u' = zero-padded OP_BIN2NUM (unsigned),
# 's' = plain OP_BIN2NUM (script number), 'b' = bytes.
_PREIMAGE_EXTRACTORS = {
    'extractVersion': (0, 4, 'u'),
    'extractHashPrevouts': (4, 32, 'b'),
    'extractHashSequence': (36, 32, 'b'),
    'extractOutpoint': (68, 36, 'b'),
    'extractInputIndex': (100, 4, 's'),
    'extractScriptCode': (104, None, 'b'),
    'extractAmount': (-52, 8, 's'),
    'extractSequence': (-44, 4, 'u'),
    'extractOutputHash': (-40, 32, 'b'),
    'extractOutputs': (-40, 32, 'b'),
    'extractLocktime': (-8, 4, 'u'),
    'extractSigHashType': (-4, 4, 'u'),
}


def _preimage_slice(func: str, pre: bytes) -> bytes:
    """The bytes ``func`` splits out of ``pre``; ValueError (the module's
    opcode-abort signal) where the script's OP_SPLIT would be out of range."""
    off, length, _ = _PREIMAGE_EXTRACTORS[func]
    if length is None:
        if len(pre) < off + 52:
            raise ValueError(f'{func}: preimage of {len(pre)} bytes is too short; OP_SPLIT aborts')
        return pre[off:len(pre) - 52]
    start = off if off >= 0 else len(pre) + off
    if start < 0 or start + length > len(pre):
        raise ValueError(f'{func}: preimage of {len(pre)} bytes is too short; OP_SPLIT aborts')
    return pre[start:start + length]


def _extract_from_preimage(func: str, preimage_val: Any) -> Any:
    pre = _to_byte_array(preimage_val)
    if pre is None:
        raise ValueError(
            f'{func}: on-chain mode needs the preimage as hex or bytes; '
            f'got {type(preimage_val).__name__}'
        )
    field = _preimage_slice(func, pre)
    kind = _PREIMAGE_EXTRACTORS[func][2]
    if kind == 'u':
        return int.from_bytes(field, 'little')
    if kind == 's':
        return _bin2num_int(field.hex())
    return field.hex()


def _script_code_script(script_code: bytes) -> Optional[bytes]:
    """The script in a ``scriptCode``, or ``None`` when its CompactSize length
    is wrong."""
    first = script_code[0] if script_code else 0
    size = {0xfd: 2, 0xfe: 4, 0xff: 8}.get(first, 0)
    script = script_code[1 + size:]
    length = int.from_bytes(script_code[1:1 + size], 'little') if size else first
    return script if length == len(script) else None


def _state_section(script_code: bytes) -> Optional[bytes]:
    """The bytes after the OP_RETURN that separates code from state, or ``None``."""
    from runar.sdk.state import find_last_op_return

    script = _script_code_script(script_code)
    if script is None:
        return None
    at = find_last_op_return(script.hex())
    return None if at < 0 else script[at // 2 + 1:]


def _check_preimage_state(preimage_val: Any, anf: dict, env: Dict[str, Any],
                          strict: '_StrictCtx', binding_name: str) -> bytes:
    """Refuse unless the state section of the preimage's scriptCode is the
    serialization of the mutable properties the interpreter is running with.
    The whole section is compared: with a variable-length field, another
    state's bytes can end with the caller's. Returns the section."""
    from runar.sdk.state import serialize_state
    from runar.sdk.types import StateField

    script_code = _preimage_slice('extractScriptCode', _to_byte_array(preimage_val))
    fields = [
        StateField(name=p['name'], type=p['type'], index=i)
        for i, p in enumerate(anf.get('properties', []))
        if not p.get('readonly', False)
    ]
    try:
        state = bytes.fromhex(serialize_state(fields, {f.name: env.get(f.name) for f in fields}))
    except (ValueError, TypeError) as exc:
        raise OnChainUnverifiableError(
            strict.method_name, binding_name, f'the current state cannot be serialized: {exc}',
        ) from exc
    if _state_section(script_code) != state:
        raise OnChainUnverifiableError(
            strict.method_name, binding_name,
            "the preimage's scriptCode does not carry the state the call runs with",
        )
    return state


def _check_preimage_script(preimage_val: Any, state: Optional[bytes], constructor_args: list,
                           strict: '_StrictCtx', binding_name: str) -> None:
    """Refuse unless the preimage's scriptCode is the script of the artifact
    with ``constructor_args`` and ``state``, from after the OP_CODESEPARATOR the
    method checks its preimage at. An inscription in it is data, not code: it is
    taken over."""
    from runar.sdk.contract import RunarContract
    from runar.sdk.ordinals import parse_inscription_envelope

    script = _script_code_script(_preimage_slice('extractScriptCode', _to_byte_array(preimage_val)))
    artifact = strict.real_crypto.artifact
    if artifact is None:
        raise OnChainUnverifiableError(
            strict.method_name, binding_name,
            "the artifact is needed to compare the preimage's scriptCode with the contract's script",
        )
    try:
        contract = RunarContract(artifact, constructor_args)
        inscription = parse_inscription_envelope((script or b'').hex())
        if inscription is not None:
            contract.with_inscription(inscription)
        tail = '' if state is None else '6a' + state.hex()
        expected = bytes.fromhex(contract._preimage_script(strict.method_name, binding_name, tail))
    except Exception as exc:
        raise OnChainUnverifiableError(
            strict.method_name, binding_name, f"the contract's script cannot be built: {exc}",
        ) from exc
    if script != expected:
        raise OnChainUnverifiableError(
            strict.method_name, binding_name, "the preimage's scriptCode is not the script of this contract",
        )


class _BoundPreimage(bytes):
    """The ``script_bytes`` entry of a preimage argument that ``_bind_preimage``
    has checked. It is a ByteString, never a script number."""


def _param_slot(anf: Optional[dict], name: str) -> str:
    """The ``env`` / ``script_bytes`` key of parameter ``name``. A property and a
    parameter of one name are two values on chain, so the parameter gets a key of
    its own: ``load_param`` and ``load_prop`` must not read each other's value."""
    if any(p['name'] == name for p in (anf or {}).get('properties', [])):
        return f'{name}@param'
    return name


def _bind_preimage(strict: '_StrictCtx', method: dict, anf: dict, env: Dict[str, Any],
                   constructor_args: list, script_bytes: Dict[str, bytes]) -> None:
    """Refuse unless the scriptCode of every SigHashPreimage argument whose
    hash256 is the sighash is this contract's: the state of the call, and the
    code the artifact and ``constructor_args`` give, from where the method checks
    that argument. Each one gets an entry in ``script_bytes``, which follows the
    value through aliases, branches and helpers."""
    for param in method.get('params', []):
        name = param['name']
        slot = _param_slot(anf, name)
        if param.get('type') != 'SigHashPreimage' or not _verify_preimage(env.get(slot), strict.real_crypto.sighash):
            continue
        has_state = any(not p.get('readonly', False) for p in anf.get('properties', []))
        state = _check_preimage_state(env[slot], anf, env, strict, name) if has_state else None
        _check_preimage_script(env[slot], state, constructor_args, strict, name)
        strict.preimage = _to_byte_array(env[slot])
        script_bytes[slot] = _BoundPreimage(strict.preimage)


_OTHER_DIGEST = (
    'a signature covers another digest than the supplied sighash: '
    'it is checked at another point of the script than the preimage, or has another sighash type'
)


def _check_signature_digest(sigs: Any, strict: '_StrictCtx', binding_name: str) -> None:
    """On chain each check hashes the transaction with the script from the last
    OP_CODESEPARATOR on, and a signature brings its own sighash type. This mode has
    one digest: that of the preimage, where the method checks it. Refuse a
    non-empty signature that has another one, before that check or of another type.
    Without a preimage the type is unknown and is not checked."""
    for sig in sigs if isinstance(sigs, list) else [sigs]:
        sig_bytes = _to_byte_array(sig)
        if not sig_bytes:
            continue
        strict.signed = True
        if strict.preimage is not None and not (
            strict.preimage_checked and _has_sighash_type(strict.preimage, sig_bytes[-1])
        ):
            raise OnChainUnverifiableError(strict.method_name, binding_name, _OTHER_DIGEST)


def _has_sighash_type(preimage: Any, sighash_type: int) -> bool:
    """The last four bytes of a BIP-143 preimage are its sighash type, little-endian."""
    return bytes(preimage[-4:]) == bytes([sighash_type, 0, 0, 0])


def _check_bound_preimage(preimage_val: Any, bound: bool, strict: '_StrictCtx', binding_name: str,
                          sighash_type: int = 0x41, binding_variant: Optional[str] = None) -> bool:
    """``checkPreimage`` on chain: ``False`` when the hash differs, or the sighash
    type is not the one the script appends to its signature. ``bound``: the
    operand is an argument that ``_bind_preimage`` compared with the contract's
    script. Equal bytes from elsewhere are not enough: this check may cover
    another part of it."""
    if strict.signed:
        raise OnChainUnverifiableError(strict.method_name, binding_name, _OTHER_DIGEST)
    if not _verify_preimage(preimage_val, strict.real_crypto.sighash):
        return False
    if not bound:
        raise OnChainUnverifiableError(
            strict.method_name, binding_name,
            'the preimage is not a SigHashPreimage argument of the method, so its scriptCode was not checked',
        )
    raw = _to_byte_array(preimage_val)
    if not _has_sighash_type(raw, sighash_type):
        return False
    if binding_variant == 'all' and int.from_bytes(bytes(raw[:4]), 'little', signed=True) <= 1:
        raise OnChainUnverifiableError(
            strict.method_name, binding_name,
            'the method has @bindingVariant all, so it needs a transaction with nVersion greater than 1',
        )
    strict.preimage_checked = True
    return True


class _StrictCtx:
    """Per-evaluation strict-mode handle. ``None`` (in callers) = lenient.

    When ``real_crypto`` is set, crypto built-ins (``checkSig``,
    ``checkMultiSig``, ``checkPreimage``) verify against
    ``real_crypto.sighash`` instead of mock-returning ``True``. A non-``None``
    ``real_crypto`` implies strict assert enforcement (the on-chain
    authoritative mode used by :func:`execute_on_chain_authoritative`).
    """

    __slots__ = (
        "method_name", "real_crypto", "mocked_prologue_asserts", "preimage", "preimage_checked", "signed",
    )

    def __init__(
        self,
        method_name: str,
        real_crypto: Optional[OnChainCryptoContext] = None,
    ) -> None:
        self.method_name = method_name
        self.real_crypto = real_crypto
        # F-164 (round 2): identity set (by ``id()`` -- dicts aren't
        # hashable, so this is the identity-equivalent of the TS
        # reference's ``Set<ANFValue>`` object-reference check) of the
        # auto-injected prologue's two assert VALUE dicts (checkPreimage's
        # assert + the sighash-type assert). Populated by ``_run_method``
        # only in plain strict mode (``real_crypto is None``); left empty
        # for ``execute_on_chain_authoritative``, which keeps enforcing
        # both for real.
        self.mocked_prologue_asserts: set = set()
        # The argument whose hash256 is the sighash, once ``_bind_preimage``
        # has checked its scriptCode.
        self.preimage: Optional[bytes] = None
        # A ``checkPreimage`` of that argument has passed in this run.
        self.preimage_checked = False
        # A non-empty signature has been checked in this run.
        self.signed = False


def _detect_auto_injected_prologue_asserts(body: List[dict]) -> set:
    """Python port of the TS reference's
    ``detectAutoInjectedPrologueAsserts`` (packages/runar-sdk/src/anf-interpreter.ts)
    -- see that function's doc comment for the full rationale. Structural
    (shape/position-based, NOT binding-name-based) detection of the fixed
    8-binding sequence ``compilers/python/runar_compiler/frontend/anf_lower.py``'s
    stateful-prologue emitter injects at the START of every public
    StatefulSmartContract method::

        [0] load_param txPreimage
        [1] check_preimage(preimage: [0])
        [2] assert([1])                              <- mocked in strict mode
        [3] load_param txPreimage
        [4] call extractSigHashType([3])
        [5] load_const <declared sighash mode>
        [6] bin_op === ([4], [5])
        [7] assert([6])                              <- mocked in strict mode

    This sequence can only appear at index 0 of a method body -- the
    compiler emits it before a single line of developer code, so a
    user-written assert (even one that also calls ``extractSigHashType``)
    is lowered AFTER it, at a later index, and is never matched here.

    We don't mark these two ANF nodes with the existing
    ``isAutoInjectedStateCheck`` field the way the exit-time
    continuation-hash assert is marked: that field is part of the
    serialized ANF IR, and setting it on the prologue asserts would add a
    key to ``conformance/tests/*/expected-ir.json`` for every stateful
    fixture -- a compiler-golden move this item must not cause.
    """
    if len(body) < 8:
        return set()
    b0, b1, b2, b3, b4, b5, b6, b7 = body[0:8]

    def is_load_tx_preimage(b: dict) -> bool:
        v = b.get('value', {})
        return v.get('kind') == 'load_param' and v.get('name') == 'txPreimage'

    if not is_load_tx_preimage(b0):
        return set()
    v1, v2, v3, v4, v5, v6, v7 = (b.get('value', {}) for b in (b1, b2, b3, b4, b5, b6, b7))
    if v1.get('kind') != 'check_preimage' or v1.get('preimage') != b0['name']:
        return set()
    if v2.get('kind') != 'assert' or v2.get('value') != b1['name']:
        return set()
    if not is_load_tx_preimage(b3):
        return set()
    if (
        v4.get('kind') != 'call'
        or v4.get('func') != 'extractSigHashType'
        or not v4.get('args')
        or v4['args'][0] != b3['name']
    ):
        return set()
    if v5.get('kind') != 'load_const':
        return set()
    if (
        v6.get('kind') != 'bin_op'
        or v6.get('op') != '==='
        or v6.get('left') != b4['name']
        or v6.get('right') != b5['name']
    ):
        return set()
    if v7.get('kind') != 'assert' or v7.get('value') != b6['name']:
        return set()
    return {id(v2), id(v7)}


# ---------------------------------------------------------------------------
# Witness-bridge context (intent-covenant intrinsics; BSVM Phase 13)
# ---------------------------------------------------------------------------

class WitnessBytesMissingError(Exception):
    """Raised when an intent-intrinsic desugar references an
    auto-injected witness parameter (``_prevOutScript_<idx>`` or
    ``_serialisedOutputs``) that the caller never supplied.

    Mirrors the TS reference interpreter's
    ``extractPrevOutputScript(<idx>) requires witness bytes`` /
    ``requireOutputP2PKH requires serialised-outputs witness bytes``
    explicit errors. Carries the missing parameter name so the test
    harness can surface a precise message to the developer.
    """

    def __init__(self, param_name: str) -> None:
        super().__init__(
            f"intent intrinsic requires witness bytes for "
            f"'{param_name}' but none were supplied"
        )
        self.param_name = param_name


class _IntentCtx:
    """Per-evaluation witness-bridge + mock-preimage handle.

    ``witness_bytes`` maps auto-injected ANF param names
    (``_prevOutScript_<idx>``, ``_serialisedOutputs``) to raw bytes.
    Looked up in :func:`_eval_value` when a ``load_param`` references one
    of those names — the interpreter returns the bytes as a hex string
    so downstream ``hash256`` / ``substr`` / ``===`` (with
    ``result_type='bytes'``) keep operating on the canonical hex-string
    representation the interpreter uses for ``ByteString`` values.

    ``mock_preimage`` carries numeric preimage fields (``locktime``,
    ``amount``, ``version``, ``sequence``) used by ``extractLocktime`` /
    ``extractAmount`` / ``extractVersion`` / ``extractSequence``.
    ``mock_preimage_bytes`` carries 32-byte preimage digests
    (``outputHash``, ``hashPrevouts``, ``hashSequence``, ``outpoint``)
    used by ``extractOutputHash`` etc. Both default to empty -- consumers
    that don't need intent semantics see the historical mock defaults.
    """

    __slots__ = ("witness_bytes", "mock_preimage", "mock_preimage_bytes")

    def __init__(self) -> None:
        self.witness_bytes: Dict[str, bytes] = {}
        self.mock_preimage: Dict[str, int] = {}
        self.mock_preimage_bytes: Dict[str, bytes] = {}


def compute_new_state(
    anf: dict,
    method_name: str,
    current_state: dict,
    args: dict,
    constructor_args: list = None,
    intent: Optional[_IntentCtx] = None,
) -> dict:
    """Compute the new state after executing a contract method.

    Args:
        anf: The ANF IR from the compiled artifact (plain dict from JSON).
        method_name: The method to execute (must be a public method).
        current_state: Current contract state (property name -> value).
        args: Method arguments (param name -> value).
        constructor_args: Constructor arg values (declaration order) for readonly fields.
        intent: R67 -- optional witness/mock-preimage context. Pass one with
            ``mock_preimage_bytes['scriptCode']`` set to give
            ``extractScriptCode`` the contract's real codePart instead of
            the historical empty dummy.

    Returns:
        The updated state (merged with current_state).
    """
    state, _, _ = compute_new_state_and_data_outputs(
        anf, method_name, current_state, args, constructor_args, intent=intent,
    )
    return state


def compute_new_state_and_data_outputs(
    anf: dict,
    method_name: str,
    current_state: dict,
    args: dict,
    constructor_args: list = None,
    ordered_outputs: Optional[List[dict]] = None,
    intent: Optional[_IntentCtx] = None,
) -> Tuple[dict, list, list]:
    """Like :func:`compute_new_state` but also returns data + raw outputs.

    ``ordered_outputs``, when a caller passes a fresh list, is populated with
    the state-class outputs in SOURCE order (finding G1): one entry per
    ``this.addOutput(...)`` (``{'kind': 'state', 'satoshis': int}``) and per
    ``this.addRawOutput(...)`` (``{'kind': 'raw', 'satoshis': int, 'script':
    hex}``), interleaved exactly as the method body emits them. The compiler
    folds these into the covenant continuation ``hashOutputs`` in this same
    order, so the SDK call path emits them at the right indices instead of
    dropping raw outputs. Data outputs (``add_data_output``) are NOT included —
    they always follow every state-class output in their own list. ``None``
    (the default) keeps the historical behaviour untouched.

    Data outputs come from ``this.addDataOutput(...)`` calls in the method
    body, in declaration order. Each entry is a
    ``{"script": hex, "satoshis": int}`` dict that becomes the payload of an
    ``OP_RETURN`` data output. The SDK uses these to populate the tx between
    state outputs and the change output so the on-chain continuation-hash
    check matches.

    Raw outputs come from ``this.addRawOutput(satoshis, scriptBytes)`` calls
    in the method body, in declaration order. Each entry is a
    ``{"script": hex, "satoshis": int}`` dict where ``script`` is the
    **caller-supplied** raw locking-script bytes. The simulator does NOT
    introspect those bytes; it forwards them so an off-chain transaction
    builder can splice them in at the correct index (after the state output
    and after data outputs).

    Returns:
        ``(state, data_outputs, raw_outputs)`` — the new state dict, a list
        of data output dicts, and a list of raw output dicts.
    """
    return _run_method(
        anf, method_name, current_state, args, constructor_args, strict=None,
        ordered_outputs=ordered_outputs, intent=intent,
    )


def execute_strict(
    anf: dict,
    method_name: str,
    current_state: dict,
    args: dict,
    constructor_args: list = None,
) -> Tuple[dict, list, list]:
    """Strict-mode counterpart to :func:`compute_new_state_and_data_outputs`.

    Walks the same ANF body but raises :class:`AssertionFailureError` on the
    first ``assert(predicate)`` whose predicate evaluates to a falsy value.
    Use this before broadcasting a transaction to surface guard failures
    off-chain instead of relying on a node rejection. Crypto built-ins
    (``checkSig``, ``checkMultiSig``, ``checkPreimage``) still mock-return
    ``True`` — strict mode only enforces explicit ``assert(...)`` predicates.

    Returns:
        ``(state, data_outputs, raw_outputs)`` — same envelope as
        :func:`compute_new_state_and_data_outputs`.

    Raises:
        AssertionFailureError: on the first falsy assert predicate.
    """
    return _run_method(
        anf, method_name, current_state, args, constructor_args,
        strict=_StrictCtx(method_name),
    )


def execute_on_chain_authoritative(
    anf: dict,
    method_name: str,
    current_state: dict,
    args: dict,
    constructor_args: list,
    ctx: OnChainCryptoContext,
) -> Tuple[dict, list, list]:
    """Like :func:`execute_strict` but also performs real cryptographic
    verification of ``checkSig``, ``checkMultiSig``, and ``checkPreimage``
    against the supplied ``ctx.sighash``.

    Raises :class:`AssertionFailureError` when any ``assert(...)`` (including
    the implicit one wrapping a failed crypto built-in) fires.

    F-0227: pass the BIP-143 preimage as the ``txPreimage`` argument, as hex or
    bytes. The state in its scriptCode must be ``current_state``, and the code
    in it must be that of ``ctx.artifact`` with ``constructor_args``, from after
    the OP_CODESEPARATOR the method checks the preimage at; anything else raises
    :class:`OnChainUnverifiableError`.

    The ``ctx`` parameter is mandatory and carries the sighash, so it is
    impossible to call this entry point accidentally without supplying the
    cryptographic inputs the verification needs.

    Args:
        anf: The ANF IR from the compiled artifact (plain dict from JSON).
        method_name: The method to execute (must be a public method).
        current_state: Current contract state (property name -> value).
        args: Method arguments (param name -> value).
        constructor_args: Constructor arg values (declaration order).
        ctx: The :class:`OnChainCryptoContext` carrying the 32-byte sighash.

    Returns:
        ``(state, data_outputs, raw_outputs)`` — same envelope as
        :func:`compute_new_state_and_data_outputs`.

    Raises:
        AssertionFailureError: on the first falsy assert predicate (including
            failed crypto verifications).
        TypeError: if ``ctx`` is not an :class:`OnChainCryptoContext`.
    """
    if not isinstance(ctx, OnChainCryptoContext):
        raise TypeError(
            "execute_on_chain_authoritative: ctx must be an "
            "OnChainCryptoContext instance"
        )
    return _run_method(
        anf, method_name, current_state, args, constructor_args,
        strict=_StrictCtx(method_name, real_crypto=ctx),
    )


# ---------------------------------------------------------------------------
# IntentInterpreter -- Python peer of TS `TestContract` for intent-intrinsic
# end-to-end coverage (BSVM Phase 13 follow-up).
# ---------------------------------------------------------------------------

class IntentCallResult:
    """Outcome of :meth:`IntentInterpreter.call`.

    Mirrors the shape returned by the TS reference interpreter's
    ``TestContract.call``: ``success`` is ``False`` and ``error`` is set to
    the exception's message if any assertion fired or a witness lookup
    raised; otherwise ``success`` is ``True`` and ``error`` is ``None``.
    ``state`` is the post-call merged state and ``outputs`` is the list of
    state outputs emitted by ``this.addOutput(...)`` calls in declaration
    order (each entry is ``{'satoshis': int, 'stateValues': {...}}``).
    """

    __slots__ = ("success", "error", "state", "outputs", "data_outputs", "raw_outputs")

    def __init__(
        self,
        success: bool,
        error: Optional[str],
        state: dict,
        outputs: List[dict],
        data_outputs: List[dict],
        raw_outputs: List[dict],
    ) -> None:
        self.success = success
        self.error = error
        self.state = state
        self.outputs = outputs
        self.data_outputs = data_outputs
        self.raw_outputs = raw_outputs


class IntentInterpreter:
    """Stateful wrapper around the strict ANF interpreter, with witness-byte
    and mock-preimage injection -- the Python peer of the TypeScript
    ``TestContract`` API used by ``intent-intrinsics-interpreter.test.ts``.

    Construct with the ANF IR dict (as produced by
    :func:`runar_compiler.compiler.compile_source_to_ir` +
    ``_serialize_anf_program``) and the initial contract state. Then call
    :meth:`set_prev_out_script` / :meth:`set_serialised_outputs` /
    :meth:`set_mock_preimage` / :meth:`set_mock_preimage_bytes` to wire in
    the witness data the desugared intent intrinsics need, and finally
    :meth:`call` to run a public method end-to-end. Exceptions raised by
    the underlying strict interpreter (:class:`AssertionFailureError`,
    :class:`WitnessBytesMissingError`) are captured into the
    :class:`IntentCallResult` envelope so test harnesses can do
    ``assert r.success is False; assert 'foo' in r.error`` without a
    try/except.
    """

    __slots__ = ("_anf", "_state", "_constructor_args", "_intent")

    def __init__(
        self,
        anf: dict,
        initial_state: Optional[dict] = None,
        constructor_args: Optional[list] = None,
    ) -> None:
        self._anf = anf
        self._state: Dict[str, Any] = dict(initial_state or {})
        self._constructor_args: list = list(constructor_args or [])
        self._intent = _IntentCtx()

    @property
    def state(self) -> Dict[str, Any]:
        """Read-only-by-convention view of the current contract state.

        Returned dict is the live internal dict so callers can re-read
        after :meth:`call`; do not mutate it directly -- use ``call`` to
        drive the contract.
        """
        return self._state

    def set_prev_out_script(self, input_index: int, bytes_value: bytes) -> None:
        """Bind raw witness bytes for input ``input_index``'s prev-output
        locking script. Stored under the synthetic ANF param name
        ``_prevOutScript_<input_index>`` that the compiler auto-injects
        for each distinct index used in the method body.
        """
        if not isinstance(input_index, int) or isinstance(input_index, bool):
            raise TypeError(
                f"set_prev_out_script: input_index must be int, "
                f"got {type(input_index).__name__}"
            )
        if not isinstance(bytes_value, (bytes, bytearray)):
            raise TypeError(
                f"set_prev_out_script: bytes_value must be bytes, "
                f"got {type(bytes_value).__name__}"
            )
        self._intent.witness_bytes[f'_prevOutScript_{input_index}'] = bytes(bytes_value)

    def set_serialised_outputs(self, bytes_value: bytes) -> None:
        """Bind the full serialised-outputs witness for
        ``requireOutputP2PKH``. Stored under the synthetic ANF param
        ``_serialisedOutputs``.
        """
        if not isinstance(bytes_value, (bytes, bytearray)):
            raise TypeError(
                f"set_serialised_outputs: bytes_value must be bytes, "
                f"got {type(bytes_value).__name__}"
            )
        self._intent.witness_bytes['_serialisedOutputs'] = bytes(bytes_value)

    def set_mock_preimage(self, overrides: Dict[str, int]) -> None:
        """Merge ``overrides`` into the numeric mock-preimage dict
        (``locktime``, ``amount``, ``version``, ``sequence``). Consumed by
        :func:`_eval_call` for ``extractLocktime`` / ``extractAmount`` /
        ``extractVersion`` / ``extractSequence`` -- the desugared form of
        ``currentBlockHeight()`` reads ``locktime``.
        """
        self._intent.mock_preimage.update(overrides)

    def set_mock_preimage_bytes(self, overrides: Dict[str, bytes]) -> None:
        """Merge ``overrides`` into the byte-valued mock-preimage dict
        (``outputHash``, ``hashPrevouts``, ``hashSequence``,
        ``outpoint``). Consumed by ``extractOutputHash`` (which the
        ``requireOutputP2PKH`` desugar calls to compare against the
        serialised-outputs witness hash).
        """
        for k, v in overrides.items():
            if not isinstance(v, (bytes, bytearray)):
                raise TypeError(
                    f"set_mock_preimage_bytes[{k!r}]: must be bytes, "
                    f"got {type(v).__name__}"
                )
            self._intent.mock_preimage_bytes[k] = bytes(v)

    def call(
        self,
        method_name: str,
        args: Optional[Dict[str, Any]] = None,
    ) -> IntentCallResult:
        """Run ``method_name`` end-to-end in strict mode and return an
        :class:`IntentCallResult`.

        Updates ``self._state`` in place on success so chained calls see
        the new state. On failure the state is left unchanged.
        """
        outputs: List[dict] = []
        try:
            new_state, data_outputs, raw_outputs = _run_method(
                self._anf,
                method_name,
                self._state,
                args or {},
                self._constructor_args,
                strict=_StrictCtx(method_name),
                intent=self._intent,
                state_outputs=outputs,
            )
        except (AssertionFailureError, WitnessBytesMissingError) as exc:
            return IntentCallResult(
                success=False,
                error=str(exc),
                state=dict(self._state),
                outputs=[],
                data_outputs=[],
                raw_outputs=[],
            )

        self._state = new_state
        return IntentCallResult(
            success=True,
            error=None,
            state=new_state,
            outputs=outputs,
            data_outputs=data_outputs,
            raw_outputs=raw_outputs,
        )


def _run_method(
    anf: dict,
    method_name: str,
    current_state: dict,
    args: dict,
    constructor_args: Optional[list],
    strict: Optional[_StrictCtx],
    intent: Optional[_IntentCtx] = None,
    state_outputs: Optional[List[dict]] = None,
    ordered_outputs: Optional[List[dict]] = None,
) -> Tuple[dict, list, list]:
    """Shared entry-point for both lenient and strict modes.

    ``strict is None`` -> lenient (asserts skipped).
    ``strict is not None`` -> strict (first falsy assert raises
    :class:`AssertionFailureError`).

    ``intent`` carries witness bytes for the auto-injected
    ``_prevOutScript_<i>`` / ``_serialisedOutputs`` params and the mock
    preimage fields used by the desugared intent intrinsics
    (``extractLocktime`` for ``currentBlockHeight``, ``extractOutputHash``
    for ``requireOutputP2PKH``). ``None`` keeps backwards-compatible
    behavior: ``extractOutputHash`` returns ``00*32`` and ``extractLocktime``
    returns 0.

    ``state_outputs``, when provided, is appended to by ``add_output``
    bindings -- callers that want to inspect the state-output count for
    the call (e.g. the intent-intrinsic test harness) pass in a fresh
    list; the historical lenient and strict entry-points pass ``None``
    and rely on the (state, data_outputs, raw_outputs) 3-tuple alone.
    """
    if constructor_args is None:
        constructor_args = []
    method = None
    for m in anf.get('methods', []):
        if m['name'] == method_name and m.get('isPublic', False):
            method = m
            break

    if method is None:
        raise ValueError(
            f"computeNewState: method '{method_name}' not found in ANF IR"
        )

    # Initialize the environment with property values and method params
    env: Dict[str, Any] = {}

    # Load properties: mutable fields from current_state, non-initialized fields
    # from constructor_args (matched by constructor param index, which excludes
    # initialized properties).
    ctor_idx = {}
    ci = 0
    for p in anf.get('properties', []):
        if p.get('initialValue') is None:
            ctor_idx[p['name']] = ci
            ci += 1
    for prop in anf.get('properties', []):
        name = prop['name']
        # A readonly property is part of the script, so on chain the state cannot
        # set it: its initial value or constructor arg wins.
        fixed = (
            strict is not None and strict.real_crypto is not None and prop.get('readonly', False)
            and (prop.get('initialValue') is not None or ctor_idx.get(name, 0) < len(constructor_args))
        )
        if name in current_state and not fixed:
            env[name] = current_state[name]
        elif prop.get('initialValue') is not None:
            # F-0290: an integer is written as "<n>n", as in load_const below.
            # Kept as a string it took the ByteString arm of a binary operator.
            init = prop['initialValue']
            env[name] = int(init[:-1]) if isinstance(init, str) and _BIGINT_RE.match(init) else init
        elif name in ctor_idx and ctor_idx[name] < len(constructor_args):
            env[name] = constructor_args[ctor_idx[name]]

    # Load method params (skip implicit ones injected by the compiler)
    implicit_params = {'_changePKH', '_changeAmount', '_newAmount', 'txPreimage'}
    for param in method.get('params', []):
        pname = param['name']
        # F-024 (R14): a caller that knows the continuation's satoshis binds
        # ``_newAmount`` (what ``continuationAmount()`` reads), and one that
        # knows the spent UTXO's satoshis passes them as an INTEGER
        # ``txPreimage`` (a real preimage is bytes / hex), which
        # ``extractAmount`` then returns.
        # F-0227: in on-chain mode a real preimage (hex / bytes) is bound too,
        # so ``checkPreimage(txPreimage)`` verifies the caller's bytes against
        # the sighash instead of seeing ``None`` and refusing every call.
        caller_bound = pname in args and (
            pname == '_newAmount'
            or (pname == 'txPreimage' and isinstance(args[pname], int) and not isinstance(args[pname], bool))
            or (
                pname == 'txPreimage'
                and strict is not None
                and strict.real_crypto is not None
                and isinstance(args[pname], (str, bytes, bytearray))
            )
        )
        if pname in implicit_params and not caller_bound:
            continue
        if pname in args:
            env[_param_slot(anf, pname)] = args[pname]
        elif pname.endswith('@local') and pname[: -len('@local')] in args:
            # N-360: a property-named public param the method reassigns is
            # bound in the ANF under its ``<name>@local`` slot; the caller's
            # args (and the ABI) use the source name.
            env[pname] = args[pname[: -len('@local')]]

    # Track state mutations, data outputs, and raw outputs.
    # ``raw_outputs`` collects ``add_raw_output`` entries; the simulator does
    # not introspect the script bytes (they're caller-supplied) and forwards
    # them so an off-chain tx builder can splice them in at the correct index.
    state_delta: Dict[str, Any] = {}
    data_outputs: List[dict] = []
    raw_outputs: List[dict] = []

    # F-164 (round 2): compute the mocked-prologue-assert identity set once
    # per method, for plain strict mode only (on-chain mode keeps enforcing
    # both prologue asserts for real, unchanged). Each _StrictCtx is
    # freshly constructed per top-level call (execute_strict et al.), so
    # mutating it here is safe.
    script_bytes: Dict[str, bytes] = {}
    if strict is not None and strict.real_crypto is None:
        strict.mocked_prologue_asserts = _detect_auto_injected_prologue_asserts(
            method.get('body', []),
        )
    elif strict is not None:
        _bind_preimage(strict, method, anf, env, constructor_args, script_bytes)

    # Walk bindings. In strict mode an AssertionFailureError raised from any
    # nested if/loop/private-method call propagates up out of this function
    # to the caller — there is no special unwind logic needed in Python.
    _eval_bindings(
        method.get('body', []), env, state_delta, data_outputs, raw_outputs,
        anf, strict, intent, state_outputs, script_bytes=script_bytes, ordered_outputs=ordered_outputs,
    )

    return {**current_state, **state_delta}, data_outputs, raw_outputs


# ---------------------------------------------------------------------------
# Binding evaluation
# ---------------------------------------------------------------------------

def _eval_bindings(
    bindings: List[dict],
    env: Dict[str, Any],
    state_delta: Dict[str, Any],
    data_outputs: List[dict],
    raw_outputs: List[dict],
    anf: Optional[dict] = None,
    strict: Optional[_StrictCtx] = None,
    intent: Optional[_IntentCtx] = None,
    state_outputs: Optional[List[dict]] = None,
    continuation_taint: Optional[set] = None,
    # Per-binding raw stack bytes for byte-array-op results (& | ^ << >> ~).
    # Keyed by binding name; lets a chained op read the real (possibly
    # non-minimal) length of a prior op's result instead of re-minimising its
    # numeric value. ``env`` stays pure (decoded ints) so state serialization
    # is unaffected. Threaded through nested if/loop branches (shared map);
    # private-method bodies get their own map, seeded with their arguments'
    # bytes (see ``_eval_method_call``).
    script_bytes: Optional[Dict[str, bytes]] = None,
    # Source-ordered state-class outputs (state continuation + raw), finding G1.
    # Threaded through every recursive walk site alongside ``raw_outputs``.
    ordered_outputs: Optional[List[dict]] = None,
) -> None:
    if continuation_taint is None:
        continuation_taint = set()
    if script_bytes is None:
        script_bytes = {}
    for binding in bindings:
        val = _eval_value(
            binding['value'], env, state_delta, data_outputs, raw_outputs, anf,
            strict=strict, binding_name=binding['name'],
            intent=intent, state_outputs=state_outputs,
            continuation_taint=continuation_taint,
            script_bytes=script_bytes,
            ordered_outputs=ordered_outputs,
        )
        env[binding['name']] = val
        # A ByteString that an operation makes is not the argument whose name it takes.
        if isinstance(val, str) and binding['value'].get('kind') in ('call', 'bin_op', 'unary_op'):
            script_bytes.pop(binding['name'], None)
        # Track lineage through ``computeStateOutput`` -- the synthetic call
        # the compiler inserts when lowering stateful-contract state
        # outputs. Any binding that consumes a continuation-tainted ref is
        # tainted too, so the final ``assert(hash256(cat(...)) ===
        # extractOutputHash(preimage))`` the lowering emits is recognised
        # as the auto-injected continuation-hash check and skipped under
        # strict mode (we have no script bytes off-chain to make the hash
        # equality hold). Users with explicit ``setMockPreimageBytes(
        # outputHash=...)`` overrides exercise the real comparison via the
        # mock-preimage path; this only carves out the path the TS
        # reference interpreter never sees because it stops at AST level.
        if _is_continuation_origin(binding['value']):
            continuation_taint.add(binding['name'])
        elif _refs_tainted(binding['value'], continuation_taint):
            continuation_taint.add(binding['name'])


def _is_continuation_origin(value: dict) -> bool:
    """Mark the heads of the auto-injected continuation-hash subgraph.

    The stateful-contract output-emission lowering threads:

      * ``computeStateOutput`` / ``get_state_script`` -- the state output
        bytes (only emitted in the no-explicit-``addOutput`` path).
      * ``add_output`` -- explicit ``this.addOutput(...)`` callsites that
        feed into a trailing ``cat`` + ``hash256`` + ``extractOutputHash``
        equality assert.
      * ``buildChangeOutput`` / ``buildDataOutput`` / ``buildRawOutput``
        -- helpers the lowering emits alongside ``add_output`` to splice
        change / data / raw outputs into the continuation-hash input.

    Any of these produced by the lowering should taint every downstream
    binding so the trailing strict ``assert(hash256 === extractOutputHash)``
    on the lowering-emitted continuation hash gets skipped under strict
    mode (the off-chain interpreter has no way to make the equality hold
    without script-bytes-aware codegen; the on-chain VM enforces it).
    """
    kind = value.get('kind')
    if kind == 'call':
        return value.get('func') in (
            'computeStateOutput',
            'buildChangeOutput',
            'buildDataOutput',
            'buildRawOutput',
        )
    if kind in ('get_state_script', 'add_output', 'add_raw_output', 'add_data_output'):
        return True
    return False


def _refs_tainted(value: dict, taint: set) -> bool:
    """Return ``True`` if ``value`` references any binding name in
    ``taint`` through one of its ref-shaped fields (``left``, ``right``,
    ``operand``, ``args``, ``value`` -- which carries the assert
    predicate ref or a ``@ref:`` alias, ``object``, ``cond``).
    """
    refs: List[str] = []
    for k in ('left', 'right', 'operand', 'object', 'cond'):
        v = value.get(k)
        if isinstance(v, str):
            refs.append(v)
    args = value.get('args')
    if isinstance(args, list):
        refs.extend(a for a in args if isinstance(a, str))
    # ``load_const`` carries a ``value`` field that may be a ``@ref:foo``
    # alias; the assert ANF kind also stores its predicate binding ref in
    # ``value``. ``add_output``/``add_raw_output``/``add_data_output``
    # carry ``satoshis`` / ``stateValues`` / ``scriptBytes``.
    v = value.get('value')
    if isinstance(v, str):
        if v.startswith('@ref:'):
            refs.append(v[5:])
        else:
            refs.append(v)
    for k in ('satoshis', 'scriptBytes', 'preimage'):
        v = value.get(k)
        if isinstance(v, str):
            refs.append(v)
    sv = value.get('stateValues')
    if isinstance(sv, list):
        refs.extend(s for s in sv if isinstance(s, str))
    return any(r in taint for r in refs)


def _eval_value(
    value: dict,
    env: Dict[str, Any],
    state_delta: Dict[str, Any],
    data_outputs: List[dict],
    raw_outputs: List[dict],
    anf: Optional[dict] = None,
    strict: Optional[_StrictCtx] = None,
    binding_name: str = '<anonymous>',
    intent: Optional[_IntentCtx] = None,
    state_outputs: Optional[List[dict]] = None,
    continuation_taint: Optional[set] = None,
    script_bytes: Optional[Dict[str, bytes]] = None,
    ordered_outputs: Optional[List[dict]] = None,
) -> Any:
    if continuation_taint is None:
        continuation_taint = set()
    if script_bytes is None:
        script_bytes = {}
    kind = value.get('kind', '')

    if kind == 'load_param':
        pname = value['name']
        # Intent-bridge witness params resolve via the per-call intent context
        # so callers can inject `_prevOutScript_<i>` / `_serialisedOutputs`
        # bytes without polluting the user-arg dict. Missing witness bytes
        # raise a typed `WitnessBytesMissingError` rather than silently
        # returning `None` so test harnesses (and SDK callers) surface the
        # cause early instead of a confused downstream hash-mismatch.
        if pname.startswith('_prevOutScript_') or pname == '_serialisedOutputs':
            if intent is not None and pname in intent.witness_bytes:
                return intent.witness_bytes[pname].hex()
            if pname in env:
                return env[pname]
            raise WitnessBytesMissingError(pname)
        # F-0202: a private helper's parameter slot holds the caller's stack
        # item, so its raw bytes (seeded under the param name by
        # ``_eval_method_call``) follow the load. A public method's params have
        # no entry: this clears.
        slot = _param_slot(anf, pname)
        _alias_script_bytes(script_bytes, slot, binding_name)
        return env.get(slot)

    if kind == 'load_prop':
        # F-0488: the property slot keeps the exact bytes update_prop left there.
        _alias_script_bytes(script_bytes, value['name'], binding_name)
        return env.get(value['name'])

    if kind == 'load_const':
        v = value.get('value')
        # Handle @ref: aliases
        if isinstance(v, str) and v.startswith('@ref:'):
            target = v[5:]
            _alias_script_bytes(script_bytes, target, binding_name)
            return env.get(target)
        # On-disk ANF spells every bigint as a ``"<decimal>n"`` STRING (see
        # ``jsonWithBigInt`` in runar-cli's compile command) -- that is the
        # artifact every SDK loads with a bare ``json.load``. Decode it here so
        # a const operand is an ``int``, not a ``str``: the byte-op paths below
        # gate on ``not isinstance(_, str)``, so leaving it a string silently
        # routes ``<< >> & | ^ ~`` down the ByteString branch and the SDK builds
        # a continuation the deployed script disagrees with (NEW-008). Go /
        # Rust / Zig already decode this shape; this makes all seven agree with
        # the script.
        #
        # Unambiguous: ANF ByteString literals are hex and ``n`` is not a hex
        # digit, so ``^-?\d+n$`` cannot be a bytestring.
        if isinstance(v, str) and _BIGINT_RE.match(v):
            return int(v[:-1])
        return v

    if kind == 'bin_op':
        # Numeric byte-array ops (& | ^ << >>) thread the operands' real stack
        # bytes so chained expressions match the deployed script (a shift/bitwise
        # result can be non-minimal; the next length-sensitive op must see that).
        # ByteString ops (result_type 'bytes' / string operands) fall through to
        # `_eval_bin_op`, which keeps the minimal-operand path for everything else.
        op = value['op']
        left_ref = value['left']
        right_ref = value['right']
        left_val = env.get(left_ref)
        right_val = env.get(right_ref)
        is_numeric_byte_op = (
            op in ('&', '|', '^', '<<', '>>')
            and value.get('result_type') != 'bytes'
            and not isinstance(left_val, str)
            and not isinstance(right_val, str)
        )
        if is_numeric_byte_op:
            ab = (
                script_bytes[left_ref] if left_ref in script_bytes
                else _snum_encode(_to_int(left_val))
            )
            if op in ('<<', '>>'):
                # Shift count is read as a NUMBER on-chain -- it decodes with
                # fRequireMinimal and aborts on a non-minimal operand. Only
                # `ab`'s length matters otherwise.
                _assert_minimal_numeric_operand(
                    'OP_LSHIFT' if op == '<<' else 'OP_RSHIFT', right_ref, script_bytes,
                )
                rb = _script_number_shift_bytes(op, ab, _to_int(right_val))
            else:
                bb = (
                    script_bytes[right_ref] if right_ref in script_bytes
                    else _snum_encode(_to_int(right_val))
                )
                rb = _script_number_bitwise_bytes(op, ab, bb)
            script_bytes[binding_name] = rb
            return _bin2num_int(rb.hex())
        # Every NUMERIC consumer decodes its operands with fRequireMinimal on
        # chain and aborts on a non-minimal encoding. A shift result is
        # length-preserving and can be non-minimal (`1 >> 1` leaves [0x00]),
        # so the threaded bytes -- not the re-minimised value -- decide
        # whether the deployed script spends here.
        opcode = _NUMERIC_CONSUMER_OPCODES.get(op)
        if opcode is not None:
            _assert_minimal_numeric_operand(opcode, left_ref, script_bytes)
            _assert_minimal_numeric_operand(opcode, right_ref, script_bytes)
        return _eval_bin_op(op, left_val, right_val, value.get('result_type'))

    if kind == 'unary_op':
        op = value['op']
        operand_ref = value['operand']
        operand_val = env.get(operand_ref)
        if (
            op == '~'
            and value.get('result_type') != 'bytes'
            and not isinstance(operand_val, str)
        ):
            ab = (
                script_bytes[operand_ref] if operand_ref in script_bytes
                else _snum_encode(_to_int(operand_val))
            )
            rb = _script_number_invert_bytes(ab)
            script_bytes[binding_name] = rb
            return _bin2num_int(rb.hex())
        # Every other unary op reads its operand as a script NUMBER
        # (`-` -> OP_NEGATE) or coerces it to a boolean (`!` -> OP_NOT), both
        # fRequireMinimal decodes. `~` never reaches here on the numeric path
        # -- it is a byte op and must keep accepting non-minimal bytes.
        _assert_minimal_numeric_operand(
            'boolean coercion' if op == '!' else 'numeric operand',
            operand_ref, script_bytes,
        )
        return _eval_unary_op(op, operand_val, value.get('result_type'))

    if kind == 'call':
        # X-0044: verifyRabinSig reads each operand's STACK BYTES (the script
        # appends 0x00 and applies OP_BIN2NUM, F-144), so it takes the threaded
        # bytes and skips the minimal-operand gate below: OP_CAT does not
        # require a minimal encoding.
        if value.get('func') == 'verifyRabinSig':
            return _verify_rabin_sig(value.get('args', []), env, script_bytes)
        # F-0712: verifyWOTS as the compiled script computes it. Its operands
        # are ByteStrings, so the minimal-operand gate below does not apply.
        if value.get('func') == 'verifyWOTS':
            return _verify_wots([env.get(a) for a in value.get('args', [])])
        # The single funnel every numeric builtin (`abs`, `min`, `max`,
        # `within`, `safediv`, `clamp`, `sign`, `bool`, ...) reads its operands
        # through. Only a NUMERIC byte-op result ever carries threaded bytes,
        # and a bigint argument is exactly what those builtins decode with
        # fRequireMinimal on chain -- the only ByteString with an entry here is
        # the bound preimage, which the gate skips, so gating every argument
        # costs nothing and cannot miss a builtin.
        # `pack` is exempt (#320): it opens with OP_BIN2NUM, which normalises.
        if value.get('func') != 'pack':
            for arg_ref in value.get('args', []):
                _assert_minimal_numeric_operand('numeric operand', arg_ref, script_bytes)
        call_args = [env.get(a) for a in value.get('args', [])]
        # Strict mode: a `call(assert, x)` lowering path must enforce the
        # predicate the same way the dedicated `assert` ANF node does.
        # The auto-injected continuation-hash assert is emitted via the
        # dedicated ``kind == 'assert'`` ANF node (see
        # ``compilers/python/runar_compiler/frontend/anf_lower.py``), so the
        # ``call(assert, ...)`` path here is always developer code — no
        # marker skip needed.
        if strict is not None and value.get('func') == 'assert':
            pred = call_args[0] if call_args else None
            if not _is_truthy(pred):
                raise AssertionFailureError(strict.method_name, binding_name)
            return None
        real_crypto = strict.real_crypto if strict is not None else None
        if real_crypto is not None and value.get('func') == 'checkPreimage':
            return _check_bound_preimage(
                call_args[0] if call_args else None, bool(call_args) and value['args'][0] in script_bytes,
                strict, binding_name,
            )
        if real_crypto is not None and value.get('func') in ('checkSig', 'checkMultiSig'):
            _check_signature_digest(call_args[0] if call_args else None, strict, binding_name)
        return _eval_call(
            value['func'], call_args, real_crypto=real_crypto, intent=intent,
        )

    if kind == 'method_call':
        call_args = [env.get(a) for a in value.get('args', [])]
        return _eval_method_call(
            env.get(value.get('object')), value.get('method'), call_args,
            env, state_delta, data_outputs, raw_outputs, anf, strict=strict,
            intent=intent, state_outputs=state_outputs,
            continuation_taint=continuation_taint,
            ordered_outputs=ordered_outputs,
            arg_names=value.get('args', []), binding_name=binding_name,
            caller_script_bytes=script_bytes,
        )

    if kind == 'if':
        cond = env.get(value['cond'])
        branch = value['then'] if _is_truthy(cond) else value['else']
        child_env = dict(env)
        _eval_bindings(
            branch, child_env, state_delta, data_outputs, raw_outputs, anf, strict,
            intent, state_outputs, continuation_taint, script_bytes,
            ordered_outputs=ordered_outputs,
        )
        env.update(child_env)
        if branch:
            last_name = branch[-1]['name']
            _alias_script_bytes(script_bytes, last_name, binding_name)
            return child_env.get(last_name)
        return None

    if kind == 'loop':
        count = value.get('count', 0)
        body = value.get('body', [])
        iter_var = value.get('iterVar', '')
        # Iteration ``i`` binds ``iterVar = start + i*step`` (issue #121). Older
        # ANF payloads without start/step describe zero-start counting-up loops.
        start = value.get('start', 0)
        if isinstance(start, str) and start.endswith('n'):
            start = int(start[:-1])
        step = value.get('step', 1)
        last_val = None
        for i in range(count):
            env[iter_var] = start + i * step
            loop_env = dict(env)
            _eval_bindings(
                body, loop_env, state_delta, data_outputs, raw_outputs, anf, strict,
                intent, state_outputs, continuation_taint, script_bytes,
                ordered_outputs=ordered_outputs,
            )
            env.update(loop_env)
            if body:
                last_name = body[-1]['name']
                _alias_script_bytes(script_bytes, last_name, binding_name)
                last_val = loop_env.get(last_name)
        return last_val

    if kind == 'assert':
        # Lenient mode: skip; the on-chain script enforces.
        # Strict mode: enforce — raise AssertionFailureError on first falsy
        # predicate, which propagates up out of any nested if/loop/private
        # call to the original execute_strict caller.
        #
        # Marker-based skip: the auto-injected stateful-continuation
        # ``assert(hash256(_) === extractOutputHash(_))`` carries
        # ``isAutoInjectedStateCheck: true`` (set in
        # ``compilers/python/runar_compiler/frontend/anf_lower.py``).
        # Developer-written covenant asserts with the identical IR shape
        # do NOT carry the marker and ARE enforced — the previous
        # taint-propagation heuristic was structural and misfired on
        # them. Skip only on the marker.
        if strict is not None:
            if value.get('isAutoInjectedStateCheck') is True:
                # F-0227 round 2: on-chain mode cannot build the continuation
                # outputs' script bytes (``get_state_script`` has none), so it
                # cannot check ``hash256(outputs) == hashOutputs``. Skipping
                # the check let a preimage committing to any outputs pass;
                # refuse instead.
                if strict.real_crypto is not None:
                    raise OnChainUnverifiableError(
                        strict.method_name, binding_name,
                        'the continuation outputs cannot be rebuilt off-chain, so their '
                        'hash cannot be checked against the preimage hashOutputs',
                    )
                return None
            # F-164 (round 2): the auto-injected prologue's checkPreimage
            # assert and sighash-type assert (detected structurally -- see
            # _detect_auto_injected_prologue_asserts) are mocked in plain
            # strict mode, matching PROTOCOL.md's documented "crypto
            # built-ins still mock-return true" contract. Never populated
            # for execute_on_chain_authoritative (_run_method only sets it
            # when real_crypto is None), so on-chain mode keeps enforcing
            # both for real.
            if id(value) in strict.mocked_prologue_asserts:
                return None
            pred_ref = value.get('value', '')
            pred = env.get(pred_ref)
            if not _is_truthy(pred):
                raise AssertionFailureError(strict.method_name, binding_name)
        return None

    if kind == 'update_prop':
        new_val = env.get(value['value'])
        env[value['name']] = new_val
        state_delta[value['name']] = new_val
        # F-0488: the script renames the value's slot to the property; no
        # re-encoding happens until the state is serialized at the end.
        _alias_script_bytes(script_bytes, value['value'], value['name'])
        return None

    # add_output -- process stateValues to update mutable properties and
    # record the state output (satoshis + per-property values) on the
    # optional ``state_outputs`` list so intent-intrinsic tests can assert
    # the output count / amounts. The compiler-IR shape carries the
    # satoshis arg as a separate ``satoshis`` field (an env ref).
    if kind == 'add_output':
        state_values = value.get('stateValues', [])
        resolved_state: Dict[str, Any] = {}
        if state_values and anf:
            mutable_props = [
                p['name'] for p in anf.get('properties', [])
                if not p.get('readonly', False)
            ]
            for i, sv in enumerate(state_values):
                if i < len(mutable_props):
                    resolved = env.get(sv)
                    prop_name = mutable_props[i]
                    # env is NOT written: only update_prop changes a property
                    # (#197); a later load_prop must not see this output's value.
                    state_delta[prop_name] = resolved
                    resolved_state[prop_name] = resolved
        if state_outputs is not None:
            sat_ref = value.get('satoshis', '')
            sats = _to_int(env.get(sat_ref)) if sat_ref else 0
            state_outputs.append({'satoshis': sats, 'stateValues': resolved_state})
        # Finding G1: record the state continuation in SOURCE order so the SDK
        # call path can emit it at the right index relative to raw outputs.
        if ordered_outputs is not None:
            sat_ref = value.get('satoshis', '')
            sats = _to_int(env.get(sat_ref)) if sat_ref else 0
            ordered_outputs.append({'kind': 'state', 'satoshis': sats})
        return None

    if kind == 'add_data_output':
        # Resolve the two arg refs from env and record the data output.
        sat_ref = value.get('satoshis', '')
        script_ref = value.get('scriptBytes', '')
        sats = _to_int(env.get(sat_ref))
        script_val = env.get(script_ref)
        script_hex = script_val if isinstance(script_val, str) else ''
        data_outputs.append({'satoshis': sats, 'script': script_hex})
        return None

    if kind == 'add_raw_output':
        # ``addRawOutput(satoshis, scriptBytes)``. The simulator does not
        # introspect the script bytes (they're caller-supplied raw locking
        # script); it forwards them in the result envelope so an off-chain
        # transaction builder can emit the output at the correct index.
        sat_ref = value.get('satoshis', '')
        script_ref = value.get('scriptBytes', '')
        sats = _to_int(env.get(sat_ref))
        script_val = env.get(script_ref)
        script_hex = script_val if isinstance(script_val, str) else ''
        raw_outputs.append({'satoshis': sats, 'script': script_hex})
        # Finding G1: also record in the SOURCE-ordered state-class output list
        # so the SDK call path emits it at the correct index (interleaved with
        # the state continuation), matching the covenant's hashOutputs folding.
        if ordered_outputs is not None:
            ordered_outputs.append({'kind': 'raw', 'satoshis': sats, 'script': script_hex})
        return None

    # F-164: mirrors the ``checkPreimage`` call-path case (mock True unless a
    # real-crypto context is active) -- same mock/real split, regardless of
    # whether an intent/witness context is also present. PROTOCOL.md and the
    # TS reference's doc comments document that ``checkPreimage`` (along
    # with ``checkSig`` / ``checkMultiSig``) mock-returns ``True`` in strict
    # mode; only ``execute_on_chain_authoritative`` performs real
    # verification.
    if kind == 'check_preimage':
        if strict is None or strict.real_crypto is None:
            return True
        ref = value.get('preimage', '')
        return _check_bound_preimage(
            env.get(ref), ref in script_bytes, strict, binding_name,
            value.get('sighashFlag', 0x41), value.get('bindingVariant'),
        )
    # ``_bind_preimage`` has compared the state in the preimage with current_state.
    if kind in ('deserialize_state', 'get_state_script'):
        return None
    if kind == 'raw_script' and strict is not None and strict.real_crypto is not None:
        raise OnChainUnverifiableError(
            strict.method_name, binding_name, 'an asm() span of the method cannot be checked off-chain',
        )
    # N-259: the element values, in order. Its only consumer is
    # ``checkMultiSig``, which lenient mode mocks to ``True`` and on-chain mode
    # verifies over these lists; returning ``None`` made on-chain
    # ``checkMultiSig`` answer ``False`` for every input, a valid multisig
    # included.
    if kind == 'array_literal':
        return [env.get(ref) for ref in value.get('elements', [])]

    return None


# ---------------------------------------------------------------------------
# Binary operations
# ---------------------------------------------------------------------------

def _verify_wots(args: List[Any]) -> bool:
    """verifyWOTS (the legacy, non-RFC WOTS+) as the compiled script computes
    it (F-0712). Where the script ABORTS this raises ValueError instead of
    answering False: the public key is OP_SPLIT at 32 (a shorter key aborts)
    and the signature size is pinned to 2144 by OP_SIZE / OP_EQUALVERIFY
    (R-135). Otherwise the verdict is OP_EQUAL of the recomputed root against
    pk[32..], so a key of any other length (at least 32) is a plain False,
    which is what ``wots_verify`` answers for it.
    """
    from runar.wots import wots_verify
    if len(args) != 3:
        raise ValueError(f'verifyWOTS: expected 3 operands, got {len(args)}')
    ops = []
    for name, v in zip(('msg', 'sig', 'pubkey'), args):
        if not isinstance(v, str) or len(v) % 2 != 0 or re.fullmatch(r'[0-9a-fA-F]*', v) is None:
            raise ValueError(f'verifyWOTS: {name} must be hex-encoded bytes')
        ops.append(bytes.fromhex(v))
    msg, sig, pk = ops
    if len(pk) < 32:
        raise ValueError(
            f'verifyWOTS: public key is {len(pk)} bytes, shorter than the 32-byte pubSeed split, '
            'the script aborts here (OP_SPLIT)')
    if len(sig) != 67 * 32:
        raise ValueError(
            f'verifyWOTS: signature is {len(sig)} bytes, not 2144, the script aborts here (OP_EQUALVERIFY)')
    return wots_verify(msg, sig, pk)


def _eval_bin_op(op: str, left: Any, right: Any, result_type: Optional[str] = None) -> Any:
    if result_type == 'bytes' or (isinstance(left, str) and isinstance(right, str)):
        return _eval_bytes_bin_op(op, str(left or ''), str(right or ''))

    l = _to_int(left)
    r = _to_int(right)

    if op == '+':
        return l + r
    if op == '-':
        return l - r
    if op == '*':
        return l * r
    # N-102: OP_DIV / OP_MOD abort the script on a zero divisor, so there is no
    # post-state to compute (same refusal as safediv / safemod / divmod).
    if op == '/':
        return _abort_div(l, r, 'OP_DIV')
    if op == '%':
        if r == 0:
            raise ValueError('OP_MOD: modulo by zero')
        return _truncate_mod(l, r)
    if op in ('==', '==='):
        return l == r
    if op in ('!=', '!=='):
        return l != r
    if op == '<':
        return l < r
    if op == '<=':
        return l <= r
    if op == '>':
        return l > r
    if op == '>=':
        return l >= r
    if op in ('&&', 'and'):
        return _is_truthy(left) and _is_truthy(right)
    if op in ('||', 'or'):
        return _is_truthy(left) or _is_truthy(right)
    # Bitwise/shift on ints are byte-array Script ops: OP_AND/OP_OR/OP_XOR/
    # OP_LSHIFT/OP_RSHIFT operate on the operands' script-number bytes, not
    # their numeric value, so match the deployed script exactly (see the
    # _script_number_* helpers) instead of using native int semantics.
    if op in ('&', '|', '^'):
        return _script_number_bitwise(op, l, r)
    if op in ('<<', '>>'):
        return _script_number_shift(op, l, r)
    return 0


def _truncate_div(a: int, b: int) -> int:
    """Integer division truncating toward zero (matching JS/Bitcoin semantics).

    Exact integer arithmetic: a float quotient (``int(a / b)``) loses the low
    digits once the operands pass 2^53 (F-134)."""
    q = abs(a) // abs(b)
    return -q if (a < 0) != (b < 0) else q


def _abort_div(a: int, b: int, name: str) -> int:
    """OP_DIV as a builtin uses it: truncating, and a zero divisor aborts."""
    if b == 0:
        raise ValueError(f'{name}: division by zero')
    return _truncate_div(a, b)


def _truncate_mod(a: int, b: int) -> int:
    """Modulo matching truncation toward zero."""
    return a - _truncate_div(a, b) * b


def _eval_bytes_bin_op(op: str, left: str, right: str) -> Any:
    if op == '+':  # cat
        return left + right
    # F-0626: OP_EQUAL compares bytes, so hex case must not matter.
    if op in ('==', '==='):
        return left.lower() == right.lower()
    if op in ('!=', '!=='):
        return left.lower() != right.lower()
    # D12 BM-F4: OP_AND / OP_OR / OP_XOR on ByteStrings -- bytewise, and the
    # script aborts when the operands differ in length. This used to return
    # '' (an invented value the covenant refuses).
    if op in ('&', '|', '^'):
        a, b = bytes.fromhex(left), bytes.fromhex(right)
        if len(a) != len(b):
            name = {'&': 'OP_AND', '|': 'OP_OR', '^': 'OP_XOR'}[op]
            raise ValueError(
                f'{name}: operands of {len(a)} and {len(b)} bytes -- the script aborts '
                'on a length mismatch'
            )
        if op == '&':
            return bytes(x & y for x, y in zip(a, b)).hex()
        if op == '|':
            return bytes(x | y for x, y in zip(a, b)).hex()
        return bytes(x ^ y for x, y in zip(a, b)).hex()
    raise ValueError(f"ANF interpreter does not model the binary operator '{op}' on ByteString operands")


# ---------------------------------------------------------------------------
# Unary operations
# ---------------------------------------------------------------------------

def _eval_unary_op(op: str, operand: Any, result_type: Optional[str] = None) -> Any:
    if result_type == 'bytes':
        if op == '~':
            hex_str = str(operand or '')
            b = bytes.fromhex(hex_str)
            return bytes(~x & 0xff for x in b).hex()
        return operand

    val = _to_int(operand)
    if op == '-':
        return -val
    if op in ('!', 'not'):
        return not _is_truthy(operand)
    if op == '~':
        # OP_INVERT flips the operand's script-number bytes, not native ~n
        # (~5 is -122 on-chain, not -6). Match the deployed script.
        return _script_number_invert(val)
    return val


# ---------------------------------------------------------------------------
# Built-in function calls
# ---------------------------------------------------------------------------

def _sha256_compress(state_hex: Any, block_hex: Any) -> str:
    """sha256Compress as the compiled script computes it (one block
    compression), refusing exactly what the script refuses (F-114: a state
    that is not 32 bytes or a block that is not 64) with the diagnostics every
    tier shares."""
    from runar.builtins import sha256_compress

    state = bytes.fromhex(str(state_hex or ''))
    block = bytes.fromhex(str(block_hex or ''))
    if len(state) != 32:
        raise ValueError(f'sha256Compress: state must be 32 bytes, got {len(state)}')
    if len(block) != 64:
        raise ValueError(f'sha256Compress: block must be 64 bytes, got {len(block)}')
    return sha256_compress(state, block).hex()


def _sha256_finalize(state_hex: Any, remaining_hex: Any, msg_bit_len: Any) -> str:
    """sha256Finalize as the compiled script computes it, refusing exactly what
    the script refuses (F-114 state size, F-142 remaining length, GK-BUG-013
    and F-0389 msgBitLen) with the diagnostics every tier shares."""
    from runar.builtins import sha256_compress

    state = bytes.fromhex(str(state_hex or ''))
    remaining = bytes.fromhex(str(remaining_hex or ''))
    if isinstance(msg_bit_len, bool) or not isinstance(msg_bit_len, int):
        raise ValueError('sha256Finalize: msgBitLen must be a bigint')
    if len(state) != 32:
        raise ValueError(f'sha256Finalize: state must be 32 bytes, got {len(state)}')
    if len(remaining) > 119:
        raise ValueError(f'sha256Finalize: remaining must be 0-119 bytes, got {len(remaining)}')
    if not 0 <= msg_bit_len < 1 << 64:
        raise ValueError(f'sha256Finalize: msgBitLen must be in [0, 2^64), got {msg_bit_len}')
    excess = msg_bit_len - 8 * len(remaining)
    if excess < 0 or excess % 512 != 0:
        raise ValueError(
            f'sha256Finalize: msgBitLen must be 8 * remaining length plus a multiple of 512, got {msg_bit_len}'
        )
    blocks = 1 if len(remaining) + 1 + 8 <= 64 else 2
    padded = (remaining + b'\x80').ljust(blocks * 64 - 8, b'\x00') + msg_bit_len.to_bytes(8, 'big')
    out = state
    for i in range(blocks):
        out = sha256_compress(out, padded[i * 64:(i + 1) * 64])
    return out.hex()


def _eval_call(
    func: str,
    args: List[Any],
    real_crypto: Optional[OnChainCryptoContext] = None,
    intent: Optional[_IntentCtx] = None,
) -> Any:
    # Crypto -- mocked unless real-crypto context is present.
    if func == 'checkSig':
        if real_crypto is None:
            return True
        sig = args[0] if len(args) > 0 else None
        pk = args[1] if len(args) > 1 else None
        # N-197: OP_CHECKSIG ABORTS on a malformed signature or public-key
        # encoding; it does not push false. Answering False let
        # `checkSig(a, A) or checkSig(b, B)` take the other arm and accept a
        # spend the chain aborts on. ValueError is this module's opcode-abort
        # signal (F-134).
        reason = _check_sig_encoding_error(sig, pk)
        if reason is not None:
            raise ValueError(
                f'checkSig: {reason} — OP_CHECKSIG aborts the script on a malformed '
                'signature or public key encoding, it does not push false'
            )
        ok = _verify_ecdsa(sig, pk, real_crypto.sighash)
        # N-198: NULLFAIL (BIP146). On a node, a NON-EMPTY signature that does
        # not verify aborts the script; only an empty one pushes false. So the
        # arm of `checkSig(a, A) or checkSig(b, B)` that must fail takes an
        # empty signature (EMPTY_SIG, issue #106). Spend has no NULLFAIL.
        if not ok and len(_to_byte_array(sig) or b'') > 0:
            raise ValueError(
                'checkSig: the signature is non-empty and does not verify (NULLFAIL) — '
                'OP_CHECKSIG aborts the script under NULLFAIL (BIP146) rather than push '
                'false; the arm that must fail takes an empty signature (EMPTY_SIG)'
            )
        return ok
    if func == 'checkMultiSig':
        if real_crypto is None:
            return True
        sigs = args[0] if len(args) > 0 else None
        pks = args[1] if len(args) > 1 else None
        return _verify_multi_sig(sigs, pks, real_crypto.sighash)
    if func == 'checkPreimage':
        return True  # on-chain mode answers it in ``_eval_value``

    # Crypto -- real hashes
    if func == 'sha256':
        return _hash_fn('sha256', args[0])
    if func == 'hash256':
        return _hash_fn('hash256', args[0])
    if func == 'hash160':
        return _hash_fn('hash160', args[0])
    if func == 'ripemd160':
        return _hash_fn('ripemd160', args[0])
    # D11: the compiled script's partial-SHA-256 finalize. It used to fall
    # through to the None default, so a state field derived from it was
    # silently wrong off-chain.
    if func == 'sha256Finalize':
        return _sha256_finalize(*(list(args) + [None, None, None])[:3])
    # D16: one SHA-256 block compression. It used to fall through to the None
    # default, so a state field derived from it was silently wrong off-chain.
    if func == 'sha256Compress':
        return _sha256_compress(*(list(args) + [None, None])[:2])

    # Assert -- skip
    if func == 'assert':
        return None

    # Byte operations
    # D12 BM-F4: int2str compiles to OP_NUM2BIN, exactly like num2bin.
    if func in ('num2bin', 'int2str'):
        n = _to_int(args[0])
        length = int(_to_int(args[1]))
        return _num2bin_hex(n, length)
    # #320: OP_BIN2NUM OP_SIZE OP_NUM2BIN, the minimal encoding of the value.
    if func == 'pack':
        return _snum_encode(_to_int(args[0])).hex()
    if func in ('bin2num', 'unpack'):
        return _bin2num_int(str(args[0] or ''))
    if func == 'cat':
        return str(args[0] or '') + str(args[1] or '')
    # R67: `substr` compiles to `<data> <start> OP_SPLIT OP_NIP <length>
    # OP_SPLIT OP_DROP` -- TWO chained OP_SPLITs, the second against the
    # REMAINDER `size(data) - start`. It ABORTS whenever `start` is outside
    # [0, size(data)] or `length` is outside [0, size(data) - start], which
    # collapses to: start<0, length<0, or start+length>size(data). This
    # used to clamp via Python slicing; `extractScriptCode` now supplies a
    # realistic scriptCode (R67) so the one caller that fed this an empty
    # placeholder (FungibleToken.merge) no longer hits the abort path
    # either.
    if func == 'substr':
        hex_str = str(args[0] or '')
        start = int(_to_int(args[1]))
        length = int(_to_int(args[2]))
        if start < 0 or length < 0 or (start + length) * 2 > len(hex_str):
            raise ValueError(
                f'substr: start {start}, length {length} is outside a {len(hex_str) // 2}-byte value'
            )
        return hex_str[start * 2:(start + length) * 2]
    # F-1420: `data[i]` on a ByteString, the unsigned value of one byte. The
    # script fails when there is no byte at `i`; it does not wrap or clamp.
    if func == '__array_access':
        hex_str = str(args[0] or '')
        index = _to_int(args[1])
        size = len(hex_str) // 2
        if not 0 <= index < size:
            raise ValueError(f'index {index} is outside a ByteString of {size} bytes')
        return int(hex_str[index * 2:index * 2 + 2], 16)
    if func == 'reverseBytes':
        hex_str = str(args[0] or '')
        # D12: the compiled script reverses only the first 520 bytes, so a
        # longer input has no off-chain answer that matches it.
        if len(hex_str) // 2 > 520:
            raise ValueError(
                f'reverseBytes: input of {len(hex_str) // 2} bytes exceeds the 520-byte limit '
                'the compiled script reverses'
            )
        pairs = [hex_str[i:i + 2] for i in range(0, len(hex_str), 2)]
        return ''.join(reversed(pairs))
    if func == 'len':
        hex_str = str(args[0] or '')
        return len(hex_str) // 2
    # F-274: `left`/`right` compile to an OP_SPLIT-based script that ABORTS
    # whenever the computed split position is outside [0, size(data)] --
    # `left` splits at `length` directly, `right` splits at
    # `size(data) - length` (05-stack-lower.ts: BUILTIN_OPCODES.left,
    # lowerRight). A negative or past-the-end `length` must raise, never
    # return a clamped value.
    if func == 'left':
        hex_str = str(args[0] or '')
        length = int(_to_int(args[1]))
        if length < 0 or length * 2 > len(hex_str):
            raise ValueError(f'left: length {length} is outside a {len(hex_str) // 2}-byte value')
        return hex_str[:length * 2]
    if func == 'right':
        hex_str = str(args[0] or '')
        length = int(_to_int(args[1]))
        if length < 0 or length * 2 > len(hex_str):
            raise ValueError(f'right: length {length} is outside a {len(hex_str) // 2}-byte value')
        return hex_str[len(hex_str) - length * 2:]
    # N-171 (sibling of F-274): `split` is a bare OP_SPLIT and binds the
    # RIGHT half. It ABORTS whenever `index` is outside [0, size(data)].
    # Unmodelled before this (fell through to `return None`), the same bug
    # shape F-274 fixed for `left`/`right`.
    #
    # `substr` above is deliberately NOT given this abort check: its
    # default `extractScriptCode` mock is `''`, and FungibleToken's `merge`
    # method computes `substr(sc, 0, 1)` on that placeholder during
    # off-chain state derivation -- a POSITIVE overflow this check would
    # have to reject, breaking state derivation for every token-ft-shaped
    # contract (escalated, not fixed here).
    if func == 'split':
        hex_str = str(args[0] or '')
        index = int(_to_int(args[1]))
        if index < 0 or index * 2 > len(hex_str):
            raise ValueError(f'split: index {index} is outside a {len(hex_str) // 2}-byte value')
        return hex_str[index * 2:]

    # Math builtins
    if func == 'abs':
        return abs(_to_int(args[0]))
    if func == 'min':
        return min(_to_int(args[0]), _to_int(args[1]))
    if func == 'max':
        return max(_to_int(args[0]), _to_int(args[1]))
    if func == 'within':
        x = _to_int(args[0])
        return x >= _to_int(args[1]) and x < _to_int(args[2])
    # The division-shaped builtins and pow/sqrt ABORT where the compiled
    # script aborts (zero divisor in OP_DIV/OP_MOD, the pow exponent guard,
    # the sqrt domain guards) instead of inventing a value; ValueError is
    # this module's opcode-abort signal (F-134).
    if func == 'safediv':
        return _abort_div(_to_int(args[0]), _to_int(args[1]), 'safediv')
    if func == 'safemod':
        d = _to_int(args[1])
        if d == 0:
            raise ValueError('safemod: modulo by zero')
        return _truncate_mod(_to_int(args[0]), d)
    if func == 'clamp':
        v, lo, hi = _to_int(args[0]), _to_int(args[1]), _to_int(args[2])
        # The script is OP_MAX then OP_MIN: min(max(v, lo), hi) (N-030).
        return min(max(v, lo), hi)
    if func == 'sign':
        v = _to_int(args[0])
        return 1 if v > 0 else -1 if v < 0 else 0
    if func == 'pow':
        base = _to_int(args[0])
        exp = _to_int(args[1])
        if exp < 0:
            raise ValueError('pow: negative exponent')
        if exp > 32:
            raise ValueError('pow: exponent outside the supported domain (exp > 32)')
        return base ** exp
    if func == 'sqrt':
        v = _to_int(args[0])
        if v < 0:
            raise ValueError('sqrt: negative input')
        if v >= 1 << 495:
            raise ValueError('sqrt: input outside the supported domain (n >= 2^495)')
        if v == 0:
            return 0
        x = v
        y = (x + 1) // 2
        while y < x:
            x = y
            y = (x + v // x) // 2
        return x
    if func == 'gcd':
        a, b = abs(_to_int(args[0])), abs(_to_int(args[1]))
        # The script unrolls exactly 256 Euclid steps and aborts when they do
        # not reach a zero remainder (N-030, F-0049).
        for _ in range(256):
            if not b:
                break
            a, b = b, a % b
        if b:
            raise ValueError('gcd: operands need more than 256 Euclid rounds')
        return a
    if func == 'divmod':
        return _abort_div(_to_int(args[0]), _to_int(args[1]), 'divmod')
    if func == 'log2':
        v = _to_int(args[0])
        # The script is exact for every n > 0 and aborts for n <= 0 (N-103).
        if v <= 0:
            raise ValueError('log2: non-positive input')
        return v.bit_length() - 1
    if func == 'bool':
        # GK-BUG-010: `bool(x): boolean` in runar-lang, so a native bool --
        # a boolean state field assigned from it must serialize as one.
        return bool(_is_truthy(args[0]))
    if func == 'mulDiv':
        return _abort_div(_to_int(args[0]) * _to_int(args[1]), _to_int(args[2]), 'mulDiv')
    if func == 'percentOf':
        return _truncate_div(_to_int(args[0]) * _to_int(args[1]), 10000)

    # F-0227 round 2: in on-chain mode every extractor reads the preimage
    # bytes at the offsets the compiled script splits, never a mock value.
    if real_crypto is not None and func in _PREIMAGE_EXTRACTORS:
        return _extract_from_preimage(func, args[0] if args else None)

    # Preimage intrinsics -- routed through the intent-bridge mock-preimage
    # dicts when present (used by `currentBlockHeight` desugar -> extractLocktime,
    # and `requireOutputP2PKH` desugar -> extractOutputHash). Without an
    # intent context they return the historical dummy values so existing
    # SDK call sites that don't supply preimage data are unaffected.
    if func == 'extractOutputHash' or func == 'extractOutputs':
        if intent is not None and 'outputHash' in intent.mock_preimage_bytes:
            return intent.mock_preimage_bytes['outputHash'].hex()
        return '00' * 32
    if func == 'extractAmount':
        # F-024 (R14): an integer ``txPreimage`` is the caller-supplied input amount.
        if args and isinstance(args[0], int) and not isinstance(args[0], bool):
            return args[0]
        if intent is not None and 'amount' in intent.mock_preimage:
            return intent.mock_preimage['amount']
        return '00' * 32
    if func == 'extractLocktime':
        if intent is not None and 'locktime' in intent.mock_preimage:
            return intent.mock_preimage['locktime']
        return 0
    if func == 'extractVersion':
        if intent is not None and 'version' in intent.mock_preimage:
            return intent.mock_preimage['version']
        return 1
    if func == 'extractSequence':
        if intent is not None and 'sequence' in intent.mock_preimage:
            return intent.mock_preimage['sequence']
        return 0xfffffffe
    if func == 'extractSigHashType':
        # GAP-302: the auto-injected stateful covenant pins the sighash type
        # to SIGHASH_ALL | FORKID (0x41). The interpreter mocks a valid
        # preimage (checkPreimage passes), so report the canonical pinned
        # type here too -- otherwise the pin assert spuriously fails.
        if intent is not None and 'sigHashType' in intent.mock_preimage:
            return intent.mock_preimage['sigHashType']
        return 0x41
    if func == 'extractHashPrevouts':
        if intent is not None and 'hashPrevouts' in intent.mock_preimage_bytes:
            return intent.mock_preimage_bytes['hashPrevouts'].hex()
        return '00' * 32
    if func == 'extractHashSequence':
        if intent is not None and 'hashSequence' in intent.mock_preimage_bytes:
            return intent.mock_preimage_bytes['hashSequence'].hex()
        return '00' * 32
    if func == 'extractOutpoint':
        if intent is not None and 'outpoint' in intent.mock_preimage_bytes:
            return intent.mock_preimage_bytes['outpoint'].hex()
        return '00' * 36
    # R67: the contract's own real codePart when the caller supplied it
    # (see `_IntentCtx.mock_preimage_bytes`'s doc comment) -- contract.py's
    # `prepare_call` always supplies it now. Falls back to the historical
    # empty dummy for a bare `compute_new_state` call with no intent
    # (e.g. a hand-built ANF probe in a test).
    if func == 'extractScriptCode':
        if intent is not None and 'scriptCode' in intent.mock_preimage_bytes:
            return intent.mock_preimage_bytes['scriptCode'].hex()
        return ''

    # Compiler-synthesized scaffolding (not runar-lang builtins): the SDK
    # rebuilds these outputs itself, so None is the correct off-chain answer
    # (same carve-out as the TS interpreter's A-3 list).
    if func in ('computeStateOutput', 'buildChangeOutput', 'buildDataOutput',
                'buildRawOutput', 'super'):
        return None
    # An unmodelled builtin (e.g. the Go-scoped BabyBear family, used only
    # inside asserts) yields None, as in the Go and Rust interpreters. A None
    # that reaches a state field produces a continuation the covenant refuses,
    # so the call fails closed at broadcast; refusing here instead broke every
    # call whose unmodelled builtin only feeds an assert.
    return None


def _eval_method_call(
    obj: Any,
    method: Optional[str],
    args: List[Any],
    caller_env: Optional[Dict[str, Any]] = None,
    state_delta: Optional[Dict[str, Any]] = None,
    data_outputs: Optional[List[dict]] = None,
    raw_outputs: Optional[List[dict]] = None,
    anf: Optional[dict] = None,
    strict: Optional[_StrictCtx] = None,
    intent: Optional[_IntentCtx] = None,
    state_outputs: Optional[List[dict]] = None,
    continuation_taint: Optional[set] = None,
    ordered_outputs: Optional[List[dict]] = None,
    arg_names: Sequence[str] = (),
    binding_name: str = '',
    caller_script_bytes: Optional[Dict[str, bytes]] = None,
) -> Any:
    if data_outputs is None:
        data_outputs = []
    if raw_outputs is None:
        raw_outputs = []
    if caller_script_bytes is None:
        caller_script_bytes = {}
    # Look up private method in ANF IR
    if anf and method:
        for m in anf.get('methods', []):
            if m['name'] == method and not m.get('isPublic', False):
                # Create new env with property values from caller
                new_env: Dict[str, Any] = {}
                if caller_env:
                    for prop in anf.get('properties', []):
                        name = prop['name']
                        if name in caller_env:
                            new_env[name] = caller_env[name]
                    # A helper reads ``this.txPreimage`` as ``load_prop
                    # txPreimage``, but it is not a property, so carry the
                    # caller's binding (the F-024 integer input amount) or
                    # ``extractAmount`` in the helper answers the placeholder
                    # (ports #172).
                    if 'txPreimage' in caller_env:
                        new_env['txPreimage'] = caller_env['txPreimage']
                # Map method params to passed args. F-0202: the helper has its
                # own binding-name scope, so it gets its own side map, never
                # the caller's; the raw stack bytes of each argument cross the
                # boundary under the parameter's name.
                # F-0488: so do the bytes of each property, in both directions.
                method_script_bytes: Dict[str, bytes] = {}
                for prop in anf.get('properties', []):
                    if prop['name'] in caller_script_bytes:
                        method_script_bytes[prop['name']] = caller_script_bytes[prop['name']]
                params = m.get('params', [])
                for i, param in enumerate(params):
                    slot = _param_slot(anf, param['name'])
                    if i < len(args):
                        new_env[slot] = args[i]
                    if i < len(arg_names) and arg_names[i] in caller_script_bytes:
                        method_script_bytes[slot] = caller_script_bytes[arg_names[i]]
                    else:
                        method_script_bytes.pop(slot, None)
                # Evaluate method body (strict mode propagates into the callee)
                body = m.get('body', [])
                child_delta: Dict[str, Any] = {}
                _eval_bindings(
                    body, new_env, child_delta, data_outputs, raw_outputs,
                    anf, strict, intent, state_outputs, continuation_taint,
                    script_bytes=method_script_bytes,
                    ordered_outputs=ordered_outputs,
                )
                # The call's value IS the helper's last binding: carry its raw
                # bytes out, or clear a stale entry under this binding's name.
                returned = method_script_bytes.get(body[-1]['name']) if body else None
                if returned is not None:
                    caller_script_bytes[binding_name] = returned
                else:
                    caller_script_bytes.pop(binding_name, None)
                # Propagate state delta back
                if state_delta is not None:
                    state_delta.update(child_delta)
                if caller_env is not None:
                    for k, v in child_delta.items():
                        caller_env[k] = v
                for k in child_delta:
                    if k in method_script_bytes:
                        caller_script_bytes[k] = method_script_bytes[k]
                    else:
                        caller_script_bytes.pop(k, None)
                # Return last binding's value
                if body:
                    return new_env.get(body[-1]['name'])
                return None
    return None


# ---------------------------------------------------------------------------
# Hash helpers
# ---------------------------------------------------------------------------

def _hash_fn(name: str, input_val: Any) -> str:
    hex_str = str(input_val or '')
    data = bytes.fromhex(hex_str)

    if name == 'sha256':
        return hashlib.sha256(data).hexdigest()
    if name == 'hash256':
        return hashlib.sha256(hashlib.sha256(data).digest()).hexdigest()
    if name == 'ripemd160':
        return ripemd160_digest(data).hex()
    if name == 'hash160':
        return ripemd160_digest(hashlib.sha256(data).digest()).hex()
    return ''


# ---------------------------------------------------------------------------
# Numeric helpers
# ---------------------------------------------------------------------------

_BIGINT_RE = re.compile(r'^-?\d+n$')
_INT_RE = re.compile(r'^-?\d+$')


def _to_int(v: Any) -> int:
    if isinstance(v, int) and not isinstance(v, bool):
        return v
    if isinstance(v, bool):
        return 1 if v else 0
    if isinstance(v, float):
        return int(v)
    if isinstance(v, str):
        # Handle "42n" format from JSON
        if _BIGINT_RE.match(v):
            return int(v[:-1])
        if _INT_RE.match(v):
            return int(v)
        return 0
    return 0


def _is_truthy(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    if isinstance(v, int):
        return v != 0
    if isinstance(v, float):
        return v != 0.0
    if isinstance(v, str):
        return v != '' and v != '0' and v != 'false'
    return False


# ---------------------------------------------------------------------------
# Byte encoding helpers
# ---------------------------------------------------------------------------

def _num2bin_hex(n: int, byte_len: int) -> str:
    """``num2bin(n, byte_len)`` -- exactly what OP_NUM2BIN computes (NEW-013).

    The order of the two steps below is load-bearing. This used to set the sign
    bit on the last MAGNITUDE byte and pad zeros AFTER it, so ``num2bin(-1, 2)``
    produced ``8100`` while the script produces ``0180``. The result is the
    bytes the SDK puts in the call transaction, so the wrong order built
    continuations the deployed script rejects -- and six of the seven SDKs
    shared the mistake, which is why tier-vs-tier parity never caught it.

    The engine pads FIRST and then puts the sign bit on the new most-significant
    byte.
    """
    # 1. Minimal BSV script-number encoding: little-endian magnitude with the
    #    sign in bit 7 of the top byte, growing one byte when magnitude data
    #    already occupies that bit.
    negative = n < 0
    abs_n = -n if negative else n

    result_bytes = []
    while abs_n > 0:
        result_bytes.append(abs_n & 0xff)
        abs_n >>= 8
    if result_bytes:
        if (result_bytes[-1] & 0x80) != 0:
            result_bytes.append(0x80 if negative else 0x00)
        elif negative:
            result_bytes[-1] |= 0x80

    # 2a. D12 BM-F5: a negative size, or a field too narrow for the value,
    #     makes OP_NUM2BIN abort ("impossible encoding"). This used to
    #     truncate, an invented value the covenant refuses. An equal-length
    #     encoding is already final and needs no sign-bit move.
    if byte_len < 0:
        raise ValueError(f'num2bin: negative size {byte_len} -- OP_NUM2BIN aborts')
    if len(result_bytes) > byte_len:
        raise ValueError(
            f'num2bin: {n} needs {len(result_bytes)} bytes, more than the requested {byte_len} '
            '-- OP_NUM2BIN aborts'
        )
    if len(result_bytes) == byte_len:
        return ''.join(f'{b:02x}' for b in result_bytes)

    # 2b. Padded: lift the sign bit off the magnitude, zero-extend, and
    #     re-apply it to the byte that is now most significant.
    sign_bit = 0
    if result_bytes:
        sign_bit = result_bytes[-1] & 0x80
        result_bytes[-1] &= 0x7f
    while len(result_bytes) < byte_len:
        result_bytes.append(0x00)
    if sign_bit != 0:
        result_bytes[byte_len - 1] |= 0x80

    return ''.join(f'{b:02x}' for b in result_bytes)


def _bin2num_int(hex_str: str) -> int:
    if not hex_str:
        return 0
    result_bytes = []
    for i in range(0, len(hex_str), 2):
        result_bytes.append(int(hex_str[i:i + 2], 16))
    if not result_bytes:
        return 0

    negative = (result_bytes[-1] & 0x80) != 0
    if negative:
        result_bytes[-1] &= 0x7f

    result = 0
    for i in range(len(result_bytes) - 1, -1, -1):
        result = (result << 8) | result_bytes[i]

    return -result if negative else result


# ---------------------------------------------------------------------------
# Script-number bitwise / shift semantics (byte-array ops, NOT numeric)
# ---------------------------------------------------------------------------
#
# OP_AND/OP_OR/OP_XOR/OP_INVERT/OP_LSHIFT/OP_RSHIFT operate on the RAW BYTES of
# the operands' minimal script-number encoding, not on their numeric value
# (spec/opcodes.md). AND/OR/XOR require equal-length operands and abort
# otherwise; shifts treat the byte array as a big-endian bit string and
# preserve its length. These reproduce exactly what the deployed script does,
# so the interpreter (which models values as int) agrees with on-chain
# execution byte-for-byte. Ported from the TS reference
# packages/runar-testing/src/vm/utils.ts (scriptNumber* helpers); decode reuses
# the tier's existing minimal script-number decoder (`_bin2num_int`).

def _snum_encode(n: int) -> bytes:
    """Minimal Bitcoin script-number bytes (little-endian sign-magnitude).

    0 encodes to the empty byte string, matching OP_0 / an empty stack element.
    """
    if n == 0:
        return b''
    negative = n < 0
    val = -n if negative else n
    out = bytearray()
    while val > 0:
        out.append(val & 0xFF)
        val >>= 8
    # If the high bit of the last byte is set we need an extra sign byte.
    if out[-1] & 0x80:
        out.append(0x80 if negative else 0x00)
    elif negative:
        out[-1] |= 0x80
    return bytes(out)


# Source operators that consume their operands as SCRIPT NUMBERS, mapped to the
# opcode they lower to. Those opcodes decode with ``fRequireMinimal=True`` and
# abort on a non-minimally-encoded operand. Deliberately EXCLUDES the
# byte-array ops ``& | ^ ~`` (which take non-minimal bytes and only require
# equal length) and the boolean ops ``&& ||`` (OP_BOOLAND/OP_BOOLOR read
# truthiness, not a decoded number). ``<< >>`` are handled separately: only
# their COUNT operand is read as a number.
_NUMERIC_CONSUMER_OPCODES = {
    '+': 'OP_ADD',
    '-': 'OP_SUB',
    '*': 'OP_MUL',
    '/': 'OP_DIV',
    '%': 'OP_MOD',
    '==': 'OP_NUMEQUAL',
    '===': 'OP_NUMEQUAL',
    '!=': 'OP_NUMNOTEQUAL',
    '!==': 'OP_NUMNOTEQUAL',
    '<': 'OP_LESSTHAN',
    '<=': 'OP_LESSTHANOREQUAL',
    '>': 'OP_GREATERTHAN',
    '>=': 'OP_GREATERTHANOREQUAL',
}


def _rabin_operand_bytes(ref: str, env: Dict[str, Any], script_bytes: Dict[str, bytes]) -> bytes:
    """X-0044: the exact stack bytes of a verifyRabinSig operand.

    A numeric value is its threaded byte-op bytes when it has them, else its
    minimal Script-number encoding; a ByteString is its raw bytes (a
    digit-only hex padding such as ``"10"`` is bytes, never decimal).
    """
    raw = script_bytes.get(ref)
    if raw is not None:
        return raw
    if ref not in env or env[ref] is None:
        raise ValueError(f'verifyRabinSig: operand {ref!r} is not bound')
    v = env[ref]
    if isinstance(v, str) and not _BIGINT_RE.match(v):
        try:
            return bytes.fromhex(v)
        except ValueError:
            raise ValueError(f'verifyRabinSig: operand {v!r} is not hex-encoded bytes') from None
    if isinstance(v, (bytes, bytearray)):
        return bytes(v)
    if isinstance(v, str):
        return _snum_encode(_to_int(v))
    # X-0044 round 2: anything but an int, a bool, bytes or a string (a list,
    # a float, ...) used to read as 0 through _to_int. Refuse it.
    if not isinstance(v, int):
        raise ValueError(f'verifyRabinSig: unsupported operand of type {type(v).__name__}')
    return _snum_encode(int(v))


def _verify_rabin_sig(refs: List[str], env: Dict[str, Any], script_bytes: Dict[str, bytes]) -> bool:
    """X-0044: verifyRabinSig as the compiled script computes it.

    ``(sig^2 + padding) mod n == SHA256(msg) mod n`` with sig, padding and n
    read as unsigned little-endian integers of their stack bytes (F-144).

    Round 2 (review B1): where the compiled script ABORTS this raises
    ValueError, in every mode, instead of answering False. The script aborts
    at exactly two OP_VERIFY gates, in this order (measured on the real Spend
    engine): padding >= 65536 (BUG-010) and sig >= n (F-368; n = 0 always
    trips it). Answering False let ``!verifyRabinSig(..)`` and the any-of-N
    ``||`` pattern report a spend valid that the chain rejects.
    """
    from runar.rabin_sig import rabin_verify
    if len(refs) != 4:
        raise ValueError(f'verifyRabinSig: expected 4 operands, got {len(refs)}')
    msg, sig, padding, n = (_rabin_operand_bytes(r, env, script_bytes) for r in refs)
    if int.from_bytes(padding, 'little') >= 65536:
        raise ValueError('verifyRabinSig: padding >= 65536, the script aborts here (OP_VERIFY)')
    if int.from_bytes(sig, 'little') >= int.from_bytes(n, 'little'):
        raise ValueError('verifyRabinSig: sig >= n, the script aborts here (OP_VERIFY)')
    return rabin_verify(msg, sig, padding, n)


def _assert_minimal_numeric_operand(
    opcode: str, ref: str, script_bytes: Dict[str, bytes],
) -> None:
    """Abort when the operand bound to ``ref`` carries threaded stack bytes
    that are NOT the minimal encoding of its decoded value.

    That is exactly the condition on which a numeric opcode's
    ``fRequireMinimal`` decode fails on chain. A shift preserves its operand's
    byte length, so ``1 >> 1`` leaves the 1-byte ``[0x00]`` -- re-minimising it
    to ``0`` off-chain reports a spend the deployed script rejects, locking the
    UTXO.

    Only bindings produced by a byte-array op appear in ``script_bytes``; every
    other value is minimal on chain, so an absent entry is always fine. The
    check is confined to the numeric consumers (see
    ``_NUMERIC_CONSUMER_OPCODES``): OP_AND/OP_OR/OP_XOR/OP_INVERT and a shift's
    VALUE operand legitimately take non-minimal bytes, so rejecting them here
    would break spends the chain accepts (see conformance/fuzz-regressions/
    entries/2026-07-14-chained-shift-or-nonminimal).

    Raises:
        ValueError: mirroring the other opcode-abort helpers in this module.
    """
    raw = script_bytes.get(ref)
    if raw is None or isinstance(raw, _BoundPreimage):
        return
    decoded = _bin2num_int(raw.hex())
    minimal = _snum_encode(decoded)
    if raw == minimal:
        return
    raise ValueError(
        f'{opcode}: non-minimally encoded script number '
        f'(operand bytes {raw.hex()} decode to {decoded}, '
        f'minimal encoding is {minimal.hex()})'
    )


# The *_bytes helpers operate on RAW stack bytes (the exact byte array a value
# would occupy on the deployed script's stack), NOT a value's minimal encoding.
# This matters for CHAINED expressions: a shift/bitwise RESULT can be a
# non-minimal byte array (e.g. `2 << 8` leaves a 1-byte 0x00, whereas the minimal
# encoding of 0 is empty). Feeding it to a length-sensitive `& | ^`/shift must
# see that real length to agree with the deployed script. The interpreter threads
# these bytes via a per-binding side map (see `_eval_bindings`); values from other
# sources (literals, arithmetic) are minimal on-chain. Deriving the minimal
# encoding of the numeric value per-op instead would abort where the chain spends
# (and spend where the chain aborts) -- a funds-relevant divergence.

def _alias_script_bytes(script_bytes: Dict[str, bytes], frm: str, to: str) -> None:
    """Carry a binding's raw stack bytes across an ALIAS -- a binding whose
    value IS another binding's slot: the ``load_const "@ref:<name>"`` every
    local rebind lowers to, an ``if`` adopting its taken arm's last value, a
    ``loop`` adopting its body's.

    Without this, a chained length-sensitive op re-minimises the aliased value
    and disagrees with the deployed script (NEW-006: ``2 << 8`` is a 1-byte
    ``0x00`` on the stack but ``b''`` when re-minimised from ``0``).

    The same holds for ``update_prop`` and ``load_prop`` (F-0488):
    ``compilers/python/runar_compiler/codegen/stack.py`` renames or copies the
    stack slot in every one of these cases and never emits an ``OP_BIN2NUM``.

    CLEARS when the source has no entry: the alias target is then a freshly
    pushed, minimal value, so a stale entry left by an earlier binding of the
    SAME name (``let m0 = 4 ^ 4; m0 = 300;``) would otherwise be read as this
    slot's width -- a wrong value rather than an abort, the worse failure.
    """
    bs = script_bytes.get(frm)
    if bs is not None:
        script_bytes[to] = bs
    else:
        script_bytes.pop(to, None)


def _script_number_bitwise_bytes(op: str, av: bytes, bv: bytes) -> bytes:
    """OP_AND/OP_OR/OP_XOR on raw stack bytes. Raises ValueError (execution
    abort) on a length mismatch, exactly like the on-chain opcodes."""
    if len(av) != len(bv):
        name = {'&': 'OP_AND', '|': 'OP_OR', '^': 'OP_XOR'}[op]
        raise ValueError(f'{name}: operands must be same length')
    if op == '&':
        return bytes(x & y for x, y in zip(av, bv))
    if op == '|':
        return bytes(x | y for x, y in zip(av, bv))
    return bytes(x ^ y for x, y in zip(av, bv))


def _script_number_invert_bytes(av: bytes) -> bytes:
    """OP_INVERT: flip every bit of the operand's raw stack bytes
    (length-preserving)."""
    return bytes((~x) & 0xFF for x in av)


def _script_number_shift_bytes(op: str, val: bytes, shift: int) -> bytes:
    """OP_LSHIFT/OP_RSHIFT on raw stack bytes as a big-endian bit string,
    preserving byte length (LSHIFT masks off overflow MSBs). ``shift`` is the
    numeric shift count -- read as a number on-chain, so only ``val``'s bytes are
    length-significant. Raises ValueError (execution abort) on a negative shift,
    like the opcodes."""
    if shift < 0:
        raise ValueError(
            'OP_LSHIFT: negative shift' if op == '<<' else 'OP_RSHIFT: negative shift'
        )
    n = int(shift)
    if len(val) == 0 or n == 0:
        return bytes(val)
    num = int.from_bytes(val, 'big')
    if op == '<<':
        num = (num << n) & ((1 << (len(val) * 8)) - 1)
    else:
        num >>= n
    return num.to_bytes(len(val), 'big')


# bigint -> bigint wrappers (minimal operands) -- used by the single-op truth-table
# tests. The interpreter uses the *_bytes helpers directly so it can thread
# non-minimal chained intermediates via the side map (see `_eval_value`).

def _script_number_bitwise(op: str, a: int, b: int) -> int:
    """OP_AND/OP_OR/OP_XOR on two script-number ints.

    Raises ValueError (execution abort) on a length mismatch, exactly like the
    on-chain opcodes.
    """
    result = _script_number_bitwise_bytes(op, _snum_encode(a), _snum_encode(b))
    return _bin2num_int(result.hex())


def _script_number_invert(a: int) -> int:
    """OP_INVERT: flip every bit of the operand's minimal script-number bytes."""
    return _bin2num_int(_script_number_invert_bytes(_snum_encode(a)).hex())


def _script_number_shift(op: str, a: int, shift: int) -> int:
    """OP_LSHIFT/OP_RSHIFT: shift the operand's bytes as a big-endian bit string,
    preserving byte length (LSHIFT masks off overflow MSBs).

    Raises ValueError (execution abort) on a negative shift, like the opcodes.
    """
    return _bin2num_int(
        _script_number_shift_bytes(op, _snum_encode(a), shift).hex()
    )


# ---------------------------------------------------------------------------
# Real ECDSA / preimage verification (used by execute_on_chain_authoritative)
# ---------------------------------------------------------------------------

def _to_byte_array(v: Any) -> Optional[bytes]:
    """Convert an interpreter value to a raw byte slice.

    Accepts hex strings (even-length, lowercase or uppercase), ``bytes``,
    ``bytearray``, and lists of byte-sized integers. Returns ``None`` on any
    malformed input — the caller treats ``None`` as a verification failure
    rather than a Python-level error.
    """
    if isinstance(v, str):
        if len(v) % 2 != 0:
            return None
        try:
            return bytes.fromhex(v)
        except ValueError:
            return None
    if isinstance(v, (bytes, bytearray)):
        return bytes(v)
    if isinstance(v, list):
        out = bytearray(len(v))
        for i, item in enumerate(v):
            if isinstance(item, bool) or not isinstance(item, int):
                return None
            if item < 0 or item > 255:
                return None
            out[i] = item
        return bytes(out)
    return None


def _normalize_pubkey_to_compressed(pk_bytes: bytes) -> Optional[bytes]:
    """Accept SEC1 33-byte compressed or 65-byte uncompressed pubkey.

    Returns a 33-byte compressed encoding (the form expected by
    :func:`runar.ecdsa.ecdsa_verify`'s ``_decompress_pubkey``). Returns
    ``None`` on any malformed input.
    """
    if len(pk_bytes) == 33 and pk_bytes[0] in (0x02, 0x03):
        return pk_bytes
    if len(pk_bytes) == 65 and pk_bytes[0] == 0x04:
        x = pk_bytes[1:33]
        y = pk_bytes[33:65]
        # y % 2 == 0 -> 0x02, else 0x03
        prefix = 0x02 if (y[-1] & 0x01) == 0 else 0x03
        return bytes([prefix]) + x
    return None


def _check_sig_encoding_error(sig_val: Any, pk_val: Any) -> Optional[str]:
    """N-197: why ``OP_CHECKSIG`` would ABORT the whole script on these
    operands, or ``None`` when it would run and push a boolean.

    Mirrors ``@bsv/sdk`` ``Spend``'s ``checkSignatureEncoding`` then
    ``checkPublicKeyEncoding`` (version-1 rules): a non-empty signature must be
    strict DER (BIP66) with a low S; the public key -- checked even when the
    signature is empty -- must be 33 bytes behind 0x02/0x03 or 65 bytes behind
    0x04 and decode to a curve point. An empty signature, or a well-formed one
    that does not verify, is not an encoding abort (``Spend`` has no NULLFAIL;
    it pushes false); the ``checkSig`` call site applies NULLFAIL after
    verification (N-198). A non-empty signature is in checksig format, DER
    followed by exactly one sighash-type byte, as ``Spend`` requires: bare DER
    with no sighash byte aborts (N-255). Operands that are not bytes at all
    are left to :func:`_verify_ecdsa`.
    """
    sig_bytes = _to_byte_array(sig_val)
    pk_bytes = _to_byte_array(pk_val)
    if sig_bytes is None or pk_bytes is None:
        return None
    from runar.ec import EC_N, EC_P
    from runar.ecdsa import _decompress_pubkey, _parse_der_signature
    if len(sig_bytes) > 0:
        if len(sig_bytes) < 2 or len(sig_bytes) != sig_bytes[1] + 3:
            return 'the signature is not strict DER'
        parsed = _parse_der_signature(sig_bytes)
        if parsed is None:
            return 'the signature is not strict DER'
        if not 1 <= parsed[1] <= EC_N >> 1:
            return 'the signature does not have a low S value'
    n = len(pk_bytes)
    prefix = pk_bytes[0] if n > 0 else None
    if not ((prefix in (0x02, 0x03) and n == 33) or (prefix == 0x04 and n == 65)):
        return 'the public key is not a 33-byte compressed or 65-byte uncompressed key'
    if n == 33:
        try:
            _decompress_pubkey(pk_bytes)
        except ValueError:
            return 'the public key is not a point on secp256k1'
    else:
        x = int.from_bytes(pk_bytes[1:33], 'big')
        y = int.from_bytes(pk_bytes[33:65], 'big')
        if x >= EC_P or y >= EC_P or (y * y - x * x * x - 7) % EC_P != 0:
            return 'the public key is not a point on secp256k1'
    return None


def _verify_ecdsa(sig_val: Any, pk_val: Any, sighash: bytes) -> bool:
    """Real ECDSA verify against a 32-byte sighash.

    Parses ``sig_val`` as DER (with optional trailing sighash byte stripped —
    Bitcoin convention) and ``pk_val`` as SEC1 secp256k1 (33-byte compressed
    or 65-byte uncompressed). The signature is verified directly against the
    raw 32-byte sighash (the on-chain ``OP_CHECKSIG`` semantic — the VM does
    NOT re-hash before verifying). Returns ``False`` on any parse error or
    signature mismatch. The ``checkSig`` call site first applies
    :func:`_check_sig_encoding_error` and aborts on a malformed encoding, as
    ``OP_CHECKSIG`` does (N-197); so does ``checkMultiSig``, per examined pair
    (N-259).
    """
    sig_bytes = _to_byte_array(sig_val)
    pk_bytes = _to_byte_array(pk_val)
    if sig_bytes is None or pk_bytes is None:
        return False
    pk_compressed = _normalize_pubkey_to_compressed(pk_bytes)
    if pk_compressed is None:
        return False
    try:
        # Lazy import: keeps the SDK's zero-required-deps stance for callers
        # who never invoke real-crypto mode.
        from runar.ecdsa import ecdsa_verify
        return ecdsa_verify(sig_bytes, pk_compressed, sighash)
    except Exception:
        return False


def _verify_multi_sig(sigs_val: Any, pks_val: Any, sighash: bytes) -> bool:
    """N-259: ``OP_CHECKMULTISIG`` as ``@bsv/sdk`` ``Spend`` runs it over the
    compiled layout ``0 <sig1..sigN> N <pk1..pkM> M``.

    The LAST signature is examined against the LAST key first and both lists
    are walked toward the first. Each examined pair passes the N-197 encoding
    gates first and a malformed one aborts (a pair never reached is never
    checked); a signature that verifies consumes its key, a key is consumed
    either way, and the check fails once fewer keys remain than signatures.
    N > M aborts, as in ``Spend``. NULLFAIL (BIP146, N-198): a failing check
    with ANY non-empty signature aborts on a node (``Spend`` has no NULLFAIL);
    only an all-empty one returns ``False``. ``ValueError`` is this module's
    opcode-abort signal (F-134).
    """
    if not isinstance(sigs_val, list) or not isinstance(pks_val, list):
        return False
    if len(sigs_val) > len(pks_val):
        raise ValueError(
            f'checkMultiSig: {len(sigs_val)} signatures for {len(pks_val)} public keys — '
            'OP_CHECKMULTISIG aborts the script when there are more signatures than keys'
        )
    isig = len(sigs_val) - 1
    ikey = len(pks_val) - 1
    success = True
    while success and isig >= 0:
        reason = _check_sig_encoding_error(sigs_val[isig], pks_val[ikey])
        if reason is not None:
            raise ValueError(
                f'checkMultiSig: {reason} — OP_CHECKMULTISIG aborts the script on a malformed '
                'signature or public key encoding, it does not push false'
            )
        if len(_to_byte_array(sigs_val[isig]) or b'') > 0 and _verify_ecdsa(
                sigs_val[isig], pks_val[ikey], sighash):
            isig -= 1
        ikey -= 1
        if isig > ikey:  # fewer keys left than signatures
            success = False
    if not success and any(len(_to_byte_array(s) or b'') > 0 for s in sigs_val):
        raise ValueError(
            'checkMultiSig: a signature is non-empty and the check fails (NULLFAIL) — '
            'OP_CHECKMULTISIG aborts the script under NULLFAIL (BIP146) rather than push '
            'false; a multisig that must fail takes empty signatures (EMPTY_SIG)'
        )
    return success


def _verify_preimage(preimage_val: Any, sighash: bytes) -> bool:
    """BIP-143 / OP_PUSH_TX semantic: ``hash256(preimage) == sighash``."""
    pre_bytes = _to_byte_array(preimage_val)
    if pre_bytes is None:
        return False
    digest = hashlib.sha256(hashlib.sha256(pre_bytes).digest()).digest()
    return digest == sighash
