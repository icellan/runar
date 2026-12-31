"""RunarContract — main contract runtime wrapper."""

from __future__ import annotations
import copy
import hashlib
import warnings
from typing import Sequence
from runar._ripemd160 import ripemd160_digest
from runar.ecdsa import is_checksig_format_or_empty
from runar.sdk.types import (
    RunarArtifact, Utxo, TransactionData, TxOutput,
    DeployOptions, CallOptions, OutputSpec, TerminalOutput, PreparedCall,
)
from runar.sdk.provider import Provider
from runar.sdk.signer import Signer
from runar.sdk.errors import assert_script_hex_under_limit, InvalidConstructorArgError, MalformedScriptError, WitnessValueMissingError
from .test_key_guard import assert_no_published_test_key
from .unsound_primitives import assert_unsound_primitives_acknowledged
from runar.sdk.input_limits import MAX_SCRIPT_BYTES
from runar.sdk.deployment import (
    build_deploy_transaction, select_utxos, build_p2pkh_script,
    change_address_mismatch_message, FUNDING_SIGNER_NEEDS_CHANGE_ADDRESS,
    _to_le32, _to_le64, _encode_varint, _reverse_hex,
)
from runar.sdk.calling import (
    build_call_transaction, call_tx_version, insert_unlocking_script, resolve_input_sequence,
    terminal_fee_bound, TERMINAL_FEE_FLOOR_SATS,
)
from runar.sdk.script_utils import is_deployed_from_artifact, is_hex_bytes, restore_constructor_args
from runar.sdk.state import (
    serialize_state, extract_state_from_script, find_last_op_return,
    encode_push_data, check_fixed_width_value, encode_change_pkh,
    _check_fixed_array_shape, _parse_fixed_array_dims, _flatten_nested, _regroup_nested,
)
from runar.sdk.oppushtx import compute_op_push_tx_preimage
from runar.sdk.anf_interpreter import compute_new_state, compute_new_state_and_data_outputs, _IntentCtx
from runar.sdk.ordinals import (
    Inscription, build_inscription_envelope, parse_inscription_envelope,
)


class _EmptySig:
    """Producer-side marker type (issue #106) for the deliberately-empty branch
    of an OR-CHECKSIG method — ``checkSig(sigA, pkA) || checkSig(sigB, pkB)``,
    where ``||`` lowers to the non-lazy ``OP_BOOLOR`` so BOTH ``OP_CHECKSIG``s
    run. Only the matching branch supplies a real signature; the failing branch
    MUST push an empty signature (OP_0) or BIP146 NULLFAIL rejects the spend.

    Pass :data:`EMPTY_SIG` as the call arg for the non-matching ``Sig`` slot: the
    SDK pushes OP_0 for it and never signs it, distinct from ``None`` (auto-sign)
    and an explicit hex-bytes value. ``call('execute', [None, EMPTY_SIG])`` signs
    only slot 0.
    """

    __slots__ = ()

    def __repr__(self) -> str:  # pragma: no cover - cosmetic
        return "EMPTY_SIG"


#: Singleton marker for the empty OR-CHECKSIG branch (issue #106).
EMPTY_SIG = _EmptySig()


def is_empty_sig(value: object) -> bool:
    """Type guard: is this call arg the :data:`EMPTY_SIG` marker (issue #106)?

    Uses ``isinstance`` so identity holds even if the module is imported twice.
    """
    return isinstance(value, _EmptySig)


def patch_code_part_len_slots(
    artifact: RunarArtifact,
    spliced: str,
    subs: Sequence[tuple[int, str]],
    code_part_len: int,
) -> str:
    """N-051 -- write the deployed code-part length into every
    ``code_part_len_slots`` field of a spliced code script.

    The compiler cannot know the deployed length of a code part that bakes a
    variable-width readonly constructor arg (a ByteString, a bigint), so the
    ``SIZE(_codePart)`` equality pin carries a 4-byte little-endian field the
    SDK fills in. The field is fixed-width, so writing it changes no length and
    no offset. A wrong or missing value is fail-safe on chain (honest spends
    fail OP_NUMEQUAL); it is never a lower bound.

    ``spliced`` is the template with every OP_0 placeholder substituted;
    ``subs`` are those substitutions as ``(template_byte_offset, encoded_hex)``
    (each replaced one placeholder byte with ``encoded_hex``);
    ``code_part_len`` is the deployed code-part length in bytes, including any
    inscription envelope (it is part of ``_codePart``).
    """
    slots = artifact.code_part_len_slots
    if not slots:
        return spliced
    if (
        isinstance(code_part_len, bool)
        or not isinstance(code_part_len, int)
        or code_part_len < 0
        or code_part_len > 0x7FFFFFFF
    ):
        raise ValueError(
            f'patch_code_part_len_slots: code part length {code_part_len} does '
            f'not fit the 4-byte pin field'
        )
    le = code_part_len.to_bytes(4, 'little').hex()
    out = spliced
    for slot in slots:
        off = slot.byte_offset
        # The template must carry `04 <4 bytes> OP_BIN2NUM OP_NUMEQUAL
        # OP_VERIFY` here; anything else means the descriptor does not
        # describe this script.
        if (
            off < 1
            or artifact.script[(off - 1) * 2:off * 2] != '04'
            or artifact.script[(off + 4) * 2:(off + 7) * 2] != '819c69'
        ):
            raise ValueError(
                f'patch_code_part_len_slots: {artifact.contract_name} '
                f'codePartLenSlots entry at byteOffset {off} does not point at '
                f'a verify_code_part_len length field (corrupted or mismatched '
                f'artifact)'
            )
        shift = 0
        for sub_offset, encoded in subs:
            if sub_offset < off:
                shift += len(encoded) // 2 - 1
        at = (off + shift) * 2
        out = out[:at] + le + out[at + 8:]
    return out


def decode_exact_code_part_len_pins(script_hex: str) -> list[int]:
    """Decode the value of every EQUALITY ``verify_code_part_len`` pin in a
    compiled script.

    The compiler emits the pin as a fixed-width, unambiguous nine-byte run::

        76 | 04 LL LL LL LL | 81 | 9c | 69
        OP_DUP  <len LE32>    OP_BIN2NUM  OP_NUMEQUAL  OP_VERIFY

    Only ``9c`` (OP_NUMEQUAL) is returned. Since N-051 the compiler never emits
    the ``a2`` (OP_GREATERTHANOREQUAL) lower-bound variant; an artifact from an
    older compiler that still carries one is not decoded here, because extra
    bytes satisfy it.

    The N-043 guard calls this on the BUILT code script, so a deploy-time pin
    (``code_part_len_slots``) is read with the value the SDK patched in.
    """
    values: list[int] = []
    for i in range(0, max(len(script_hex) - 17, 0), 2):
        seq = script_hex[i:i + 18]
        if not seq.startswith('7604'):
            continue
        if seq[12:14] != '81':
            continue
        if seq[14:16] != '9c':
            continue
        if seq[16:18] != '69':
            continue
        try:
            values.append(int.from_bytes(bytes.fromhex(seq[4:12]), 'little'))
        except ValueError:
            continue
    return values


def _is_likely_or_checksig(artifact) -> bool:
    """True for OR-CHECKSIG (OP_BOOLOR+OP_CHECKSIG), false for OP_CHECKMULTISIG."""
    asm = (getattr(artifact, 'asm', None) or '').upper()
    if 'OP_CHECKMULTISIG' in asm:
        return False
    if 'OP_BOOLOR' in asm and 'OP_CHECKSIG' in asm:
        return True
    # NEW-014: `||` no longer lowers to OP_BOOLOR — it lowers to real
    # OP_IF / OP_ELSE / OP_ENDIF control flow. The NULLFAIL hazard SURVIVES
    # that change: when the FIRST branch fails, its OP_CHECKSIG has already
    # run with a non-empty signature, which is exactly what BIP146 rejects.
    # Short-circuiting only removes the hazard when the first branch succeeds,
    # so this warning must still fire for the branch-shaped form.
    if 'OP_IF' in asm and 'OP_CHECKSIG' in asm:
        return True
    script = (getattr(artifact, 'script', None) or getattr(artifact, 'script_hex', None) or '').lower()
    if not asm and ('ae' in script or 'af' in script):
        return False
    return False


#: The well-known ByteString parameter the SDK fills in with the transaction's
#: concatenated outpoints (36 bytes per input) once the input list has
#: converged. It is the ONLY ByteString slot for which a ``None`` call arg is a
#: request rather than a mistake.
AUTO_PREVOUTS_PARAM_NAME = 'allPrevouts'


def is_intent_witness_param(name: str) -> bool:
    """Intent-intrinsic witness params the compiler auto-injects
    (``extractPrevOutputScript`` -> ``_prevOutScript_<i>``,
    ``requireOutputP2PKH`` -> ``_serialisedOutputs``). Their values come from
    ``set_prev_out_script`` / ``set_serialised_outputs``."""
    return name.startswith('_prevOutScript_') or name == '_serialisedOutputs'


def is_sdk_supplied_param(name: str, type_: str, is_stateful: bool) -> bool:
    """True when the SDK supplies this param itself, so it is never part of
    the caller's args: the intent witnesses always, plus the stateful
    continuation params (SigHashPreimage, ``_changePKH``, ``_changeAmount``,
    ``_newAmount``) on stateful contracts. Single source of truth for
    ``prepare_call``'s arity check and the typed-wrapper codegen."""
    if is_intent_witness_param(name):
        return True
    return is_stateful and (
        type_ == 'SigHashPreimage'
        or name in ('_changePKH', '_changeAmount', '_newAmount')
    )


def _is_auto_prevouts_param(param) -> bool:
    """Is a ``None`` arg for ``param`` the SDK's auto-compute sentinel?

    Mirrors the Zig SDK's name gate (``sdk_contract.zig``): ``None`` for any
    other ByteString param is a caller error, not a stub request.
    """
    return param.name == AUTO_PREVOUTS_PARAM_NAME


def _nil_non_sig_arg_error(where: str, param, index: int) -> ValueError:
    """Build the build-time error for a ``None`` arg with no auto-resolution rule.

    Silently substituting the allPrevouts stub here produces a transaction that
    broadcasts and then fails at script execution with an opaque error; failing
    at build time names the offending parameter instead.
    """
    return ValueError(
        f'{where}: None arg for {param.type} param {param.name!r} (index {index}): '
        'None is only auto-resolved for Sig (auto-signed), PubKey (taken from the '
        'signer), SigHashPreimage, and the '
        f'{AUTO_PREVOUTS_PARAM_NAME!r} outpoint slot. Pass an explicit value '
        "(hex string, or '' for an empty ByteString)"
    )


def _method_may_execute_code_separator(script_hex: str, num_public: int, method_index: int) -> bool:
    """F-0083/F1: may public method ``method_index`` execute an
    OP_CODESEPARATOR of ``script_hex``? False only when every separator
    provably sits inside ANOTHER public method's dispatch branch
    (``OP_DUP <k> OP_NUMEQUAL OP_IF OP_DROP .. OP_ELSE`` for k < n-1,
    ``<n-1> OP_NUMEQUALVERIFY .. OP_ENDIF`` for the last). Separators outside
    every branch (e.g. a prologue), a single-method script, a malformed push
    or an unrecognised dispatch shape all answer True, so the caller fails
    closed."""
    try:
        b = bytes.fromhex(script_hex)
    except ValueError:
        return True
    ops: list[tuple[int, int, int]] = []
    i = 0
    while i < len(b):
        o, hdr, n = b[i], 1, 0
        if 0x01 <= o <= 0x4B:
            n = o
        elif o == 0x4C and i + 1 < len(b):
            hdr, n = 2, b[i + 1]
        elif o == 0x4D and i + 2 < len(b):
            hdr, n = 3, int.from_bytes(b[i + 1:i + 3], "little")
        elif o == 0x4E and i + 4 < len(b):
            hdr, n = 5, int.from_bytes(b[i + 1:i + 5], "little")
        elif o in (0x4C, 0x4D, 0x4E, 0x65, 0x66):  # truncated push / OP_VERIF / OP_VERNOTIF
            return True
        e = i + hdr + n
        if e > len(b):
            return True
        ops.append((o, i, e))
        i = e
    seps = [j for j, op in enumerate(ops) if op[0] == 0xAB]
    if not seps:
        return False
    if num_public <= 1:
        return True

    def eq(j: int, h: str) -> bool:
        return j < len(ops) and b[ops[j][1]:ops[j][2]].hex() == h

    def body_end(start: int) -> int:
        depth = 0
        for j in range(start, len(ops)):
            o = ops[j][0]
            if o in (0x63, 0x64):
                depth += 1
            elif o == 0x68:
                if depth == 0:
                    return j
                depth -= 1
            elif o == 0x67 and depth == 0:
                return j
        return -1

    others: list[tuple[int, int]] = []
    p = 0
    while p < len(ops) and ops[p][0] in (0x61, 0xAB):  # OP_NOP / OP_CODESEPARATOR prologue
        p += 1
    for k in range(num_public - 1):
        if not (eq(p, "76") and eq(p + 1, _encode_script_number(k)) and eq(p + 2, "9c")
                and eq(p + 3, "63") and eq(p + 4, "75")):
            return True
        end = body_end(p + 5)
        if end < 0 or ops[end][0] != 0x67:
            return True
        if k != method_index:
            others.append((p + 5, end))
        p = end + 1
    if not (eq(p, _encode_script_number(num_public - 1)) and eq(p + 1, "9d")):
        return True
    end = body_end(p + 2)
    if end < 0 or ops[end][0] != 0x68:
        return True
    if num_public - 1 != method_index:
        others.append((p + 2, end))
    return any(not any(a <= j < z for a, z in others) for j in seps)


def _no_covenant_user_sig_digest(
    artifact: RunarArtifact, method_name: str,
    tx_hex: str, utxo: Utxo, code_sep_idx: int, parent_stateful: bool,
) -> str:
    """F-0083: a stateless Sig method with no checkPreimage has no covenant
    preimage, but its user Sigs still need a digest to sign: BIP-143
    ALL|FORKID of input 0 over the subscript ``call()`` signs with (full
    locking script unless the contract is ``parent_stateful``).

    The ``parent_stateful`` arm is not reached by any test: a stateful method
    always carries a covenant preimage, so it never gets here.

    F-0083/F1: if THIS method may execute an OP_CODESEPARATOR, its Sig needs a
    post-separator subscript the SDK cannot determine without a covenant
    preimage — fail closed with no digest."""
    if not parent_stateful:
        public = [m.name for m in artifact.abi.methods if m.is_public]
        if (method_name not in public
                or _method_may_execute_code_separator(utxo.script, len(public), public.index(method_name))):
            return ""
    return _user_sig_digest_at(tx_hex, utxo, code_sep_idx if parent_stateful else -1)


def _user_sig_digest_at(tx_hex: str, utxo: Utxo, sep_idx: int) -> str:
    """The ALL|FORKID digest of input 0 over the script part after the separator
    at ``sep_idx`` (-1 = the whole script)."""
    return _compute_bip143_sighash(compute_op_push_tx_preimage(
        tx_hex, 0, utxo.script, utxo.satoshis, sep_idx, 0x41,
    ))


def _sig_separator(recorded: int | None, code_sep_idx: int, parent_stateful: bool) -> int:
    """The separator ``call()`` trims the signed script at: the recorded one,
    else the rule from before ``script_code_params``."""
    if recorded is not None:
        return recorded
    return code_sep_idx if parent_stateful else -1


def _compute_bip143_sighash(preimage_hex: str) -> str:
    """Compute the BIP-143 sighash digest -- ``hash256(preimage)``, i.e.
    ``sha256(sha256(preimage))`` -- that is ACTUALLY ECDSA-signed by
    ``OP_CHECKSIG`` on-chain. Returns ``''`` for an empty preimage.

    Deep-review finding C19: ``PreparedCall.sighash`` previously stored only
    ``sha256(preimage)`` (a SINGLE hash). The default ``call()`` path never
    reads that field -- it re-derives the digest inside ``LocalSigner.sign``
    (``_bip143_sighash`` -> ``_sha256d`` -> ``ecdsa_sign``) -- so the bug stayed
    invisible there. But the documented multi-signer path hands
    ``PreparedCall.sighash`` to an EXTERNAL signer (a BRC-100-style
    ``WalletSigner.sign_hash(digest)`` wallet / hardware device) that
    ECDSA-signs those 32 bytes DIRECTLY with no further hashing. Handed the
    single-hashed value, such a signer signs the wrong message and the node's
    real ``OP_CHECKSIG`` rejects the spend. Mirrors ``computeBip143Sighash`` in
    ``packages/runar-sdk/src/contract.ts``.
    """
    if not preimage_hex:
        return ''
    preimage_bytes = bytes.fromhex(preimage_hex)
    return hashlib.sha256(hashlib.sha256(preimage_bytes).digest()).hexdigest()


# D25 hidden state field (mirrors the compiler's TWIN_BINDING_FIELD).
_TWIN_BINDING_FIELD = '_spentOutpointHash'


def _state_field_seed_index(field, arg_count: int):
    """F-0182: where a scalar state field's deploy-time value comes from.

    Returns ``(-1, None)`` for its initial_value, ``(i, None)`` for
    constructor argument ``i``, or ``(0, problem)`` when the field carries
    both, neither, or a ctorParamIndex that is not an argument position.
    """
    has_init = field.initial_value is not None
    cpi = getattr(field, 'ctor_param_index', None)
    if has_init and cpi is not None:
        return 0, 'carries both initialValue and ctorParamIndex; the artifact is malformed'
    if has_init:
        return -1, None
    if cpi is None:
        return 0, (
            'has neither initialValue nor ctorParamIndex, so the constructor argument '
            'that seeds it is unknown (artifact predates ctorParamIndex: recompile the contract)'
        )
    # bool is an int subclass in Python; a JSON true/false is not an index.
    if type(cpi) is not int or cpi < 0 or cpi >= arg_count:
        return 0, (
            f'has ctorParamIndex {cpi!r}, which is not a constructor argument '
            f'position (0..{arg_count - 1})'
        )
    return cpi, None


class RunarContract:
    """Runtime wrapper for a compiled Runar contract.

    Handles deployment, method invocation, state tracking, and script construction.
    """

    def __init__(self, artifact: RunarArtifact, constructor_args: list, *, _restoring: bool = False):
        expected = len(artifact.abi.constructor_params)
        if len(constructor_args) != expected:
            raise ValueError(
                f"RunarContract: expected {expected} constructor args for "
                f"{artifact.contract_name}, got {len(constructor_args)}"
            )

        if not _restoring:
            constructor_args = _check_byte_string_ctor_args(artifact, constructor_args)
            # F-0162: numeric / boolean params take native values; None is refused for every type.
            for param, arg in zip(artifact.abi.constructor_params, constructor_args):
                problem = _typed_arg_problem(param.type, arg, True)
                if problem is not None:
                    raise InvalidConstructorArgError(
                        f"RunarContract: constructor arg '{param.name}' ({param.type}) "
                        f"of {artifact.contract_name} {problem}"
                    )
            _check_pq_pubkey_ctor_args(artifact, constructor_args)

        self.artifact = artifact
        self._constructor_args = list(constructor_args)
        self._state: dict = {}
        self._code_script = ''
        self._inscription: Inscription | None = None
        self._current_utxo: Utxo | None = None
        self._provider: Provider | None = None
        self._signer: Signer | None = None
        # Witness values for intent-covenant intrinsic auto-injected params.
        # `_prevOutScript_<i>` values are stored per-input-index in
        # `_prev_out_scripts`; `_serialisedOutputs` is stored in
        # `_serialised_outputs`. Both are lowercase hex strings (normalized
        # in the setters). Read by the call-builder when assembling the
        # unlocking script for methods that use extractPrevOutputScript /
        # requireOutputP2PKH.
        self._prev_out_scripts: dict[int, str] = {}
        self._serialised_outputs: str | None = None

        # Initialize state from constructor args for stateful contracts.
        # F-0182: a field with initial_value takes its compile-time default;
        # any other field is seeded from constructor_args[ctor_param_index],
        # the compiler-declared argument position. Neither ``index`` (a
        # declaration position that counts initialized properties) nor a name
        # match (the constructor parameter may be named differently, or cross
        # another property) identifies the argument, so a field carrying
        # neither is refused rather than guessed. A restore (from_utxo /
        # from_txid) replaces the whole state with what it decodes from the
        # chain, so it seeds what it can and refuses nothing.
        if artifact.state_fields:
            for field in artifact.state_fields:
                # "Both" is checked before the FixedArray branch so the rule
                # is the same for every field shape (and in every tier).
                if field.initial_value is not None and getattr(field, 'ctor_param_index', None) is not None:
                    if not _restoring:
                        raise ValueError(
                            f"RunarContract: state field '{field.name}' of "
                            f"{artifact.contract_name} carries both initialValue and "
                            f"ctorParamIndex; the artifact is malformed"
                        )
                    continue
                fa = getattr(field, 'fixed_array', None)
                if fa:
                    if field.initial_value is not None:
                        # Revive BigInt strings ("0n") that occur when artifacts
                        # are loaded via plain JSON import (without a reviver).
                        leaf_type = _unwrap_fixed_array_leaf_type(field.type)
                        self._state[field.name] = _deep_revive(
                            field.initial_value, leaf_type,
                        )
                    elif not _restoring:
                        # A constructor parameter can never be a FixedArray,
                        # so no constructor argument can seed one.
                        raise ValueError(
                            f"RunarContract: FixedArray state field '{field.name}' of "
                            f"{artifact.contract_name} has no array initialValue; a "
                            f"constructor parameter cannot be a FixedArray, so no "
                            f"constructor argument can seed it"
                        )
                    continue
                arg_idx, problem = _state_field_seed_index(field, len(constructor_args))
                if problem is not None:
                    if not _restoring:
                        raise ValueError(
                            f"RunarContract: state field '{field.name}' of "
                            f"{artifact.contract_name} {problem}"
                        )
                elif arg_idx < 0:
                    self._state[field.name] = _revive_json_value(
                        field.initial_value, field.type,
                    )
                else:
                    self._state[field.name] = constructor_args[arg_idx]

    def get_utxo(self):
        """Returns the current UTXO tracked by this contract, if any."""
        return self._current_utxo

    def connect(self, provider: Provider, signer: Signer) -> None:
        """Store provider and signer for later use."""
        self._provider = provider
        self._signer = signer

    # ------------------------------------------------------------------
    # Intent-intrinsic witness values
    # ------------------------------------------------------------------

    def set_prev_out_script(self, input_index: int, value) -> None:
        """Supply the prev-output locking-script witness for input ``input_index``.

        Required for methods that call ``extractPrevOutputScript(input_index)``,
        which the compiler lowers into an auto-injected
        ``_prevOutScript_<input_index>`` ABI param.

        Args:
            input_index: literal input index passed to extractPrevOutputScript.
            value:       hex string (with or without 0x prefix) or raw bytes.
        """
        self._prev_out_scripts[input_index] = _normalize_witness_bytes(value)

    def set_serialised_outputs(self, value) -> None:
        """Supply the serialised-outputs witness for the current call.

        Required for methods that call ``requireOutputP2PKH(...)``, which the
        compiler lowers into an auto-injected ``_serialisedOutputs`` ABI param.

        Args:
            value: hex string (with or without 0x prefix) or raw bytes.
        """
        self._serialised_outputs = _normalize_witness_bytes(value)

    def _build_intent_witness_hex(self, method) -> str:
        """Build the trailing witness-hex for the auto-injected intent-intrinsic
        params of ``method``, in ABI order (``_prevOutScript_*`` first, then
        ``_serialisedOutputs``). Each value is pushed via PUSHDATA so the
        on-chain method body's ``load_param`` lifts the exact bytes the caller
        set.

        Raises:
            WitnessValueMissingError: any auto-injected param the caller hasn't
                supplied via :meth:`set_prev_out_script` /
                :meth:`set_serialised_outputs`.
        """
        out = ''
        for p in method.params:
            if p.name.startswith('_prevOutScript_'):
                idx_str = p.name[len('_prevOutScript_'):]
                try:
                    idx = int(idx_str)
                except ValueError as exc:
                    raise ValueError(
                        f"malformed auto-injected param name '{p.name}'"
                    ) from exc
                val = self._prev_out_scripts.get(idx)
                if val is None:
                    raise WitnessValueMissingError(
                        param_name=p.name,
                        method_name=method.name,
                        contract_name=self.artifact.contract_name,
                    )
                out += encode_push_data(val)
            elif p.name == '_serialisedOutputs':
                if self._serialised_outputs is None:
                    raise WitnessValueMissingError(
                        param_name=p.name,
                        method_name=method.name,
                        contract_name=self.artifact.contract_name,
                    )
                out += encode_push_data(self._serialised_outputs)
        return out

    def deploy(
        self,
        provider: Provider | None = None,
        signer: Signer | None = None,
        options: DeployOptions | None = None,
    ) -> tuple[str, TransactionData]:
        """Deploy the contract. Returns (txid, transaction)."""
        provider = provider or self._provider
        signer = signer or self._signer
        if provider is None or signer is None:
            raise RuntimeError(
                "RunarContract.deploy: no provider/signer. Call connect() or pass them."
            )

        opts = options or DeployOptions()
        # F-0072: the coins that pay are the funding signer's, so look them up at
        # its address and never guess who gets the change.
        if opts.funding_signer and not opts.change_address:
            raise ValueError(f"RunarContract.deploy: {FUNDING_SIGNER_NEEDS_CHANGE_ADDRESS}")
        funding_signer = opts.funding_signer or signer
        address = funding_signer.get_address()
        change_address = opts.change_address or address
        assert_no_published_test_key(
            provider.get_network(), address, change_address, f"{self.artifact.contract_name}.deploy",
        )
        locking_script = self.get_locking_script()

        # DoS-bound: reject pathological scripts BEFORE any signing / broadcast.
        assert_script_hex_under_limit(
            locking_script, MAX_SCRIPT_BYTES,
            f"{self.artifact.contract_name}.deploy",
        )

        # R-062: and refuse to fund a script reaching a builtin the compiler
        # does not claim is sound unless the caller says so here, in the same
        # breath as the money.
        assert_unsound_primitives_acknowledged(
            self.artifact, opts.acknowledge_unsound,
            f"{self.artifact.contract_name}.deploy",
        )

        fee_rate = provider.get_fee_rate()
        all_utxos = provider.get_utxos(address)
        if not all_utxos:
            raise RuntimeError(f"RunarContract.deploy: no UTXOs found for {address}")

        utxos = select_utxos(all_utxos, opts.satoshis, len(locking_script) // 2, fee_rate)
        change_script = build_p2pkh_script(change_address)

        tx_hex, input_count = build_deploy_transaction(
            locking_script, utxos, opts.satoshis, change_address, change_script, fee_rate,
        )

        # Sign all inputs. Funding inputs are signed by funding_signer when set
        # (issue #134): the deploy signer may not own the funding coins.
        # Defaults to the connected signer (zero behaviour change).
        signed_tx = tx_hex
        pub_key = funding_signer.get_public_key()
        for i in range(input_count):
            utxo = utxos[i]
            sig = funding_signer.sign(signed_tx, i, utxo.script, utxo.satoshis)
            unlock_script = encode_push_data(sig) + encode_push_data(pub_key)
            signed_tx = insert_unlocking_script(signed_tx, i, unlock_script)

        txid = provider.broadcast(signed_tx)

        self._current_utxo = Utxo(
            txid=txid, output_index=0, satoshis=opts.satoshis, script=locking_script,
        )

        try:
            tx = provider.get_transaction(txid)
        except Exception:
            tx = TransactionData(
                txid=txid, version=1,
                outputs=[TxOutput(satoshis=opts.satoshis, script=locking_script)],
                raw=signed_tx,
            )

        return txid, tx

    def deploy_with_wallet(
        self,
        satoshis: int = 1,
        description: str = '',
        acknowledge_unsound: Sequence[str] = (),
    ) -> tuple[str, int]:
        """Deploy the contract using a BRC-100 wallet.

        The wallet owns the coins and creates the transaction itself via
        ``create_action()``.  Requires the contract to be connected to a
        :class:`WalletProvider` (via ``connect()``).

        Args:
            satoshis: Satoshis to lock in the contract output (default: 1).
            description: Human-readable description for the wallet action.
            acknowledge_unsound: Builtins the caller accepts despite the
                compiler not claiming they are sound (R-062). Required —
                naming each one — when the artifact declares
                ``unsound_primitives``; ignored otherwise. Same mechanism and
                same error as ``DeployOptions.acknowledge_unsound`` on
                ``deploy()``.

        Returns:
            (txid, output_index) tuple.
        """
        from runar.sdk.wallet import WalletProvider

        if not isinstance(self._provider, WalletProvider):
            raise RuntimeError(
                'deploy_with_wallet requires a connected WalletProvider. '
                'Call connect(wallet_provider, signer) first.'
            )

        wallet_provider: WalletProvider = self._provider
        wallet = wallet_provider.wallet
        basket = wallet_provider.basket

        locking_script = self.get_locking_script()
        desc = description or 'Runar contract deployment'

        # DoS-bound: reject pathological scripts BEFORE involving the wallet.
        assert_script_hex_under_limit(
            locking_script, MAX_SCRIPT_BYTES,
            f"{self.artifact.contract_name}.deploy_with_wallet",
        )

        # R-062: the wallet is a SECOND funding path, and it must make the same
        # decision ``deploy()`` makes. Before ``create_action``, so no wallet is
        # ever asked for the coins.
        assert_unsound_primitives_acknowledged(
            self.artifact, acknowledge_unsound,
            f"{self.artifact.contract_name}.deploy_with_wallet",
        )

        result = wallet.create_action(
            description=desc,
            outputs=[{
                'locking_script': locking_script,
                'satoshis': satoshis,
                'description': f'Deploy {self.artifact.contract_name}',
                'basket': basket,
            }],
        )

        txid = result.get('txid', '')
        output_index = 0

        # If the wallet returned a raw tx, try to find the exact output index
        raw_tx = result.get('raw_tx', '')
        actual_satoshis = satoshis
        if raw_tx:
            # N-241: this used to swallow a raw_tx parse failure (routing it
            # through a bare `except Exception: pass`, the same shape N-168
            # fixed for TS's deployWithWallet BEEF parse). deploy_with_wallet's
            # whole job is to hand back a real (txid, output_index) for a
            # contract UTXO that exists on chain; it must not report success
            # — with output_index silently defaulted to 0 — when the wallet
            # handed back a raw_tx it could not parse. The caller would
            # otherwise track the wrong vout, or one that doesn't exist.
            from runar.sdk.wallet import _parse_raw_tx_to_data
            try:
                tx_data = _parse_raw_tx_to_data(txid, raw_tx)
            except Exception as e:
                raise RuntimeError(
                    f"{self.artifact.contract_name}.deploy_with_wallet: deploy tx "
                    f"raw_tx returned by the wallet did not parse: {e}"
                ) from e

            for i, out in enumerate(tx_data.outputs):
                if out.script == locking_script:
                    output_index = i
                    actual_satoshis = out.satoshis
                    break
            # Cache for future EF lookups
            if txid:
                wallet_provider.cache_tx(txid, raw_tx)

        # Track the deployed UTXO
        self._current_utxo = Utxo(
            txid=txid,
            output_index=output_index,
            satoshis=actual_satoshis,
            script=locking_script,
        )

        return txid, output_index

    def call(
        self,
        method_name: str,
        args: list | None = None,
        provider: Provider | None = None,
        signer: Signer | None = None,
        options: CallOptions | None = None,
    ) -> tuple[str, TransactionData]:
        """Invoke a public method (spend the UTXO). Returns (txid, transaction)."""
        provider = provider or self._provider
        signer = signer or self._signer
        if provider is None or signer is None:
            raise RuntimeError(
                "RunarContract.call: no provider/signer. Call connect() or pass them."
            )

        prepared = self.prepare_call(method_name, args, provider, signer, options)
        signatures: dict[int, str] = {}
        for idx in prepared.sig_indices:
            # Stateful contracts: checkPreimage is auto-injected at method entry,
            # so the user checkSig executes AFTER the OP_CODESEPARATOR — the
            # sighash must be computed over the subscript trimmed at that
            # separator. Issue #42: the trim must land at the *real* on-chain
            # codesep byte position, which _get_code_sep_index now recovers via
            # _find_codesep_offsets.
            # Stateless contracts: the user controls statement order and may
            # place checkSig BEFORE the codesep (e.g. CovenantVault) — those must
            # use the FULL script, so the trim stays gated on the parent class.
            # A stateful contract with ZERO mutable fields (empty state_fields)
            # still injects checkPreimage at entry, so the trim is gated on
            # parent_stateful (artifact parent_class), NOT is_stateful (issue #44).
            # F-0204: that is the rule for an artifact without
            # script_code_params; with the field, each Sig gets the part the
            # compiler recorded for it.
            signatures[idx] = signer.sign(
                prepared.tx_hex, 0,
                self._sig_subscript(
                    prepared.contract_utxo.script, self._find_method_index(method_name), idx, prepared.sig_sep_idx,
                ),
                prepared.contract_utxo.satoshis,
            )
        # Not finalize_call: that one checks signatures made outside the SDK, and
        # MockSigner returns a placeholder.
        return self._finalize_call_and_commit(prepared, signatures, provider)

    # -------------------------------------------------------------------
    # prepare_call / finalize_call -- multi-signer support
    # -------------------------------------------------------------------

    def prepare_call(
        self,
        method_name: str,
        args: list | None = None,
        provider: Provider | None = None,
        signer: Signer | None = None,
        options: CallOptions | None = None,
    ) -> PreparedCall:
        """Build the transaction for a method call without signing the primary
        contract input's Sig params.  Returns a PreparedCall containing the
        BIP-143 sighash that external signers need, plus opaque internals for
        finalize_call().

        P2PKH funding inputs and additional contract inputs ARE signed with
        the connected signer.  Only the primary contract input's Sig params
        are left as 72-byte placeholders.

        prepare_call does not change the tracked state or UTXO, on success or
        on error: the post-call state rides in ``PreparedCall.state_after`` and
        finalize_call commits it only after a successful broadcast. An
        abandoned PreparedCall needs no cleanup.
        """
        # D12 SDK-F1/F2: prepare_call never leaves the tracked state or UTXO
        # changed -- on success OR on any error. The post-call state travels in
        # the PreparedCall (``state_after``) and finalize_call commits it only
        # after a successful broadcast. An abandoned or superseded PreparedCall
        # therefore needs no cleanup.
        state_snapshot = copy.deepcopy(self._state)
        utxo_snapshot = self._current_utxo
        try:
            return self._prepare_call_impl(method_name, args, provider, signer, options)
        finally:
            self._state = state_snapshot
            self._current_utxo = utxo_snapshot

    def _prepare_call_impl(
        self,
        method_name: str,
        args: list | None,
        provider: Provider | None,
        signer: Signer | None,
        options: CallOptions | None,
    ) -> PreparedCall:
        provider = provider or self._provider
        signer = signer or self._signer
        if provider is None or signer is None:
            raise RuntimeError(
                "RunarContract.prepare_call: no provider/signer. Call connect() or pass them."
            )

        # The state this call starts from (prepare_call restores it on exit).
        state_before = dict(self._state)

        # Funding (and terminal fee) inputs are signed by funding_signer when
        # set (issue #134). The method's own Sig args stay with the connected
        # signer. Defaults to the connected signer (zero behaviour change).
        funding_signer = (options.funding_signer if options and options.funding_signer else signer)

        args = args or []
        method = self._find_method(method_name)
        if method is None:
            raise ValueError(
                f"RunarContract.prepare_call: method '{method_name}' not found in {self.artifact.contract_name}"
            )

        is_stateful = bool(self.artifact.state_fields)
        # parent_stateful gates ONLY the issue-#42/#44 terminal sighash subscript
        # trim. A StatefulSmartContract with zero mutable fields has empty
        # state_fields yet still injects checkPreimage at entry, so its user
        # checkSig runs after the OP_CODESEPARATOR. parent_class is the
        # authoritative signal; fall back to is_stateful for older artifacts.
        parent_stateful = (
            self.artifact.parent_class == 'StatefulSmartContract'
            if self.artifact.parent_class
            else is_stateful
        )

        # For stateful contracts, the compiler injects implicit params into every
        # public method's ABI (SigHashPreimage, and for state-mutating methods:
        # _changePKH and _changeAmount). The SDK auto-computes these.
        # Filter them out so users only pass their own args.
        method_needs_change = any(p.name == '_changePKH' for p in method.params)
        method_needs_new_amount = any(p.name == '_newAmount' for p in method.params)
        # N-038: a SIGHASH_SINGLE stateful method continues the contract but
        # takes no _changePKH (BIP-143 SINGLE does not commit the change
        # output), so "has a continuation" is read from the ABI's sighash base
        # + isTerminal, not from the change param alone.
        method_has_continuation = method_needs_change or (
            ((method.sig_hash_type if method.sig_hash_type is not None else 0x41) & 0x1F) == 0x03
            and method.is_terminal is not True
        )
        # Whether the unlocking script is prefixed with _codePart. New artifacts
        # carry the authoritative uses_code_part flag (true for continuation
        # builders AND terminal var-length-state readers — issue #100). Older
        # artifacts lack it; fall back to the legacy rule.
        method_uses_code_part = (
            method.uses_code_part if method.uses_code_part is not None
            else method_needs_change
        )
        # Drop auto-injected continuation params AND intent-intrinsic witness
        # params (`_prevOutScript_<i>`, `_serialisedOutputs`) from the
        # user-facing arg count check. Witness values come from
        # set_prev_out_script / set_serialised_outputs, not from the args list.
        # Shared with the typed-wrapper codegen (F-245).
        user_params = [
            p for p in method.params
            if not is_sdk_supplied_param(p.name, p.type, is_stateful)
        ]

        if len(user_params) != len(args):
            raise ValueError(
                f"RunarContract.prepare_call: method '{method_name}' expects {len(user_params)} args, got {len(args)}"
            )
        if self._current_utxo is None:
            raise RuntimeError(
                "RunarContract.prepare_call: contract is not deployed. Call deploy() or from_txid() first."
            )

        # DoS-bound: reject pathological scripts BEFORE any signing / broadcast.
        assert_script_hex_under_limit(
            self._current_utxo.script, MAX_SCRIPT_BYTES,
            f"{self.artifact.contract_name}.call({method_name})",
        )

        contract_utxo = Utxo(
            txid=self._current_utxo.txid,
            output_index=self._current_utxo.output_index,
            satoshis=self._current_utxo.satoshis,
            script=self._current_utxo.script,
        )
        opts = options or CallOptions()
        # F-0072: the coins that pay are the funding signer's, so look them up at
        # its address and never guess who gets the change. A call with
        # terminal_outputs looks up no coins and has no change output.
        if opts.funding_signer and not opts.change_address and not opts.terminal_outputs:
            raise ValueError(f"RunarContract.prepare_call: {FUNDING_SIGNER_NEEDS_CHANGE_ADDRESS}")
        address = funding_signer.get_address()

        # F-1345: a terminal stateful method has no continuation output. Without
        # terminal_outputs the contract value goes back to the caller as change;
        # re-creating the contract here would report e.g. a burn that never
        # happened. Options that describe a continuation are refused. An artifact
        # without the flag keeps the continuation: absent also means "not terminal".
        is_terminal_method = is_stateful and method.is_terminal is True
        if is_terminal_method:
            unusable = [f'CallOptions.{name}' for name in ('outputs', 'new_state', 'satoshis') if getattr(opts, name)]
            if unusable:
                raise ValueError(
                    f"RunarContract.prepare_call: method '{method_name}' is terminal and has no "
                    f"continuation output, so {', '.join(unusable)} cannot be used. Pass "
                    f"terminal_outputs to choose the outputs, or omit it to return the contract "
                    f"value as change."
                )

        change_address = opts.change_address or address

        # Detect Sig/PubKey/SigHashPreimage/ByteString params that need auto-compute (user passed None)
        resolved_args = list(args)
        sig_indices: list[int] = []
        prevouts_indices: list[int] = []
        preimage_index = -1
        # Estimate input count for ByteString placeholder sizing
        estimated_inputs = 1 + (len(opts.additional_contract_inputs) if opts.additional_contract_inputs else 0) + 1
        for i, param in enumerate(user_params):
            if param.type == 'Sig' and args[i] is None:
                sig_indices.append(i)
                # 72-byte placeholder
                resolved_args[i] = '00' * 72
            elif param.type == 'PubKey' and args[i] is None:
                resolved_args[i] = signer.get_public_key()
            elif param.type == 'SigHashPreimage' and args[i] is None:
                preimage_index = i
                # Placeholder preimage (will be replaced after tx construction)
                resolved_args[i] = '00' * 181
            elif param.type == 'ByteString' and args[i] is None:
                if not _is_auto_prevouts_param(param):
                    raise _nil_non_sig_arg_error('RunarContract.prepare_call', param, i)
                prevouts_indices.append(i)
                # Placeholder: 36 bytes per estimated input
                resolved_args[i] = '00' * (36 * estimated_inputs)
            # EMPTY_SIG (issue #106) is intentionally NOT handled here: it is not
            # None, so it is never added to `sig_indices` and never signed. It
            # stays in `resolved_args` and `_encode_arg` emits OP_0 for it.

        # F-0162: numeric / boolean args take native values, and no None
        # survives auto-resolution (it would be encoded as the text "None").
        for i, param in enumerate(user_params):
            problem = _typed_arg_problem(param.type, resolved_args[i], True)
            if problem is not None:
                raise ValueError(
                    f"RunarContract.prepare_call: method '{method_name}' arg "
                    f"'{param.name}' ({param.type}) {problem}"
                )

        # N-045 (defence in depth): a fixed-width method arg must have its
        # declared width — a covenant may copy it straight into its state.
        for i, param in enumerate(user_params):
            check_fixed_width_value(
                resolved_args[i], param.type,
                f"RunarContract.prepare_call: method '{method_name}' arg '{param.name}' (index {i})",
            )

        # Soft heuristic (issue #106): warn only for likely OR-CHECKSIG
        # (OP_BOOLOR + OP_CHECKSIG), not genuine multi-sig (OP_CHECKMULTISIG).
        if len(sig_indices) >= 2 and _is_likely_or_checksig(self.artifact):
            warnings.warn(
                f"runar-sdk: {self.artifact.contract_name}.call('{method_name}') "
                f"has {len(sig_indices)} auto-signed Sig slots. If this is an "
                f"OR-CHECKSIG method, pass EMPTY_SIG for the non-matching "
                f"branch(es) to satisfy BIP146 NULLFAIL (issue #106).",
                stacklevel=2,
            )

        # If any param uses SigHashPreimage, or this is stateful,
        # the compiler injects an implicit _opPushTxSig.
        needs_op_push_tx = preimage_index >= 0 or is_stateful

        # Compute method selector (needed for both terminal and non-terminal)
        method_selector_hex = ''
        if is_stateful:
            public_methods = self._get_public_methods()
            if len(public_methods) > 1:
                for mi, m in enumerate(public_methods):
                    if m.name == method_name:
                        method_selector_hex = _encode_script_number(mi)
                        break

        # F-0204: refuse a method no single digest covers before building anything.
        method_index = self._find_method_index(method_name)
        if sig_indices:
            self._recorded_separator(method_index, 'Sig', sig_indices)

        # Compute code separator index for this method. A preimage the caller
        # supplied needs no lookup. A contract with state fields takes none from
        # the caller: the SDK supplies them all.
        preimage_slots = None if is_stateful else [
            i for i, p in enumerate(user_params) if p.type == 'SigHashPreimage' and args[i] is None
        ]
        code_sep_idx = self._get_code_sep_index(method_index, preimage_slots)
        recorded_sig_sep = self._recorded_sig_separator(method_index, sig_indices)
        # The part an extra contract input's Sigs cover.
        extra_sig_sep_idx = code_sep_idx if recorded_sig_sep is None else recorded_sig_sep

        # Issue #123: build every preimage for this call under the method's
        # declared @sighash mode (default 0x41). A method with no directive
        # carries no sigHashType → falls back to 0x41 (unchanged behaviour).
        method_sig_hash_type = self._method_sig_hash_type(method_name)

        # Compute change PKH for stateful methods that need it
        change_pkh_hex = ''
        if (is_stateful and method_needs_change
                and opts.funding_signer and opts.change_address and not opts.change_pub_key):
            # F-0072: the covenant pays the change to a pubkey hash, and the
            # caller named it: 76a914<pkh>88ac.
            change_pkh_hex = build_p2pkh_script(opts.change_address)[6:46]
        elif is_stateful and method_needs_change:
            change_pub_key_hex = opts.change_pub_key or signer.get_public_key()
            pub_key_bytes = bytes.fromhex(change_pub_key_hex)
            hash160_bytes = ripemd160_digest(hashlib.sha256(pub_key_bytes).digest())
            change_pkh_hex = hash160_bytes.hex()
            # N-426: refuse before any signing/broadcast when the explicit change
            # address is not the key the covenant's _changePKH enforces.
            if opts.change_address and build_p2pkh_script(opts.change_address) != build_p2pkh_script(change_pkh_hex):
                raise ValueError(change_address_mismatch_message(opts.change_address))

        # Pre-resolve intent-intrinsic witness hex (raises
        # WitnessValueMissingError if a `_prevOutScript_<i>` or
        # `_serialisedOutputs` param wasn't set on the contract). Resolving
        # up-front means the error is raised BEFORE any signing / broadcast
        # work, mirroring the script-size guard above.
        witness_hex = self._build_intent_witness_hex(method)

        # -------------------------------------------------------------------
        # Terminal method path: exact outputs, no funding, no change
        # -------------------------------------------------------------------
        if opts.terminal_outputs:
            return self._prepare_terminal(
                method_name, resolved_args, provider, signer, opts,
                is_stateful, parent_stateful, needs_op_push_tx, method_needs_change,
                method_uses_code_part,
                sig_indices, prevouts_indices, preimage_index, preimage_slots,
                method_selector_hex, change_pkh_hex, contract_utxo, witness_hex,
            )

        # -------------------------------------------------------------------
        # Non-terminal path
        # -------------------------------------------------------------------
        # Initial unlocking script (with placeholders). Intent-witness hex is
        # included (before the selector, N-412) so size estimation accounts
        # for the witness pushes; the
        # real ABI-correct unlock is rebuilt by _build_stateful_unlock below
        # for stateful methods.
        if needs_op_push_tx:
            # Prepend placeholder prefix (optionally _codePart + _opPushTxSig)
            unlocking_script = self._build_stateful_prefix('00' * 72, method_uses_code_part) + \
                self.build_unlocking_script(method_name, resolved_args, witness_hex)
        else:
            unlocking_script = self.build_unlocking_script(method_name, resolved_args, witness_hex)

        new_locking_script = ''
        new_satoshis = 0

        # Normalize additional contract inputs to Utxo objects
        extra_contract_utxos: list[Utxo] = []
        if opts.additional_contract_inputs:
            for item in opts.additional_contract_inputs:
                if isinstance(item, Utxo):
                    extra_contract_utxos.append(item)
                elif isinstance(item, dict):
                    extra_contract_utxos.append(Utxo(
                        txid=item['txid'],
                        output_index=item['output_index'],
                        satoshis=item['satoshis'],
                        script=item['script'],
                    ))
                else:
                    extra_contract_utxos.append(item)

        # N-227 Part 2 / N-258: the is_stateful branch below builds a REAL
        # per-input unlock (its own OP_PUSH_TX preimage + signed Sig args) for
        # every extra contract input via _build_stateful_unlock. The
        # non-stateful branch does the same (N-258) only for a
        # zero-mutable-field StatefulSmartContract whose preimage the SDK
        # derives (parent_stateful and needs_op_push_tx); there each extra
        # input gets its own preimage and Sig. Any other non-stateful call (a
        # plain SmartContract, or a caller-supplied preimage) has no per-input
        # unlock builder, and shipping the SIZING placeholder as the FINAL
        # unlocking script would broadcast an invalid spend for every input
        # after the primary. Fail closed there.
        if extra_contract_utxos and not is_stateful and not (parent_stateful and needs_op_push_tx):
            raise ValueError(
                f"RunarContract.call({method_name}): additional_contract_inputs is not "
                "supported for this call — only a StatefulSmartContract (with an "
                "SDK-derived preimage) builds a real unlock for each extra contract "
                "input; any other path would ship a placeholder unlock and the "
                "resulting tx would be invalid"
            )

        # D25: a SIGHASH_SINGLE continuation (the default for a contract whose
        # continuation methods are all mutate-only) commits ONE output per
        # input, at that input's index. A call that spends extra contract
        # inputs into the one continuation (a many-to-one merge) is exactly the
        # twin-input shape SINGLE refuses: every extra input would need its own
        # continuation at its own index, so the tx cannot verify. Fail closed
        # before building it.
        if extra_contract_utxos and (self._method_sig_hash_type(method_name) & 0x1F) == 0x03:
            raise ValueError(
                f"RunarContract.call({method_name}): additionalContractInputs cannot be spent into one "
                "continuation by a SIGHASH_SINGLE method (the default for a contract whose continuation "
                "methods are all mutate-only, D25): SINGLE commits each input to its own output at its own "
                "index. Merge with an addOutput method instead (see FungibleToken.merge), or build each "
                "input's continuation with assembleMultiContractCall"
            )

        # Normalize outputs
        has_multi_output = opts.outputs is not None and len(opts.outputs) > 0

        # Build contract outputs: multi-output takes priority, then single
        contract_outputs: list[dict] | None = None

        # Data outputs resolved from this.addDataOutput(...). Explicit
        # opts.data_outputs (if provided) wins; otherwise populated by the
        # ANF interpreter pass below.
        resolved_data_outputs: list[dict] = []
        explicit_data_outputs = getattr(opts, 'data_outputs', None)
        if explicit_data_outputs:
            resolved_data_outputs = [
                {'script': d['script'], 'satoshis': d['satoshis']}
                if isinstance(d, dict)
                else {'script': d.script, 'satoshis': d.satoshis}
                for d in explicit_data_outputs
            ]

        # Run the ANF interpreter for any stateful method whose artifact has
        # ANF IR. The interpreter resolves both the new state and any data
        # outputs declared via this.addDataOutput(...). Data outputs are part
        # of method-body behaviour (not state) and the on-chain continuation
        # hash check fails at spend time if they're missing — so this must
        # run even when the caller pre-supplied opts.new_state. Reference:
        # packages/runar-go/sdk_contract.go (ComputeNewStateAndDataOutputs).
        anf_computed_state: dict | None = None
        # State-class outputs (state continuation + raw) in SOURCE order, from
        # the ANF interpreter. Empty for methods that emit no add_raw_output(...)
        # (finding G1) — the raw-output rebuild below is then a no-op.
        anf_ordered_outputs: list[dict] = []
        if is_stateful and self.artifact.anf:
            named_args = _build_named_args(user_params, resolved_args)
            flat_state = _flatten_fixed_array_state(
                self._state, self.artifact.state_fields,
            )
            flat_ctor_args = _flatten_fixed_array_args(
                self._constructor_args,
                self.artifact.abi.constructor_params,
            )
            try:
                ordered: list[dict] = []
                # F-024 (R14): a default single-output continuation reads its
                # own satoshis (``continuationAmount()`` = ``_newAmount``) and
                # the spent UTXO's (``extractAmount(txPreimage)``); both are
                # known before the tx is built, and the state the script
                # re-derives must match.
                interp_args = dict(named_args)
                # Intent-intrinsic witnesses the caller set via
                # set_prev_out_script / set_serialised_outputs: the method body
                # loads them as params, so the interpreter needs them too.
                for wp in method.params:
                    if wp.name.startswith('_prevOutScript_'):
                        idx_str = wp.name[len('_prevOutScript_'):]
                        if idx_str.isdigit() and int(idx_str) in self._prev_out_scripts:
                            interp_args[wp.name] = self._prev_out_scripts[int(idx_str)]
                    elif wp.name == '_serialisedOutputs' and self._serialised_outputs is not None:
                        interp_args[wp.name] = self._serialised_outputs
                if self._current_utxo is not None:
                    interp_args['txPreimage'] = int(self._current_utxo.satoshis)
                    if method_needs_new_amount:
                        interp_args['_newAmount'] = int(
                            opts.satoshis if opts is not None and opts.satoshis else self._current_utxo.satoshis
                        )
                # R67: extractScriptCode(txPreimage) gets the contract's OWN
                # real codePart (post-OP_CODESEPARATOR, CompactSize-prefixed
                # exactly as the BIP-143 preimage carries it) instead of the
                # historical empty dummy, so a method like
                # FungibleToken.merge that inspects its own scriptCode
                # during off-chain state derivation sees realistic bytes
                # rather than aborting substr on an empty value.
                # _get_code_sep_index is the SAME call every other signing
                # path uses to trim the codePart to the post-separator
                # subscript.
                # N-189: trim the SPENT UTXO's locking script (the subscript
                # the primary input's preimage signs), not the bare codePart
                # -- BIP-143's scriptCode carries the `OP_RETURN <state>` tail.
                utxo_script_hex = contract_utxo.script
                method_index = self._find_method_index(method_name)
                code_sep_idx = self._get_code_sep_index(method_index, preimage_slots)
                script_code_body = (
                    utxo_script_hex[(code_sep_idx + 1) * 2:] if code_sep_idx >= 0 else utxo_script_hex
                )
                intent = _IntentCtx()
                # `_encode_varint` returns a HEX STRING (see
                # runar/sdk/deployment.py), not bytes -- it must be decoded
                # before concatenating with the `bytes.fromhex(...)` body,
                # or this raises `TypeError: can only concatenate str (not
                # "bytes") to str` (N-171-FU regression).
                intent.mock_preimage_bytes['scriptCode'] = (
                    bytes.fromhex(_encode_varint(len(script_code_body) // 2))
                    + bytes.fromhex(script_code_body)
                )
                # D12 D2: the real nLockTime / input-0 nSequence / outpoint of
                # the transaction this call builds, instead of the historical
                # dummies (0 / 0xfffffffe / 36 zero bytes) that made a state
                # field derived from them diverge from the script.
                intent.mock_preimage['version'] = call_tx_version(self.artifact, method_name)
                intent.mock_preimage['locktime'] = opts.locktime if opts.locktime is not None else 0
                intent.mock_preimage['sequence'] = resolve_input_sequence(opts.locktime, opts.sequence)
                intent.mock_preimage_bytes['outpoint'] = (
                    bytes.fromhex(contract_utxo.txid)[::-1]
                    + int(contract_utxo.output_index).to_bytes(4, 'little')
                )
                computed, data_outs, _raw_outs = compute_new_state_and_data_outputs(
                    self.artifact.anf, method_name, flat_state, interp_args,
                    flat_ctor_args, ordered_outputs=ordered, intent=intent,
                )
                anf_ordered_outputs = ordered
            except Exception as err:
                # FAIL CLOSED (NEW-006). The legacy behaviour was to swallow
                # this and build the continuation from the CURRENT (pre-call)
                # state, which the covenant's hashOutputs binding then rejects
                # -- a silent "your call cannot be broadcast", plus silent loss
                # of the method's data / raw outputs. The interpreter is the
                # only thing that knows this method's post-state and its
                # addDataOutput/addRawOutput payloads, so there is nothing to
                # fall back TO: an explicit `new_state` covers only the state
                # field and still leaves the outputs missing.
                raise RuntimeError(
                    f"RunarContract.call('{method_name}'): the ANF interpreter "
                    f"could not evaluate the method body, so the state "
                    f"continuation and data outputs this call would commit "
                    f"cannot be derived. Refusing to broadcast a transaction "
                    f"built from the pre-call state. Cause: {err}"
                ) from err
            if computed is not None:
                merged = {**flat_state, **computed}
                anf_computed_state = _regroup_fixed_array_state(
                    merged, self.artifact.state_fields,
                )
            if data_outs and not resolved_data_outputs:
                resolved_data_outputs = data_outs

        # D25: a bind-class contract's every continuation carries the hidden
        # `_spentOutpointHash` = sha256(outpoint this input spends), which the
        # covenant writes itself. A caller-supplied state (CallOptions.outputs /
        # new_state) cannot be expected to know it -- left out, serialize_state
        # refuses; copied from get_state(), it is the PREVIOUS outpoint's hash
        # and the covenant rejects the spend. No other value can ever validate,
        # so it is ALWAYS overwritten here, whatever the caller passed.
        outpoint_binding = None
        if is_stateful and self.artifact.state_fields and max(
            self.artifact.state_fields, key=lambda f: f.index,
        ).name == _TWIN_BINDING_FIELD:
            outpoint_binding = hashlib.sha256(
                bytes.fromhex(contract_utxo.txid)[::-1]
                + int(contract_utxo.output_index).to_bytes(4, 'little')
            ).hexdigest()

        def _with_outpoint_binding(state: dict) -> dict:
            if outpoint_binding is None:
                return state
            return {**state, _TWIN_BINDING_FIELD: outpoint_binding}

        if is_stateful and has_multi_output:
            # Multi-output: build a locking script for each output
            # N-075: _get_code_part_hex() carries the inscription envelope, as the
            # single-output path's get_locking_script() does.
            code_script = self._get_code_part_hex()
            contract_outputs = []
            tracked_state: dict | None = None
            for out_spec in opts.outputs:
                if isinstance(out_spec, dict):
                    state_dict = out_spec['state']
                    sats = out_spec['satoshis']
                elif isinstance(out_spec, OutputSpec):
                    state_dict = out_spec.state
                    sats = out_spec.satoshis
                else:
                    raise ValueError(f"Invalid output spec: {out_spec}")
                state_dict = _with_outpoint_binding(state_dict)
                if tracked_state is None:
                    tracked_state = state_dict
                state_hex = serialize_state(self.artifact.state_fields, state_dict)
                contract_outputs.append({
                    'script': code_script + '6a' + state_hex,
                    'satoshis': sats,
                })
            # F-0448: outputs[0] is the tracked continuation, so its state is
            # the next state.
            self._merge_state(tracked_state)
            # The _newAmount argument, as in TS; it was pushed as 0 on this path.
            new_satoshis = self._current_utxo.satoshis
        elif is_stateful and not is_terminal_method:
            # For single-output continuations, the on-chain script uses the input amount
            # (extracted from the preimage). The SDK output must match.
            #
            # Honor an explicit `self.add_output(<sats>, ...)` state continuation:
            # the ANF interpreter records that amount in `anf_ordered_outputs`
            # (one `kind == 'state'` entry per add_output). A method with a single
            # explicit add_output and no raw output must build its continuation at
            # that amount, not default to the spent input's value -- otherwise the
            # covenant's hashOutputs binding rejects the spend and funds are
            # stranded. Finding G1 reads the same satoshis but only on the
            # raw-output-present branch below; this generalizes it to the no-raw
            # single-continuation path. With no explicit add_output (the
            # auto-injected continuation) `anf_ordered_outputs` is empty and the
            # input-value default is kept. An explicit `options.satoshis` still wins.
            anf_state_entries = [o for o in anf_ordered_outputs if o['kind'] == 'state']
            single_explicit_state_sats = (
                int(anf_state_entries[0]['satoshis'])
                if len(anf_ordered_outputs) == 1 and len(anf_state_entries) == 1
                else None
            )
            # None (e.g. a hand-built CallOptions, or a pre-fix codegen
            # wrapper) is "unspecified", same as the declared default 0 --
            # matches the TS SDK's `options?.satoshis ?? ...` fallback
            # (F-239).
            if opts.satoshis and opts.satoshis > 0:
                new_satoshis = opts.satoshis
            elif single_explicit_state_sats is not None:
                new_satoshis = single_explicit_state_sats
            else:
                new_satoshis = self._current_utxo.satoshis
            if opts.new_state:
                self._merge_state(_with_outpoint_binding(opts.new_state))
            elif method_has_continuation and anf_computed_state is not None:
                self._merge_state(anf_computed_state)
            new_locking_script = self.get_locking_script()
            # DoS-bound: also reject pathological continuation scripts BEFORE broadcast.
            assert_script_hex_under_limit(
                new_locking_script, MAX_SCRIPT_BYTES,
                f"{self.artifact.contract_name}.call({method_name}).continuation",
            )

        # Finding G1: a method that calls self.add_raw_output(...) folds the raw
        # output(s) into the covenant's continuation hashOutputs IN SOURCE ORDER,
        # interleaved with the state continuation self.add_output(...). The
        # single-stateful branch above builds only the state continuation, so the
        # built tx would emit it alone and mismatch hashOutputs — input 0's
        # auto-injected OP_VERIFY would reject. Rebuild an ORDERED contract_outputs
        # from the interpreter's source-ordered output list. Purely additive:
        # absent raw outputs this is a no-op and existing behaviour is untouched.
        if is_stateful and any(o['kind'] == 'raw' for o in anf_ordered_outputs):
            state_entries = [o for o in anf_ordered_outputs if o['kind'] == 'state']
            # Fail closed. The covenant machinery below threads exactly one
            # continuation script/amount, so multi-output calls, >=2 state
            # continuations, or a missing continuation script are not
            # representable — raise rather than silently drop outputs and strand
            # the funds.
            if (
                has_multi_output
                or len(state_entries) >= 2
                or (len(state_entries) == 1 and not new_locking_script)
            ):
                raise ValueError(
                    f"RunarContract.call({method_name}): cannot build a transaction that "
                    f"interleaves raw outputs with {len(state_entries)} state continuation(s); "
                    f"the SDK currently supports raw outputs alongside a single state "
                    f"continuation only (finding G1)."
                )
            contract_outputs = [
                {'script': o['script'], 'satoshis': int(o['satoshis'])}
                if o['kind'] == 'raw'
                else {'script': new_locking_script, 'satoshis': int(o['satoshis'])}
                for o in anf_ordered_outputs
            ]
            # Keep the preimage's new-amount (built in _build_stateful_unlock) in
            # step with the continuation output's sats — self.addOutput(0, ...)
            # makes it 0, not the input value the single-stateful branch defaulted
            # to.
            if len(state_entries) == 1:
                new_satoshis = int(state_entries[0]['satoshis'])
        elif is_stateful and not has_multi_output and len(anf_ordered_outputs) >= 2:
            # F-0448: the single-continuation branch above can only build one of
            # two or more add_output continuations, and the covenant commits to
            # all of them.
            raise ValueError(
                f"RunarContract.call({method_name}): the method emits "
                f"{len(anf_ordered_outputs)} state continuations, but without "
                "CallOptions.outputs the SDK builds only one and the covenant would "
                "reject the spend. Pass CallOptions.outputs with one entry per "
                "add_output, in source order."
            )

        # Fetch fee rate and funding UTXOs for all contract types.
        # For stateful contracts with change output support, the change output
        # is verified by the on-chain script (hashOutputs check).
        fee_rate = provider.get_fee_rate()
        change_script = build_p2pkh_script(change_address)
        all_funding_utxos = provider.get_utxos(address)
        # Filter out every contract UTXO this tx spends (the primary and any
        # additional_contract_inputs) to avoid duplicate inputs (F-045: a
        # merge's second token UTXO listed at the same address was picked as a
        # P2PKH funding input too).
        candidate_funding_utxos: list[Utxo] = [
            u for u in all_funding_utxos
            if not (u.txid == self._current_utxo.txid and u.output_index == self._current_utxo.output_index)
            and not any(x.txid == u.txid and x.output_index == u.output_index for x in extra_contract_utxos)
        ]

        # Resolve per-input args for additional contract inputs (same
        # Sig/PubKey/ByteString handling). Computed BEFORE funding selection so
        # the merge unlock sizes -- and therefore the contract-input byte size
        # the funding fee must cover (finding C2) -- are known before we size
        # the funding. Consumed again later when the real merge unlocks are built.
        resolved_per_input_args: list[list] | None = None
        if opts.additional_contract_input_args:
            resolved_per_input_args = []
            for input_args in opts.additional_contract_input_args:
                resolved = list(input_args)
                for i, param in enumerate(user_params):
                    if i >= len(resolved):
                        break
                    if param.type == 'Sig' and resolved[i] is None:
                        resolved[i] = '00' * 72
                    elif param.type == 'PubKey' and resolved[i] is None:
                        resolved[i] = signer.get_public_key()
                    elif param.type == 'ByteString' and resolved[i] is None:
                        if not _is_auto_prevouts_param(param):
                            raise _nil_non_sig_arg_error(
                                'RunarContract.prepare_call (additional contract input)', param, i)
                        resolved[i] = '00' * (36 * estimated_inputs)
                    # F-0162: numeric / boolean args take native values, and no
                    # None survives auto-resolution (it would be encoded as "None").
                    problem = _typed_arg_problem(param.type, resolved[i], True)
                    if problem is not None:
                        raise ValueError(
                            f"RunarContract.prepare_call (additional contract input): method "
                            f"'{method_name}' arg '{param.name}' ({param.type}) {problem}"
                        )
                resolved_per_input_args.append(resolved)

        # Build placeholder unlocking scripts for merge inputs (witness_hex
        # suffixed for sizing — _build_stateful_unlock builds the real scripts).
        extra_unlock_placeholders = []
        for i in range(len(extra_contract_utxos)):
            args_for_placeholder = resolved_per_input_args[i] if resolved_per_input_args and i < len(resolved_per_input_args) else resolved_args
            extra_unlock_placeholders.append(
                self._build_stateful_prefix('00' * 72, method_uses_code_part) + self.build_unlocking_script(method_name, args_for_placeholder) + witness_hex
            )

        # Coin selection for funding inputs (issue #133): don't sweep the whole
        # wallet. Compute how much the funding must cover -- the contract's own
        # input value already offsets the contract/data outputs -- and pick the
        # smallest largest-first set via select_utxos (the strategy deploy uses).
        contract_output_sats = (
            (sum(co['satoshis'] for co in contract_outputs)
             if contract_outputs else (new_satoshis or 0))
            + sum(do['satoshis'] for do in resolved_data_outputs)
        )
        contract_input_sats = (
            self._current_utxo.satoshis
            + sum(u.satoshis for u in extra_contract_utxos)
        )
        funding_target = max(0, contract_output_sats - contract_input_sats)
        # Fee sizing hint for select_utxos: the continuation script length
        # (falls back to the first multi-output script, else 0 for stateless).
        if new_locking_script:
            funding_lock_len = len(new_locking_script) // 2
        elif contract_outputs:
            funding_lock_len = len(contract_outputs[0]['script']) // 2
        elif is_terminal_method:
            # No continuation, but the unlock still carries a preimage (and maybe
            # codePart) as long as the spent script (F-1345).
            funding_lock_len = len(contract_utxo.script) // 2
        else:
            funding_lock_len = 0

        # C2: contract-input unlock bytes. select_utxos / estimate_deploy_fee
        # otherwise model ONLY the funding inputs (148-byte P2PKH each) +
        # continuation + change -- they are blind to the contract input(s) being
        # spent. For a MERGE each covenant input embeds both parent txs as method
        # args (tens of KB), so ignoring them under-provisions the funding;
        # build_call_transaction then sees change <= 0 and DROPS the change
        # output, and the merge covenant -- which reconstructs [continuation]
        # [P2PKH change] UNCONDITIONALLY -- fails its hashOutputs OP_VERIFY. Size
        # the funding fee against the SAME serialized per-input bytes
        # build_call_transaction uses (32 outpoint + 4 index + varint + script +
        # 4 sequence) for the primary contract input plus every extra one.
        # Over-estimating is safe (a little more funding / higher change);
        # under-estimating is the bug.
        def _per_input_bytes(unlock_hex: str) -> int:
            length = len(unlock_hex) // 2
            vi = 1 if length < 0xFD else 3 if length <= 0xFFFF else 5 if length <= 0xFFFFFFFF else 9
            return 32 + 4 + vi + length + 4

        # The sizing placeholders above are `prefix(sig72) + unlocking_script +
        # witness_hex`. The REAL unlock _build_stateful_unlock emits is larger --
        # it appends the BIP-143 preimage (whose scriptCode ~= the locking
        # script), the change + new-amount pushes, and the method selector, and
        # the opSig codePart prefix (~= the locking script). That gap is exactly
        # what would make select_utxos stop one UTXO short. Add a per-contract-
        # input overestimate covering those omitted components: codePart (~=
        # locking script) + preimage scriptCode (~= locking script) + a fixed
        # buffer for sig/amount/selector/varint framing. Over-estimating only
        # pulls slightly more funding (bigger change) -- always safe.
        num_contract_inputs = 1 + len(extra_contract_utxos)
        per_contract_input_overhead = 2 * funding_lock_len + 512
        contract_input_bytes = (
            _per_input_bytes(unlocking_script)
            + sum(_per_input_bytes(u) for u in extra_unlock_placeholders)
            + num_contract_inputs * per_contract_input_overhead
        )

        # C15: size the funding fee against ALL outputs, not just the single
        # continuation that `funding_lock_len` already covers. estimate_deploy_fee
        # counts one output of `funding_lock_len` bytes; add the framing (8 +
        # varint + scriptLen) of every OTHER contract output (extra multi-outputs
        # + raw outputs, finding G1) and every data output so selection does not
        # stop one UTXO short on multi-output / large-dataOutput calls. Single-
        # output calls net 0 (estimate unchanged). Over-estimating only pulls
        # slightly more funding (bigger change) -- always safe.
        def _output_framing(byte_len: int) -> int:
            vi = 1 if byte_len < 0xFD else 3 if byte_len <= 0xFFFF else 5 if byte_len <= 0xFFFFFFFF else 9
            return 8 + vi + byte_len

        all_output_byte_lens = [
            *(
                [len(co['script']) // 2 for co in contract_outputs]
                if contract_outputs
                else ([len(new_locking_script) // 2] if new_locking_script else [])
            ),
            *[len(do['script']) // 2 for do in resolved_data_outputs],
        ]
        total_output_framing = sum(_output_framing(n) for n in all_output_byte_lens)
        extra_output_bytes = max(
            0, total_output_framing - _output_framing(funding_lock_len),
        )

        additional_utxos: list[Utxo] = (
            select_utxos(
                candidate_funding_utxos, funding_target, funding_lock_len, fee_rate,
                contract_input_bytes, extra_output_bytes,
            )
            if candidate_funding_utxos else []
        )

        # Cap funding inputs when the caller sets max_funding_inputs. select_utxos
        # returns the minimal largest-first set; if that still exceeds the cap the
        # funding can't cover outputs + fee within the budget, so fail loudly
        # instead of broadcasting an underfunded tx.
        if (
            options is not None
            and options.max_funding_inputs is not None
            and len(additional_utxos) > options.max_funding_inputs
        ):
            raise ValueError(
                f"RunarContract.call({method_name}): funding requires "
                f"{len(additional_utxos)} input(s) but "
                f"max_funding_inputs={options.max_funding_inputs}. Increase "
                f"max_funding_inputs, use larger UTXOs, or consolidate."
            )

        tx_hex, input_count, change_amount = build_call_transaction(
            self._current_utxo, unlocking_script, new_locking_script,
            new_satoshis, change_address, change_script,
            additional_utxos if additional_utxos else None, fee_rate,
            contract_outputs=contract_outputs,
            additional_contract_inputs=[
                {'utxo': u, 'unlocking_script': extra_unlock_placeholders[i]}
                for i, u in enumerate(extra_contract_utxos)
            ] if extra_contract_utxos else None,
            data_outputs=resolved_data_outputs or None,
            # Thread CallOptions.locktime so contracts asserting
            # extractLocktime(preimage) can succeed. None → 0 (legacy).
            locktime=opts.locktime,
            # Thread CallOptions.sequence (issue #131): a non-zero locktime
            # needs non-final input sequences or consensus ignores nLockTime.
            sequence=opts.sequence,
            version=call_tx_version(self.artifact, method_name),
        )

        # Sign P2PKH funding inputs (after contract inputs). Funding inputs are
        # signed by funding_signer when set (issue #134): the method signer may
        # not own the funding coins. The method's own Sig args keep the
        # connected signer. Defaults to the connected signer.
        signed_tx = tx_hex
        pub_key = funding_signer.get_public_key()
        p2pkh_start_idx = 1 + len(extra_contract_utxos)
        for i in range(p2pkh_start_idx, input_count):
            utxo_idx = i - p2pkh_start_idx
            if utxo_idx < len(additional_utxos):
                utxo = additional_utxos[utxo_idx]
                sig = funding_signer.sign(signed_tx, i, utxo.script, utxo.satoshis)
                unlock_script = encode_push_data(sig) + encode_push_data(pub_key)
                signed_tx = insert_unlocking_script(signed_tx, i, unlock_script)

        final_preimage = ''

        if is_stateful:
            # Helper: build a stateful unlock.  For input_idx==0 (primary),
            # keeps placeholder Sig params.  For input_idx>0 (extra), signs
            # with signer.
            def _build_stateful_unlock(tx: str, input_idx: int, subscript: str, sats: int, args_override: list | None = None, tx_change_amount: int = 0, pi: list[int] | None = None) -> tuple[str, str]:
                # N-253: preimage only -- the stateful unlock carries no OP_PUSH_TX signature.
                preimage = compute_op_push_tx_preimage(tx, input_idx, subscript, sats, code_sep_idx, method_sig_hash_type)
                base_args = args_override if args_override is not None else resolved_args
                input_args = list(base_args)
                # Only sign Sig params for extra inputs, not the primary
                if input_idx > 0:
                    for idx in sig_indices:
                        sig_subscript = self._sig_subscript(subscript, method_index, idx, extra_sig_sep_idx)
                        input_args[idx] = signer.sign(tx, input_idx, sig_subscript, sats)
                # Resolve ByteString prevouts
                if pi:
                    all_prevouts_hex = _extract_all_prevouts(tx)
                    for idx in pi:
                        input_args[idx] = all_prevouts_hex
                args_hex = ''
                for arg in input_args:
                    args_hex += _encode_arg(arg)
                # Append change params (PKH + amount) for methods that need them
                change_hex = ''
                if method_needs_change and change_pkh_hex:
                    change_hex = encode_change_pkh(change_pkh_hex) + _encode_script_number(tx_change_amount)
                new_amount_hex = ''
                if method_needs_new_amount:
                    new_amount_hex = _encode_script_number(new_satoshis)
                unlock = (
                    self._build_stateful_prefix('', method_uses_code_part) +
                    args_hex +
                    change_hex +
                    new_amount_hex +
                    encode_push_data(preimage) +
                    witness_hex +
                    method_selector_hex
                )
                return unlock, preimage

            # First pass: build unlocking scripts with current tx layout
            input0_unlock, _ = _build_stateful_unlock(
                signed_tx, 0, contract_utxo.script, contract_utxo.satoshis,
                tx_change_amount=change_amount,
                pi=prevouts_indices,
            )
            extra_unlocks: list[str] = []
            for i, mu in enumerate(extra_contract_utxos):
                extra_args = resolved_per_input_args[i] if resolved_per_input_args and i < len(resolved_per_input_args) else None
                eu, _ = _build_stateful_unlock(
                    signed_tx, i + 1, mu.script, mu.satoshis, extra_args,
                    tx_change_amount=change_amount,
                    pi=prevouts_indices,
                )
                extra_unlocks.append(eu)

            # Rebuild TX with real unlocking scripts (sizes may differ from placeholders)
            tx_hex, input_count, change_amount = build_call_transaction(
                self._current_utxo, input0_unlock, new_locking_script,
                new_satoshis, change_address, change_script,
                additional_utxos if additional_utxos else None, fee_rate,
                contract_outputs=contract_outputs,
                additional_contract_inputs=[
                    {'utxo': u, 'unlocking_script': extra_unlocks[i]}
                    for i, u in enumerate(extra_contract_utxos)
                ] if extra_contract_utxos else None,
                data_outputs=resolved_data_outputs or None,
                # Rebuild path must honor the override too: a preimage computed
                # on a rebuilt tx with locktime 0 would mismatch the final tx.
                locktime=opts.locktime,
                # Same for sequence — the second-pass preimage must see the
                # final input sequences (issue #131).
                sequence=opts.sequence,
                version=call_tx_version(self.artifact, method_name),
            )
            signed_tx = tx_hex
            if is_terminal_method and change_amount <= 0 and not resolved_data_outputs:
                # F-1345: with no change the tx would have no output at all.
                raise ValueError(
                    f"RunarContract.prepare_call: insufficient funds: the inputs of terminal method "
                    f"'{method_name}' do not cover the fee, so nothing would be returned. Fund the "
                    f"signer address (or pass funding_signer) and call again."
                )

            # Re-sign P2PKH funding inputs after rebuild (funding_signer — #134)
            p2pkh_start_idx = 1 + len(extra_contract_utxos)
            for i in range(p2pkh_start_idx, input_count):
                utxo_idx = i - p2pkh_start_idx
                if utxo_idx < len(additional_utxos):
                    utxo = additional_utxos[utxo_idx]
                    sig = funding_signer.sign(signed_tx, i, utxo.script, utxo.satoshis)
                    unlock_script = encode_push_data(sig) + encode_push_data(pub_key)
                    signed_tx = insert_unlocking_script(signed_tx, i, unlock_script)

            # Second pass: recompute with final tx (preimage changes with unlock size)
            final_input0_unlock, preimage = _build_stateful_unlock(
                signed_tx, 0, contract_utxo.script, contract_utxo.satoshis,
                tx_change_amount=change_amount,
                pi=prevouts_indices,
            )
            final_preimage = preimage
            signed_tx = insert_unlocking_script(signed_tx, 0, final_input0_unlock)

            for i, mu in enumerate(extra_contract_utxos):
                extra_args = resolved_per_input_args[i] if resolved_per_input_args and i < len(resolved_per_input_args) else None
                final_merge_unlock, _ = _build_stateful_unlock(
                    signed_tx, i + 1, mu.script, mu.satoshis, extra_args,
                    tx_change_amount=change_amount,
                    pi=prevouts_indices,
                )
                signed_tx = insert_unlocking_script(signed_tx, i + 1, final_merge_unlock)

            # Re-sign P2PKH funding inputs after second pass (funding_signer — #134)
            for i in range(p2pkh_start_idx, input_count):
                utxo_idx = i - p2pkh_start_idx
                if utxo_idx < len(additional_utxos):
                    utxo = additional_utxos[utxo_idx]
                    sig = funding_signer.sign(signed_tx, i, utxo.script, utxo.satoshis)
                    unlock_script = encode_push_data(sig) + encode_push_data(pub_key)
                    signed_tx = insert_unlocking_script(signed_tx, i, unlock_script)

            # Update resolved_args with real prevouts so finalize_call can
            # rebuild the primary unlock with correct allPrevouts values.
            if prevouts_indices:
                all_prevouts_hex = _extract_all_prevouts(signed_tx)
                for idx in prevouts_indices:
                    resolved_args[idx] = all_prevouts_hex

        elif needs_op_push_tx or sig_indices:
            # Stateless: keep placeholder sigs, compute OP_PUSH_TX
            # N-433: preimage only -- _build_stateful_prefix discards the signature.
            if needs_op_push_tx:
                preimage_hex = compute_op_push_tx_preimage(
                    signed_tx, 0, contract_utxo.script, contract_utxo.satoshis, code_sep_idx,
                    method_sig_hash_type,
                )
                resolved_args[preimage_index] = preimage_hex
            # Don't sign Sig params -- keep placeholders
            real_unlocking_script = self.build_unlocking_script(method_name, resolved_args, witness_hex)
            if needs_op_push_tx:
                real_unlocking_script = self._build_stateful_prefix('', False) + real_unlocking_script
                tmp_tx = insert_unlocking_script(signed_tx, 0, real_unlocking_script)
                final_pre = compute_op_push_tx_preimage(
                    tmp_tx, 0, contract_utxo.script, contract_utxo.satoshis, code_sep_idx,
                    method_sig_hash_type,
                )
                resolved_args[preimage_index] = final_pre
                final_preimage = final_pre
                real_unlocking_script = self._build_stateful_prefix('', False) + \
                    self.build_unlocking_script(method_name, resolved_args, witness_hex)

                # N-258: a zero-mutable-field StatefulSmartContract merge. Each
                # extra contract input gets a REAL unlock of the same layout as
                # the primary's: its own OP_PUSH_TX preimage (its own outpoint,
                # scriptCode and amount) and its Sig params signed at its own
                # input index over the post-OP_CODESEPARATOR subscript (the
                # contract is parent_stateful, issue #44). Built here once so
                # the rebuild below sizes fee/change against real bytes, and
                # again after it because the rebuild can move the change output
                # that the sighash commits.
                def _build_extra_unlock(tx: str, i: int) -> str:
                    mu = extra_contract_utxos[i]
                    base = (
                        resolved_per_input_args[i]
                        if resolved_per_input_args and i < len(resolved_per_input_args)
                        else resolved_args
                    )
                    input_args = list(base)
                    extra_pre = compute_op_push_tx_preimage(
                        tx, i + 1, mu.script, mu.satoshis, code_sep_idx, method_sig_hash_type,
                    )
                    for idx in sig_indices:
                        sig_subscript = self._sig_subscript(mu.script, method_index, idx, extra_sig_sep_idx)
                        input_args[idx] = signer.sign(tx, i + 1, sig_subscript, mu.satoshis)
                    input_args[preimage_index] = extra_pre
                    return self._build_stateful_prefix('', False) + \
                        self.build_unlocking_script(method_name, input_args, witness_hex)

                extra_real_unlocks = [
                    _build_extra_unlock(tmp_tx, i) for i in range(len(extra_contract_utxos))
                ]

                # N-227 (port of N-085): the BIP-143 scriptCode is everything
                # AFTER the checkPreimage-injected OP_CODESEPARATOR, which can
                # sit right at method entry — for a zero-mutable-field
                # StatefulSmartContract (empty state_fields makes is_stateful
                # False here even though it IS parent_stateful) that leaves
                # almost the ENTIRE locking script as scriptCode. The real
                # preimage — and therefore real_unlocking_script — can end up
                # far bigger than the sizing pass above assumed. The
                # is_stateful branch above already re-derives fee/change from
                # the REAL unlock via a second build_call_transaction call; do
                # the same here so change_amount isn't pinned to the
                # undersized estimate — otherwise the broadcast tx pays less
                # than the fee floor even though its real byte size is larger
                # than what fee/change were computed for.
                tx_hex, input_count, change_amount = build_call_transaction(
                    self._current_utxo, real_unlocking_script, new_locking_script,
                    new_satoshis, change_address, change_script,
                    additional_utxos if additional_utxos else None, fee_rate,
                    contract_outputs=contract_outputs,
                    additional_contract_inputs=[
                        {'utxo': u, 'unlocking_script': extra_real_unlocks[i]}
                        for i, u in enumerate(extra_contract_utxos)
                    ] if extra_contract_utxos else None,
                    data_outputs=resolved_data_outputs or None,
                    locktime=opts.locktime,
                    sequence=opts.sequence,
                    version=call_tx_version(self.artifact, method_name),
                )
                signed_tx = tx_hex

                # buildCallTransaction above returned a FRESH tx whose P2PKH
                # funding inputs (already signed once, before this stateless
                # branch ran) are blank again — re-sign them against the
                # rebuilt tx (issue #134's funding_signer), mirroring the
                # is_stateful branch's re-sign step (once, matching TS).
                p2pkh_start_idx = 1 + len(extra_contract_utxos)
                for i in range(p2pkh_start_idx, input_count):
                    utxo_idx = i - p2pkh_start_idx
                    if utxo_idx < len(additional_utxos):
                        utxo = additional_utxos[utxo_idx]
                        sig = funding_signer.sign(signed_tx, i, utxo.script, utxo.satoshis)
                        unlock_script = encode_push_data(sig) + encode_push_data(pub_key)
                        signed_tx = insert_unlocking_script(signed_tx, i, unlock_script)

                # The rebuild may have changed the change output's satoshis,
                # which hashOutputs (and therefore the preimage above)
                # commits to — recompute it against the REBUILT tx before
                # embedding it in the final unlock.
                signed_tx = insert_unlocking_script(signed_tx, 0, real_unlocking_script)
                rebuilt_pre = compute_op_push_tx_preimage(
                    signed_tx, 0, contract_utxo.script, contract_utxo.satoshis, code_sep_idx,
                    method_sig_hash_type,
                )
                resolved_args[preimage_index] = rebuilt_pre
                final_preimage = rebuilt_pre
                real_unlocking_script = self._build_stateful_prefix('', False) + \
                    self.build_unlocking_script(method_name, resolved_args, witness_hex)

                # N-258: re-derive every extra input's preimage and Sig against
                # the rebuilt tx (its change output is final now).
                for i in range(len(extra_contract_utxos)):
                    signed_tx = insert_unlocking_script(
                        signed_tx, i + 1, _build_extra_unlock(signed_tx, i),
                    )
            signed_tx = insert_unlocking_script(signed_tx, 0, real_unlocking_script)
            if not final_preimage and needs_op_push_tx:
                final_preimage = resolved_args[preimage_index]

        # Compute sighash from preimage (C19: the true BIP-143 digest external
        # signers must sign -- hash256(preimage), NOT sha256(preimage)).
        # D25: the ALL|FORKID digest when the covenant mode differs.
        sighash = self._user_sig_digest(
            final_preimage, signed_tx, contract_utxo, code_sep_idx, method_sig_hash_type,
        )
        if recorded_sig_sep is not None:
            sighash = _user_sig_digest_at(signed_tx, contract_utxo, recorded_sig_sep)
        elif not final_preimage and sig_indices:
            sighash = _no_covenant_user_sig_digest(
                self.artifact, method_name, signed_tx, contract_utxo, code_sep_idx, parent_stateful,
            )

        return PreparedCall(
            sighash=sighash,
            preimage=final_preimage,
            tx_hex=signed_tx,
            sig_indices=sig_indices,
            method_name=method_name,
            resolved_args=resolved_args,
            method_selector_hex=method_selector_hex,
            is_stateful=is_stateful,
            parent_stateful=parent_stateful,
            is_terminal=False,
            needs_op_push_tx=needs_op_push_tx,
            method_needs_change=method_needs_change,
            method_uses_code_part=method_uses_code_part,
            change_pkh_hex=change_pkh_hex,
            change_amount=change_amount,
            method_needs_new_amount=method_needs_new_amount,
            new_amount=new_satoshis,
            preimage_index=preimage_index,
            contract_utxo=contract_utxo,
            new_locking_script=new_locking_script,
            new_satoshis=new_satoshis,
            has_multi_output=bool(has_multi_output),
            contract_outputs=contract_outputs or [],
            code_sep_idx=code_sep_idx,
            sig_sep_idx=_sig_separator(recorded_sig_sep, code_sep_idx, parent_stateful),
            intent_witness_hex=witness_hex,
            state_before=state_before,
            state_after=dict(self._state),
        )

    def finalize_call(
        self,
        prepared: PreparedCall,
        signatures: dict[int, str],
        provider: Provider | None = None,
        *,
        late_args: dict[int, str] | None = None,
    ) -> tuple[str, TransactionData]:
        """Complete a prepared call by injecting external signatures and broadcasting.

        Args:
            prepared:    The PreparedCall returned by prepare_call().
            signatures:  Map from arg index to DER signature hex (with sighash byte).
                         Each key must be one of prepared.sig_indices. Anything
                         but strict DER plus one sighash byte, or an empty
                         signature, is refused (ValueError) before anything is
                         broadcast.
            provider:    Optional provider override.
            late_args:   Optional map from arg index to hex, for byte-string
                         arguments whose value is only known after signing
                         (for example a WOTS+ signature over sha256 of the
                         ECDSA signature). Each was passed to prepare_call as a
                         hex placeholder of the SAME byte length, so the
                         transaction size, and so the fee, is unchanged; the
                         unlocking script is not covered by the sighash, so
                         ``signatures`` still hold. Sig and SigHashPreimage
                         slots, non-byte-string params and a length change are
                         refused (ValueError) before anything is broadcast, so
                         the same PreparedCall can be finalized again.
        """
        # Refuse bad late arguments before anything else, so a mistake can be
        # corrected and finalize retried with the same PreparedCall.
        if late_args:
            self._check_late_args(prepared, late_args)
        for idx in prepared.sig_indices:
            # F-247 reports a missing one.
            if idx in signatures and not _is_finalize_signature(signatures[idx]):
                raise ValueError(
                    f"RunarContract.finalize_call: signature for argument {idx} of method "
                    f"'{prepared.method_name}' is not strict DER followed by one sighash-type byte "
                    '(an empty signature is allowed). OP_CHECKSIG aborts on it; nothing was broadcast.'
                )
        return self._finalize_call_and_commit(prepared, signatures, provider, late_args)

    def _finalize_call_and_commit(
        self,
        prepared: PreparedCall,
        signatures: dict[int, str],
        provider: Provider | None = None,
        late_args: dict[int, str] | None = None,
    ) -> tuple[str, TransactionData]:
        """finalize_call without its input checks."""
        # Only a PreparedCall that still spends the tracked UTXO owns the
        # state: a repeat of one that was already committed must not touch it.
        cur, spent = self._current_utxo, prepared.contract_utxo
        owns_state = (
            cur is not None and spent is not None
            and cur.txid == spent.txid and cur.output_index == spent.output_index
        )
        # D12 SDK-F1/F2: prepare_call left the tracked state untouched, so a
        # failed finalize has nothing to roll back (and must not: restoring
        # state_before would clobber a different PreparedCall's commit). The
        # post-call state is committed only after a successful broadcast.
        result = self._finalize_call_once(prepared, signatures, provider, late_args)
        if owns_state and prepared.state_after is not None:
            self._state = dict(prepared.state_after)
        return result

    def _check_late_args(self, prepared: PreparedCall, late_args: dict[int, str]) -> None:
        """Validate finalize_call's late arguments against the prepared call:
        each index names a user-visible byte-string param (not Sig /
        SigHashPreimage) whose prepare-time value was a hex placeholder of the
        same byte length."""
        where = 'RunarContract.finalize_call: late argument'
        method = self._find_method(prepared.method_name)
        if method is None:
            raise ValueError(f"{where}: method '{prepared.method_name}' not found in the ABI")
        user_params = [
            p for p in method.params
            if not is_sdk_supplied_param(p.name, p.type, prepared.is_stateful)
        ]
        for idx, value in late_args.items():
            # bool is an int subclass, and a negative index would wrap around.
            if type(idx) is not int or not 0 <= idx < len(user_params):
                raise ValueError(
                    f"{where} {idx!r}: method '{prepared.method_name}' has no argument at that index"
                )
            param = user_params[idx]
            if param.type in ('Sig', 'SigHashPreimage') or idx in prepared.sig_indices:
                raise ValueError(
                    f"{where} {idx} ('{param.name}'): {param.type} slots are filled by the "
                    'signatures map or the SDK, not by late_args'
                )
            if param.type not in _BYTE_STRING_CTOR_TYPES:
                raise ValueError(
                    f"{where} {idx} ('{param.name}'): only byte-string params can be supplied "
                    f'late, this one is {param.type}'
                )
            if not isinstance(value, str) or not is_hex_bytes(value):
                raise ValueError(f"{where} {idx} ('{param.name}'): value must be an even-length hex string")
            placeholder = prepared.resolved_args[idx] if idx < len(prepared.resolved_args) else None
            if not isinstance(placeholder, str) or not is_hex_bytes(placeholder):
                raise ValueError(
                    f"{where} {idx} ('{param.name}'): prepare_call must have been given a hex "
                    'placeholder for it'
                )
            if len(placeholder) != len(value):
                raise ValueError(
                    f"{where} {idx} ('{param.name}'): must have the same byte length as its "
                    f'prepare_call placeholder ({len(placeholder) // 2} bytes), got {len(value) // 2}. '
                    'A different length changes the transaction size the fee was computed for.'
                )

    def _finalize_call_once(
        self,
        prepared: PreparedCall,
        signatures: dict[int, str],
        provider: Provider | None = None,
        late_args: dict[int, str] | None = None,
    ) -> tuple[str, TransactionData]:
        provider = provider or self._provider
        if provider is None:
            raise RuntimeError("finalize_call: no provider")

        # F-247: every declared sig_indices slot MUST be covered by
        # `signatures`. A missing entry would otherwise leave
        # resolved_args[idx] at the 72-zero-byte placeholder stubbed in by
        # prepare_call -- a well-formed but all-zero signature push that
        # would silently reach provider.broadcast below instead of being
        # refused up front.
        missing_sig_indices = [idx for idx in prepared.sig_indices if idx not in signatures]
        if missing_sig_indices:
            raise RuntimeError(
                f"RunarContract.finalize_call: missing signature(s) for method "
                f"'{prepared.method_name}' at sig_indices {missing_sig_indices} (F-247). "
                f"Every index in prepared.sig_indices must have a corresponding entry in "
                f"the signatures dict, or finalize_call would broadcast a 72-byte all-zero "
                f"placeholder signature in its place"
            )

        # Replace placeholder sigs with real signatures
        resolved_args = list(prepared.resolved_args)
        for idx in prepared.sig_indices:
            if idx in signatures:
                resolved_args[idx] = signatures[idx]
        # Then the late arguments (validated in finalize_call).
        for idx, value in (late_args or {}).items():
            resolved_args[idx] = value

        # Assemble the primary unlocking script
        if prepared.is_stateful:
            args_hex = ''
            for arg in resolved_args:
                args_hex += _encode_arg(arg)
            change_hex = ''
            if prepared.method_needs_change and prepared.change_pkh_hex:
                change_hex = encode_change_pkh(prepared.change_pkh_hex) + _encode_script_number(prepared.change_amount)
            new_amount_hex = ''
            if prepared.method_needs_new_amount:
                new_amount_hex = _encode_script_number(prepared.new_amount)
            primary_unlock = (
                # N-213: _build_stateful_prefix's first param is accepted for
                # call-site compatibility but ignored (post-BUG-100 no
                # signature is pushed) -- pass '' rather than a
                # now-nonexistent prepared.op_push_tx_sig.
                self._build_stateful_prefix('', prepared.method_uses_code_part) +
                args_hex +
                change_hex +
                new_amount_hex +
                encode_push_data(prepared.preimage) +
                prepared.intent_witness_hex +
                prepared.method_selector_hex
            )
        elif prepared.needs_op_push_tx:
            if prepared.preimage_index >= 0:
                resolved_args[prepared.preimage_index] = prepared.preimage
            primary_unlock = self._build_stateful_prefix('', False) + \
                self.build_unlocking_script(prepared.method_name, resolved_args, prepared.intent_witness_hex)
        else:
            primary_unlock = self.build_unlocking_script(prepared.method_name, resolved_args, prepared.intent_witness_hex)

        final_tx = insert_unlocking_script(prepared.tx_hex, 0, primary_unlock)

        txid = provider.broadcast(final_tx)

        # Update tracked UTXO
        if prepared.is_stateful and prepared.has_multi_output and prepared.contract_outputs:
            self._current_utxo = Utxo(
                txid=txid, output_index=0,
                satoshis=prepared.contract_outputs[0]['satoshis'],
                script=prepared.contract_outputs[0]['script'],
            )
        elif prepared.is_stateful and prepared.new_locking_script:
            # The state continuation is normally output 0, but a method that also
            # calls self.add_raw_output(...) (finding G1) can push raw outputs
            # ahead of it. When contract_outputs is populated (the raw-output
            # path) it records the real source order and each output's satoshis,
            # so track the continuation at its actual index and value (which may
            # legitimately be 0). Empty contract_outputs (the common case) keeps
            # the legacy index-0 / new_satoshis-fallback behaviour unchanged.
            cont_idx = -1
            if prepared.contract_outputs:
                for i, o in enumerate(prepared.contract_outputs):
                    if o['script'] == prepared.new_locking_script:
                        cont_idx = i
                        break
            if cont_idx >= 0:
                self._current_utxo = Utxo(
                    txid=txid, output_index=cont_idx,
                    satoshis=prepared.contract_outputs[cont_idx]['satoshis'],
                    script=prepared.new_locking_script,
                )
            else:
                self._current_utxo = Utxo(
                    txid=txid, output_index=0,
                    satoshis=prepared.new_satoshis or prepared.contract_utxo.satoshis,
                    script=prepared.new_locking_script,
                )
        elif prepared.is_terminal:
            self._current_utxo = None
        else:
            self._current_utxo = None

        try:
            tx = provider.get_transaction(txid)
        except Exception:
            version = call_tx_version(self.artifact, prepared.method_name)
            tx = TransactionData(txid=txid, version=version, raw=final_tx)

        return txid, tx

    @classmethod
    def from_utxo(
        cls,
        artifact: RunarArtifact,
        utxo: Utxo,
    ) -> RunarContract:
        """Reconnect to an existing deployed contract from a known UTXO.

        This is the synchronous equivalent of from_txid() -- use it when the
        UTXO data is already available (e.g. from an overlay service or cache)
        without needing a Provider to fetch the transaction.
        """
        # Issue #119: recover the real baked-in constructor args from the
        # deployed script rather than seeding zeros. Readonly ctor params feed
        # the state-continuation formula and adjust_code_sep_offset, so zero
        # placeholders make a restored stateful spend unspendable. Params with
        # no ctor slot (mutable state fields) fall back to 0 and are overwritten
        # by extract_state_from_script below.
        # N-320: the script is untrusted. Refuse anything that is not whole
        # bytes of hex before any reader sees it -- the N-317 rule.
        if not is_hex_bytes(utxo.script):
            raise MalformedScriptError(
                "RunarContract.from_utxo: script is not an even-length hex string"
            )
        restored_args = restore_constructor_args(artifact, utxo.script)
        # N-330: restored args hold 0 placeholders for unslotted params; they
        # are internal values, so the ByteString-family arg check is skipped.
        contract = cls(artifact, restored_args, _restoring=True)

        if artifact.state_fields:
            last_op_return = find_last_op_return(utxo.script)
            if last_op_return != -1:
                contract._code_script = utxo.script[:last_op_return]
            else:
                contract._code_script = utxo.script
        else:
            contract._code_script = utxo.script

        # Detect inscription envelope in the code portion. Keep it in _code_script
        # (do NOT strip) so that stateful continuation outputs preserve it.
        if contract._code_script:
            parsed_inscription = parse_inscription_envelope(contract._code_script)
            if parsed_inscription:
                contract._inscription = parsed_inscription

        contract._current_utxo = Utxo(
            txid=utxo.txid, output_index=utxo.output_index,
            satoshis=utxo.satoshis, script=utxo.script,
        )

        if artifact.state_fields:
            state = extract_state_from_script(artifact, utxo.script)
            # N-320 (C10, as in TS): no state section at all is a refusal, not
            # constructor-initial values presented as live on-chain state.
            if state is None:
                raise MalformedScriptError(
                    f"RunarContract.from_utxo: no state section (OP_RETURN) in the "
                    f"script, but {artifact.contract_name} declares "
                    f"{len(artifact.state_fields)} state field(s)"
                )
            contract._state = state

        # F-0308: a script of another contract would put foreign code into the
        # next continuation.
        if not is_deployed_from_artifact(artifact, utxo.script):
            raise MalformedScriptError(
                f"RunarContract.from_utxo: the script was not produced from the "
                f"artifact {artifact.contract_name}"
            )

        return contract

    @staticmethod
    def from_txid(
        artifact: RunarArtifact,
        txid: str,
        output_index: int,
        provider: Provider,
    ) -> RunarContract:
        """Reconnect to an existing deployed contract."""
        tx = provider.get_transaction(txid)
        if output_index < 0 or output_index >= len(tx.outputs):
            raise ValueError(
                f"RunarContract.from_txid: output index {output_index} out of range "
                f"(tx has {len(tx.outputs)} outputs)"
            )

        output = tx.outputs[output_index]
        return RunarContract.from_utxo(artifact, Utxo(
            txid=txid, output_index=output_index,
            satoshis=output.satoshis, script=output.script,
        ))

    def get_locking_script(self) -> str:
        """Return the full locking script hex."""
        # Use stored code script from chain if available (reconnected contract).
        # When loaded from chain, _code_script already contains the inscription
        # envelope (if any). When built from the template, we splice it in.
        built_from_template = not self._code_script
        script = self._code_script or self._build_code_script()

        # Inject inscription envelope between code and state (template-built only;
        # chain-loaded _code_script already includes it).
        if built_from_template and self._inscription:
            script += build_inscription_envelope(
                self._inscription.content_type,
                self._inscription.data,
            )

        if self.artifact.state_fields:
            state_hex = serialize_state(self.artifact.state_fields, self._state)
            if state_hex:
                script += '6a'  # OP_RETURN
                script += state_hex

        return script

    def build_unlocking_script(self, method_name: str, args: list, witness_hex: str = '') -> str:
        """Build the unlocking script for a method call.

        ``witness_hex`` is the method's pre-encoded intent-witness pushes
        (``_build_intent_witness_hex``). N-412: the auto-injected
        ``_prevOutScript_<i>`` / ``_serialisedOutputs`` params are the LAST ABI
        params, so they go after the args and before the selector -- the slot
        the stateful unlock gives them too (after the preimage).
        """
        script = ''
        for arg in args:
            script += _encode_arg(arg)
        script += witness_hex

        public_methods = self._get_public_methods()
        if len(public_methods) > 1:
            method_index = -1
            for i, m in enumerate(public_methods):
                if m.name == method_name:
                    method_index = i
                    break
            if method_index < 0:
                raise ValueError(
                    f"build_unlocking_script: public method '{method_name}' not found"
                )
            script += _encode_script_number(method_index)

        return script

    def get_state(self) -> dict:
        """Return a copy of the current state."""
        return dict(self._state)

    def set_state(self, new_state: dict) -> None:
        """Update state values directly."""
        self._merge_state(new_state)

    def _merge_state(self, update: dict) -> None:
        """Apply ``update`` to the tracked state, FixedArray fields in grouped
        form only (F-0448).

        The scalar names of a field (``grid__0``) win over its grouped value in
        ``serialize_state`` and at the interpreter boundary, so a scalar kept
        from an earlier call would hide a grouped value written later. Scalars in
        ``update`` still win: they are folded into the grouped value.
        """
        merged = {**self._state, **update}
        for field in self.artifact.state_fields or []:
            fa = getattr(field, 'fixed_array', None)
            if not fa or not any(n in merged for n in fa['syntheticNames']):
                continue
            # _flatten_fixed_array_state refuses a grouped value of the wrong shape.
            flat = _flatten_fixed_array_state(merged, [field])
            merged[field.name] = _regroup_fixed_array_state(flat, [field])[field.name]
            for name in fa['syntheticNames']:
                merged.pop(name, None)
        self._state = merged

    # -- Ordinals --

    def with_inscription(self, inscription: Inscription) -> 'RunarContract':
        """Attach a 1sat ordinals inscription to this contract.

        The inscription envelope is injected into the locking script between
        the compiled code and the state section (if any). Once deployed, the
        inscription is immutable -- it persists identically across all state
        transitions.

        N-043 -- RAISES when the envelope would break the contract's own
        ``SIZE(_codePart)`` pin. A stateful contract with a variable-length
        state section carries an equality pin on the deployed code-part length,
        and the envelope lands INSIDE the code part (see
        ``_get_code_part_hex``). The compiler bakes that number before any
        inscription exists, so the pinned length and the real one differ by the
        envelope's size and every honest spend aborts at OP_VERIFY -- with the
        funds already committed. Refusing here turns a permanent, silent lock
        into a loud error before a single satoshi moves.
        """
        previous = self._inscription
        self._inscription = inscription
        try:
            self._assert_code_part_length_pin_honoured()
        except ValueError:
            self._inscription = previous
            raise
        return self

    def _assert_code_part_length_pin_honoured(self) -> None:
        """Verify that every equality ``verify_code_part_len`` pin the compiler
        baked into this artifact still describes the code part this contract
        produces.

        The check is the invariant itself, not a restatement of the compiler's
        derivation: it decodes the pinned number straight out of the code this
        contract really deploys and compares it to ``_get_code_part_hex()``. So
        it permits every combination that actually works -- a stateless
        contract or a fixed-size state layout carries no pin at all, and a
        deploy-time pin (N-051 ``code_part_len_slots``) is patched to the
        inscribed length -- and rejects only the shape that would lock funds:
        an exact compile-time pin that the envelope breaks.
        """
        # Decode from the built code: a deploy-time pin is patched there.
        pinned = decode_exact_code_part_len_pins(self._build_code_script())
        if not pinned:
            return
        actual = len(self._get_code_part_hex()) // 2
        for value in pinned:
            if value == actual:
                continue
            raise ValueError(
                f'RunarContract.with_inscription: {self.artifact.contract_name} pins '
                f'SIZE(_codePart) == {value}, but with this inscription attached the '
                f'code part is {actual} bytes. Deploying it would make every spend '
                f'fail OP_VERIFY and lock the contract\'s funds permanently. An '
                f'inscription cannot be attached to a stateful contract with a '
                f'variable-length state section: the envelope is part of the code '
                f'part, and its length is not known when the pin is compiled'
            )

    @property
    def inscription(self) -> Inscription | None:
        """Returns the current inscription, if any."""
        return self._inscription

    # -- Terminal method (prepare path) --

    def _prepare_terminal(
        self,
        method_name: str,
        resolved_args: list,
        provider: Provider,
        signer: Signer,
        opts: CallOptions,
        is_stateful: bool,
        parent_stateful: bool,
        needs_op_push_tx: bool,
        method_needs_change: bool,
        method_uses_code_part: bool,
        sig_indices: list[int],
        prevouts_indices: list[int],
        preimage_index: int,
        preimage_slots: list[int] | None,
        method_selector_hex: str,
        change_pkh_hex: str,
        contract_utxo: Utxo,
        witness_hex: str = '',
    ) -> PreparedCall:
        """Handle the terminal method code path for prepare_call."""
        # N-271: this builder lays out exactly one contract input (plus an
        # optional fee/funding input below) and never reads
        # opts.additional_contract_inputs -- accepting it here would
        # silently spend less than the caller asked for while reporting
        # success. Fail closed instead of dropping the extra UTXOs.
        if opts.additional_contract_inputs:
            raise ValueError(
                f"RunarContract.call({method_name}): additional_contract_inputs is only "
                "supported on the OP_PUSH_TX call path. Terminal calls spend the contract "
                "into a caller-supplied output set and take a single contract input."
            )

        # Normalize terminal outputs
        term_outputs = []
        for item in opts.terminal_outputs:
            if isinstance(item, TerminalOutput):
                term_outputs.append(item)
            elif isinstance(item, dict):
                term_outputs.append(TerminalOutput(
                    script_hex=item['scriptHex'] if 'scriptHex' in item else item['script_hex'],
                    satoshis=item['satoshis'],
                ))
            else:
                term_outputs.append(item)

        # Build placeholder unlocking script (witness_hex in its ABI slot,
        # before the selector -- N-412; the real unlock is built by
        # build_stateful_terminal_unlock below for stateful methods).
        if needs_op_push_tx:
            term_unlock_script = self._build_stateful_prefix('00' * 72, False) + \
                self.build_unlocking_script(method_name, resolved_args, witness_hex)
        else:
            term_unlock_script = self.build_unlocking_script(method_name, resolved_args, witness_hex)

        # Funding (and terminal fee) inputs are signed by funding_signer when
        # set (issue #134). The method's own Sig args stay with the connected
        # signer. Defaults to the connected signer.
        funding_signer = opts.funding_signer or signer

        # Resolve funding UTXOs for terminal methods
        funding_utxos = opts.funding_utxos or []

        # Terminal calls (auction close/claim/withdraw) typically assert
        # extractLocktime(preimage) >= deadline. Default 0 preserves legacy
        # behavior for contracts that don't check locktime.
        terminal_locktime = opts.locktime if opts.locktime is not None else 0

        # Sequence (issue #131): all-final inputs make nLockTime a consensus
        # no-op — when a non-zero locktime is set, default to 0xfffffffe so the
        # terminal method's extractLocktime assertion is actually enforced.
        term_sequence_hex = _to_le32(resolve_input_sequence(opts.locktime, opts.sequence))

        # Fee input (issue #118): a single plain P2PKH UTXO added BEFORE the
        # OP_PUSH_TX preimage is computed (so hashPrevouts covers it), consumed
        # entirely as fee — no change output. It sits at index 1, right after
        # the primary contract input, so the covenant's terminal output
        # assertions (which don't touch the input side) stay valid.
        fee_utxo = opts.fee_utxo

        # Build raw terminal transaction: contract input + optional fee input +
        # optional funding inputs, exact outputs.
        def build_terminal_tx(unlock: str) -> str:
            num_inputs = 1 + (1 if fee_utxo else 0) + len(funding_utxos)
            tx = ''
            tx += _to_le32(call_tx_version(self.artifact, method_name))
            tx += _encode_varint(num_inputs)
            # Input 0: contract UTXO
            tx += _reverse_hex(contract_utxo.txid)
            tx += _to_le32(contract_utxo.output_index)
            tx += _encode_varint(len(unlock) // 2)
            tx += unlock
            tx += term_sequence_hex
            # Fee input (unsigned placeholder; signed after tx is final)
            if fee_utxo:
                tx += _reverse_hex(fee_utxo.txid)
                tx += _to_le32(fee_utxo.output_index)
                tx += '00'  # empty scriptSig
                tx += term_sequence_hex
            # Funding inputs (unsigned placeholders)
            for fu in funding_utxos:
                tx += _reverse_hex(fu.txid)
                tx += _to_le32(fu.output_index)
                tx += '00'  # empty scriptSig
                tx += term_sequence_hex
            tx += _encode_varint(len(term_outputs))
            for out in term_outputs:
                tx += _to_le64(out.satoshis)
                tx += _encode_varint(len(out.script_hex) // 2)
                tx += out.script_hex
            tx += _to_le32(terminal_locktime)  # locktime
            return tx

        term_tx = build_terminal_tx(term_unlock_script)
        final_preimage = ''

        term_code_sep_idx = self._get_code_sep_index(self._find_method_index(method_name), preimage_slots)
        recorded_sig_sep = self._recorded_sig_separator(self._find_method_index(method_name), sig_indices)
        # Issue #123: terminal preimages also honour the declared @sighash mode.
        term_sig_hash_type = self._method_sig_hash_type(method_name)

        if is_stateful:
            # Build stateful terminal unlock with PLACEHOLDER user sigs
            def build_stateful_terminal_unlock(tx: str) -> tuple[str, str]:
                # N-253: preimage only -- the stateful unlock carries no OP_PUSH_TX signature.
                preimage = compute_op_push_tx_preimage(tx, 0, contract_utxo.script, contract_utxo.satoshis, term_code_sep_idx, term_sig_hash_type)
                # Keep placeholder Sig params (don't sign for primary)
                args_hex = ''
                for arg in resolved_args:
                    args_hex += _encode_arg(arg)
                # Terminal: 0 change
                change_hex = ''
                if method_needs_change and change_pkh_hex:
                    change_hex = encode_change_pkh(change_pkh_hex) + _encode_script_number(0)
                unlock = (
                    # F-0142: push _codePart exactly when the method uses it
                    # (issue #100 terminal var-length-state readers), as
                    # finalize_call and the TS reference do.
                    self._build_stateful_prefix('', method_uses_code_part) +
                    args_hex +
                    change_hex +
                    encode_push_data(preimage) +
                    witness_hex +
                    method_selector_hex
                )
                return unlock, preimage

            # First pass
            first_unlock, _ = build_stateful_terminal_unlock(term_tx)
            term_tx = build_terminal_tx(first_unlock)

            # Second pass
            final_unlock, preimage = build_stateful_terminal_unlock(term_tx)
            term_tx = insert_unlocking_script(term_tx, 0, final_unlock)
            final_preimage = preimage

        elif needs_op_push_tx or sig_indices:
            # Stateless terminal -- keep placeholder sigs
            # N-433: preimage only -- _build_stateful_prefix discards the signature.
            if needs_op_push_tx:
                preimage_hex = compute_op_push_tx_preimage(
                    term_tx, 0, contract_utxo.script, contract_utxo.satoshis, term_code_sep_idx,
                    term_sig_hash_type,
                )
                resolved_args[preimage_index] = preimage_hex

            # Don't sign Sig params -- keep 72-byte placeholders
            real_unlock = self.build_unlocking_script(method_name, resolved_args, witness_hex)
            if needs_op_push_tx:
                real_unlock = self._build_stateful_prefix('', False) + real_unlock
                tmp_tx = insert_unlocking_script(term_tx, 0, real_unlock)
                final_pre = compute_op_push_tx_preimage(
                    tmp_tx, 0, contract_utxo.script, contract_utxo.satoshis, term_code_sep_idx,
                    term_sig_hash_type,
                )
                resolved_args[preimage_index] = final_pre
                final_preimage = final_pre
                real_unlock = self._build_stateful_prefix('', False) + \
                    self.build_unlocking_script(method_name, resolved_args, witness_hex)
            term_tx = insert_unlocking_script(term_tx, 0, real_unlock)
            if not final_preimage and needs_op_push_tx:
                final_preimage = resolved_args[preimage_index]

        # F-0071: these outputs leave no change, so the rest of the inputs is
        # miner fee. Refuse a fee far above the estimate before anything is signed.
        fee_coins = ([fee_utxo] if fee_utxo else []) + list(funding_utxos)
        fee = (contract_utxo.satoshis + sum(u.satoshis for u in fee_coins)
               - sum(out.satoshis for out in term_outputs))
        if not opts.allow_high_fee and fee > TERMINAL_FEE_FLOOR_SATS:
            # The fee and funding inputs are still unsigned: 41 of their 148
            # bytes are in the tx.
            size_bytes = len(term_tx) // 2 + 107 * len(fee_coins)
            bound = terminal_fee_bound(size_bytes, provider.get_fee_rate())
            if not fee <= bound:
                raise ValueError(
                    f"RunarContract.prepare_call({method_name}): refusing to pay {fee} sats as miner fee; "
                    f"the limit for this {size_bytes}-byte transaction is {bound} sats. A call with "
                    f"terminal_outputs has no change output, so all input value above the outputs is fee. "
                    f"Add an output for the surplus, use smaller fee or funding coins, or set "
                    f"allow_high_fee to pay it."
                )

        # Sign the fee input (issue #118). Its BIP-143 P2PKH sighash covers only
        # hashPrevouts / hashOutputs / its own outpoint — NOT input 0's scriptSig
        # — so it stays valid even after finalize_call rewrites input 0. Owned by
        # funding_signer (composes with #134). The fee input sits at index 1,
        # right after the primary contract input.
        if fee_utxo:
            fee_input_idx = 1
            fee_sig = funding_signer.sign(
                term_tx, fee_input_idx, fee_utxo.script, fee_utxo.satoshis,
            )
            fee_pub_key = funding_signer.get_public_key()
            fee_unlock = encode_push_data(fee_sig) + encode_push_data(fee_pub_key)
            term_tx = insert_unlocking_script(term_tx, fee_input_idx, fee_unlock)

        # Sign the funding inputs (F-0071), which follow the optional fee input.
        # Same reasoning as the fee input: their BIP-143 sighash does not cover
        # input 0's scriptSig, and they belong to funding_signer (#134).
        funding_base_idx = 1 + (1 if fee_utxo else 0)
        for j, fu in enumerate(funding_utxos):
            fu_idx = funding_base_idx + j
            fu_sig = funding_signer.sign(term_tx, fu_idx, fu.script, fu.satoshis)
            fu_unlock = encode_push_data(fu_sig) + encode_push_data(funding_signer.get_public_key())
            term_tx = insert_unlocking_script(term_tx, fu_idx, fu_unlock)

        # Compute sighash from preimage (C19: the true BIP-143 digest external
        # signers must sign -- hash256(preimage), NOT sha256(preimage)).
        # D25: the ALL|FORKID digest when the covenant mode differs.
        sighash = self._user_sig_digest(
            final_preimage, term_tx, contract_utxo, term_code_sep_idx, term_sig_hash_type,
        )
        if recorded_sig_sep is not None:
            sighash = _user_sig_digest_at(term_tx, contract_utxo, recorded_sig_sep)
        elif not final_preimage and sig_indices:
            sighash = _no_covenant_user_sig_digest(
                self.artifact, method_name, term_tx, contract_utxo, term_code_sep_idx, parent_stateful,
            )

        return PreparedCall(
            sighash=sighash,
            preimage=final_preimage,
            tx_hex=term_tx,
            sig_indices=sig_indices,
            method_name=method_name,
            resolved_args=resolved_args,
            method_selector_hex=method_selector_hex,
            is_stateful=is_stateful,
            parent_stateful=parent_stateful,
            is_terminal=True,
            needs_op_push_tx=needs_op_push_tx,
            method_needs_change=method_needs_change,
            method_uses_code_part=method_uses_code_part,
            change_pkh_hex=change_pkh_hex,
            change_amount=0,
            method_needs_new_amount=False,
            new_amount=0,
            preimage_index=preimage_index,
            contract_utxo=contract_utxo,
            new_locking_script='',
            new_satoshis=0,
            has_multi_output=False,
            contract_outputs=[],
            code_sep_idx=term_code_sep_idx,
            sig_sep_idx=_sig_separator(recorded_sig_sep, term_code_sep_idx, parent_stateful),
            intent_witness_hex=witness_hex,
        )

    # -- Code separator helpers --

    def _get_code_part_hex(self) -> str:
        """Get the code part (code script without state).

        Includes the inscription envelope if one is attached -- this is required
        for stateful contracts where the on-chain hashOutputs verification
        includes the envelope as part of the codePart.
        """
        if self._code_script:
            return self._code_script
        code = self._build_code_script()
        if self._inscription:
            code += build_inscription_envelope(
                self._inscription.content_type,
                self._inscription.data,
            )
        return code

    def _adjust_code_sep_offset(self, base_offset: int) -> int:
        """Adjust code separator byte offset for constructor arg and codeSepIndex
        slot substitution. Both slot types replace OP_0 (1 byte) with encoded
        push data, shifting subsequent byte offsets."""
        shift = 0
        if self.artifact.constructor_slots:
            for slot in self.artifact.constructor_slots:
                if slot.byte_offset < base_offset:
                    encoded = _encode_arg(self._resolve_constructor_arg(slot.param_index))
                    shift += len(encoded) // 2 - 1  # encoded bytes minus 1-byte placeholder
        # Account for codeSepIndex slot expansions
        for template_offset, adjusted_value in self._resolved_code_sep_slot_values():
            if template_offset < base_offset:
                encoded = _encode_script_number(adjusted_value)
                shift += len(encoded) // 2 - 1
        return base_offset + shift

    def _resolved_code_sep_slot_values(self) -> list[tuple[int, int]]:
        """Resolve the adjusted codeSep index values for all codeSepIndex slots,
        processing them in ascending template byte-offset order so that each
        slot's value correctly accounts for earlier slots' expansions."""
        if not self.artifact.code_sep_index_slots:
            return []
        # Sort by template byte offset ascending (left-to-right in the script)
        sorted_slots = sorted(self.artifact.code_sep_index_slots, key=lambda s: s.byte_offset)
        result: list[tuple[int, int]] = []
        for slot in sorted_slots:
            # Compute the fully-adjusted codeSep index: constructor expansion +
            # expansion from earlier codeSepIndex slots that precede this slot's codeSepIndex.
            shift = 0
            if self.artifact.constructor_slots:
                for cs in self.artifact.constructor_slots:
                    if cs.byte_offset < slot.code_sep_index:
                        encoded = _encode_arg(self._resolve_constructor_arg(cs.param_index))
                        shift += len(encoded) // 2 - 1
            for prev_offset, prev_value in result:
                if prev_offset < slot.code_sep_index:
                    prev_encoded = _encode_script_number(prev_value)
                    shift += len(prev_encoded) // 2 - 1
            result.append((slot.byte_offset, slot.code_sep_index + shift))
        return result

    def _recorded_separator(
        self, method_index: int, param_type: str, slots: list[int] | None = None,
    ) -> int | None:
        """F-0204 / F-0250: the ``script_code_params`` separator that all of the
        method's params of ``param_type`` share, or None when the artifact
        records none. When they do not share one: raises if a single digest cannot
        cover them, which for Sigs means that every path in ``script_code_paths``
        checks two parts. Otherwise a spend takes one of the other paths: the
        result is the part they share, or None when it depends on the branch,
        which the SDK cannot see. ``slots`` limits this to the params at these arg
        indices (the params the SDK supplies itself come after the user's, so an
        arg index is a param index)."""
        public = self._get_public_methods()
        if not self.artifact.script_code_params or not 0 <= method_index < len(public):
            return None
        method = public[method_index]
        names = {
            p.name for i, p in enumerate(method.params)
            if p.type == param_type and (slots is None or i in slots)
        }
        parts = {
            e['param']: e['separator'] for e in self.artifact.script_code_params
            if e['method'] == method.name and e['param'] in names
        }
        separators = set(parts.values())
        if not separators:
            return None
        if len(separators) > 1 or -2 in separators:
            needed = [
                {parts[p] for p in path['params'] if p in parts}
                for path in self.artifact.script_code_paths or []
                if path['method'] == method.name
            ]
            single = [n for n in needed if len(n) <= 1]
            if param_type == 'Sig' and -2 not in separators and single:
                return next(iter(single[0]), None) if all(n == single[0] for n in single) else None
            raise ValueError(
                f"RunarContract: method '{method.name}' checks its {param_type} params against more than one part of the "
                f"locking script (before and after an OP_CODESEPARATOR), so no single digest covers them; "
                f"refusing to build the call (F-0204)"
            )
        return separators.pop()

    def _separator_offset(self, position: int) -> int:
        """Byte offset, in the deployed script, of the separator at this position
        in ``code_separator_indices``."""
        if self._code_script:
            offsets = _find_codesep_offsets(self._code_script)
            if 0 <= position < len(offsets):
                return offsets[position]
        elif 0 <= position < len(self.artifact.code_separator_indices or []):
            return self._adjust_code_sep_offset(self.artifact.code_separator_indices[position])
        raise ValueError(
            f"RunarContract: scriptCodeParams names OP_CODESEPARATOR {position}, which the script does not have (F-0204)"
        )

    def _recorded_sig_separator(self, method_index: int, sig_indices: list[int]) -> int | None:
        """The separator offset whose following script part the user Sigs at
        ``sig_indices`` cover (-1 = the whole script), or None when the artifact
        records none or there is no Sig to sign."""
        if not sig_indices:
            return None
        position = self._recorded_separator(method_index, 'Sig', sig_indices)
        return position if position is None or position == -1 else self._separator_offset(position)

    def _sig_subscript(self, script: str, method_index: int, sig_index: int, fallback: int) -> str:
        """The part of ``script`` that the Sig at arg index ``sig_index`` covers:
        the one recorded for it, else what follows the separator at ``fallback``
        (-1 = the whole script)."""
        own = self._recorded_sig_separator(method_index, [sig_index])
        start = ((fallback if own is None else own) + 1) * 2
        return script[start:] if start <= len(script) else script

    def _get_code_sep_index(self, method_index: int, preimage_slots: list[int] | None = None) -> int:
        """Get the byte offset of the OP_CODESEPARATOR the method's covenant
        preimage starts after, or -1 if none.

        F-0250: the artifact's ``script_code_params`` names it. The lookup by
        method index below is for artifacts without that field:
        ``code_separator_indices`` has one entry per emitted separator, not one
        per method. ``preimage_slots``: see ``_recorded_separator``.

        When ``_code_script`` is set (the contract is loaded from chain, or the
        deploy script has already been built from real constructor args), walk
        the actual script and return the true on-chain byte position. This is
        required because ``from_txid`` populates constructor args with dummy
        placeholders — the real arg bytes are already baked into the on-chain
        locking script — so ``_adjust_code_sep_offset`` computes a shift of zero
        and returns the wrong offset whenever the OP_CODESEPARATOR sits after
        constructor slots that expand at deploy time (e.g. PubKey args = 1 → 34
        bytes). The symptom of using the wrong offset is NULLFAIL at OP_CHECKSIG
        for terminal methods.

        Falls back to the legacy template-adjusted offset for synthetic /
        unit-test paths that have no ``_code_script`` available.
        """
        recorded = self._recorded_separator(method_index, 'SigHashPreimage', preimage_slots)
        if recorded is not None:
            return self._separator_offset(recorded)
        if self._code_script:
            if self.artifact.code_separator_indices:
                real_offsets = _find_codesep_offsets(self._code_script)
                if 0 <= method_index < len(self.artifact.code_separator_indices) and method_index < len(real_offsets):
                    return real_offsets[method_index]
            if self.artifact.code_separator_index is not None:
                real_offsets = _find_codesep_offsets(self._code_script)
                if real_offsets:
                    return real_offsets[0]

        if self.artifact.code_separator_indices and 0 <= method_index < len(self.artifact.code_separator_indices):
            return self._adjust_code_sep_offset(self.artifact.code_separator_indices[method_index])
        if self.artifact.code_separator_index is not None:
            return self._adjust_code_sep_offset(self.artifact.code_separator_index)
        return -1

    def _preimage_script(self, method_name: str, param: str, tail: str) -> str:
        """The script the preimage param ``param`` of ``method_name`` carries: the
        code part and ``tail``, from after the OP_CODESEPARATOR the method checks it
        at. Raises when the artifact does not say which one that is. The lookup by
        method index is for artifacts without ``script_code_params``. It can name
        the wrong separator when there are more than one per method (stateful) or
        one in all (stateless)."""
        artifact = self.artifact
        methods = self._get_public_methods()
        index = next((i for i, m in enumerate(methods) if m.name == method_name), None)
        if index is None:
            raise ValueError(f"the artifact has no public method '{method_name}'")
        slots = [i for i, p in enumerate(methods[index].params) if p.name == param]
        stateful = (
            artifact.parent_class == 'StatefulSmartContract' if artifact.parent_class else bool(artifact.state_fields)
        )
        if self._recorded_separator(index, 'SigHashPreimage', slots) is None and (
            artifact.script_code_params
            or len(artifact.code_separator_indices or []) > (len(methods) if stateful else 1)
        ):
            raise ValueError(
                f"the artifact does not record which part of the script '{method_name}' checks '{param}' against"
                '; compile the contract again with a current compiler'
            )
        return (self._get_code_part_hex() + tail)[(self._get_code_sep_index(index, slots) + 1) * 2:]

    def _has_code_separator(self) -> bool:
        return self.artifact.code_separator_index is not None or bool(self.artifact.code_separator_indices)

    def _build_stateful_prefix(self, op_sig_hex: str, needs_code_part: bool) -> str:
        """Build prefix: optionally _codePart.

        BUG-100 fix: the OP_PUSH_TX signature is now derived on-chain from the
        preimage (see codegen _emit_check_preimage_binding), so NO signature is
        pushed here — the unlocking script carries only _codePart (if needed) and
        the preimage. The op_sig_hex parameter is retained for call-site
        compatibility but ignored.
        """
        del op_sig_hex  # no longer pushed; signature derived on-chain
        prefix = ''
        if needs_code_part and self._has_code_separator():
            prefix += encode_push_data(self._get_code_part_hex())
        return prefix

    def _find_method_index(self, name: str) -> int:
        """Find the index of a public method by name."""
        public_methods = self._get_public_methods()
        for i, m in enumerate(public_methods):
            if m.name == name:
                return i
        return 0

    # -- Private helpers --

    def _resolve_constructor_arg(self, param_index: int):
        """N-223: shared out-of-range guard for every ``_constructor_args[param_index]``
        read in this file. The constructor only checks
        ``len(constructor_args) == len(abi.constructor.params)`` -- it never
        cross-checks that every ``ConstructorSlot.param_index`` actually falls
        within that range. Before this fix, ``_build_code_script``,
        ``_adjust_code_sep_offset``, and ``_resolved_code_sep_slot_values``
        each indexed ``self._constructor_args`` directly: a malformed or
        hostile artifact's out-of-range ``param_index`` crashed with a raw
        Python ``IndexError`` instead of a named error (this item's brief:
        "Go/Rust/Zig/Python crash with a raw index error"). A negative index
        is rejected too -- Python's ``list[-1]`` means "from the end", which
        would otherwise silently read the WRONG real arg rather than failing
        at all.
        """
        if param_index < 0 or param_index >= len(self._constructor_args):
            raise ValueError(
                f'RunarContract: constructorSlots entry for {self.artifact.contract_name} has '
                f'out-of-range paramIndex {param_index} (constructorArgs has '
                f'{len(self._constructor_args)} entries)'
            )
        return self._constructor_args[param_index]

    def _build_code_script(self) -> str:
        script = self.artifact.script

        has_constructor_slots = bool(self.artifact.constructor_slots)
        has_code_sep_slots = bool(self.artifact.code_sep_index_slots)
        # F-0141: a code_part_len_slots-only artifact still needs its length
        # pins patched; skipping this block deployed the template placeholder
        # and made every spend fail (matches Java ContractScript.buildCodeScript).
        has_code_part_len_slots = bool(self.artifact.code_part_len_slots)

        if has_constructor_slots or has_code_sep_slots or has_code_part_len_slots:
            # Build a unified list of all template slot substitutions, then
            # process them in descending byte-offset order so each splice
            # doesn't invalidate the positions of earlier (higher-offset) entries.
            subs: list[tuple[int, str]] = []

            # Constructor arg slots: replace OP_0 placeholder with encoded arg
            if has_constructor_slots:
                for slot in self.artifact.constructor_slots:
                    subs.append((
                        slot.byte_offset,
                        _encode_arg(self._resolve_constructor_arg(slot.param_index)),
                    ))

            # CodeSepIndex slots: replace OP_0 placeholder with encoded adjusted
            # codeSeparatorIndex.
            if has_code_sep_slots:
                resolved = self._resolved_code_sep_slot_values()
                for template_offset, adjusted_value in resolved:
                    subs.append((
                        template_offset,
                        _encode_script_number(adjusted_value),
                    ))

            # Sort descending by byte offset and apply
            subs.sort(key=lambda s: s[0], reverse=True)
            for byte_offset, encoded in subs:
                hex_offset = byte_offset * 2
                script = script[:hex_offset] + encoded + script[hex_offset + 2:]

            # N-051: the deploy-time code-part length pins. The inscription
            # envelope, when present, is part of `_codePart` (see
            # _get_code_part_hex).
            envelope_len = 0
            if self._inscription:
                envelope_len = len(build_inscription_envelope(
                    self._inscription.content_type,
                    self._inscription.data,
                )) // 2
            script = patch_code_part_len_slots(
                self.artifact, script, subs, len(script) // 2 + envelope_len,
            )
        # R84: no fallback append for args without a constructor slot. A
        # ctor arg with no corresponding constructor_slots entry means the
        # property it initializes was eliminated by DCE (never read by any
        # surviving method), so there is no placeholder in the compiled
        # template for it to fill -- appending it would deploy a script that
        # is not the one the compiler produced (and fails the consensus
        # clean-stack rule on spend; see packages/runar-sdk's
        # n013-dce-eliminated-ctor-args.test.ts). Matches the Java SDK,
        # which never had this fallback.

        return script

    def _find_method(self, name: str):
        for m in self.artifact.abi.methods:
            if m.name == name and m.is_public:
                return m
        return None

    def _get_public_methods(self):
        return [m for m in self.artifact.abi.methods if m.is_public]

    def _user_sig_digest(
        self,
        covenant_preimage: str,
        tx_hex: str,
        utxo: Utxo,
        code_sep_idx: int,
        sig_hash_type: int,
    ) -> str:
        """D25: the digest an external signer signs for a user ``Sig``
        argument (TS ``userSigDigest``). User signatures are ALL|FORKID (the
        byte every signer appends), so when the method's covenant preimage is
        built under another mode (SIGHASH_SINGLE is the default for a
        mutate-only contract) the digest is recomputed over the same tx,
        subscript and code separator under ALL|FORKID. The covenant's own
        preimage (``PreparedCall.preimage``) is unchanged.
        """
        if not covenant_preimage:
            return ''
        if sig_hash_type == 0x41:
            return _compute_bip143_sighash(covenant_preimage)
        preimage = compute_op_push_tx_preimage(
            tx_hex, 0, utxo.script, utxo.satoshis, code_sep_idx, 0x41,
        )
        return _compute_bip143_sighash(preimage)

    def _method_sig_hash_type(self, method_name: str) -> int:
        """Issue #123: resolve the BIP-143 sighash type for ``method_name`` from
        the ABI (default 0x41 = ALL|FORKID). Drives both the OP_PUSH_TX binding
        derivation and the SDK-built BIP-143 preimage so they commit to the same
        fields the on-chain covenant expects.
        """
        for m in self.artifact.abi.methods:
            if m.name == method_name:
                return m.sig_hash_type if m.sig_hash_type is not None else 0x41
        return 0x41


# ---------------------------------------------------------------------------
# Argument encoding
# ---------------------------------------------------------------------------

def _revive_json_value(value, field_type: str):
    """Revive a value that may have been serialized as a BigInt string ("0n")
    when the artifact JSON was loaded without a custom reviver."""
    if isinstance(value, str) and field_type in ('bigint', 'int'):
        if value.endswith('n'):
            return int(value[:-1])
        return int(value)
    return value


def _unwrap_fixed_array_leaf_type(type_str: str) -> str:
    """Return the innermost scalar type of a nested FixedArray string."""
    current = type_str.strip()
    while current.startswith("FixedArray<"):
        inner = current[len("FixedArray<"):-1]
        depth = 0
        split_at = -1
        for i in range(len(inner) - 1, -1, -1):
            ch = inner[i]
            if ch == ">":
                depth += 1
            elif ch == "<":
                depth -= 1
            elif ch == "," and depth == 0:
                split_at = i
                break
        if split_at < 0:
            return current
        current = inner[:split_at].strip()
    return current


def _deep_revive(value, leaf_type: str):
    """Revive nested arrays of bigint strings to Python ints."""
    if isinstance(value, list):
        return [_deep_revive(v, leaf_type) for v in value]
    return _revive_json_value(value, leaf_type)


def _flatten_fixed_array_state(state: dict, state_fields: list) -> dict:
    """Expand grouped FixedArray state into synthetic scalar leaves.

    The ANF interpreter only knows the expanded scalar property names
    (``board__0..board__8``). Callers keep the user-facing grouped form
    (``board = [...]``) so we have to flatten on the way in.
    """
    out = dict(state)
    if not state_fields:
        return out
    for field in state_fields:
        fa = getattr(field, 'fixed_array', None)
        if not fa:
            continue
        value = state.get(field.name)
        if not isinstance(value, (list, tuple)):
            continue
        dims = _parse_fixed_array_dims(field.type)
        _check_fixed_array_shape(value, dims, field.name)
        flat = _flatten_nested(value, dims)
        synthetic_names = fa['syntheticNames']
        for i, synth in enumerate(synthetic_names):
            if synth not in out:
                out[synth] = flat[i]
    return out


def _regroup_fixed_array_state(state: dict, state_fields: list) -> dict:
    """Rebuild grouped FixedArray entries from synthetic scalar leaves."""
    out = dict(state)
    if not state_fields:
        return out
    for field in state_fields:
        fa = getattr(field, 'fixed_array', None)
        if not fa:
            continue
        synthetic_names = fa['syntheticNames']
        flat: list = [None] * len(synthetic_names)
        saw_any = False
        for i, synth in enumerate(synthetic_names):
            if synth in out:
                flat[i] = out[synth]
                saw_any = True
        if not saw_any:
            continue
        prior = state.get(field.name)
        dims = _parse_fixed_array_dims(field.type)
        if isinstance(prior, (list, tuple)):
            prior_flat = _flatten_nested(prior, dims)
            for i in range(len(flat)):
                if flat[i] is None:
                    flat[i] = prior_flat[i]
        rebuilt, _ = _regroup_nested(flat, dims)
        out[field.name] = rebuilt
    return out


# Constructor param types whose arg is spliced into the locking script as a push
# of hex-decoded bytes.
_BYTE_STRING_CTOR_TYPES = frozenset({
    'ByteString', 'PubKey', 'Sig', 'Addr', 'Ripemd160', 'Sha256',
    'Point', 'P256Point', 'P384Point', 'SigHashPreimage',
})


def _check_byte_string_ctor_args(artifact: RunarArtifact, args: list) -> list:
    """N-329 / N-330: a ByteString-family constructor arg must be an
    even-length hex string or raw bytes (``bytes`` / ``bytearray``).
    ``_encode_arg`` treats every string as hex, so raw text (e.g. 20 raw Addr
    bytes) was emitted as a push header followed by non-hex text, and its
    ``str(value)`` fallback turned ``None`` into ``"None"``: corrupt locking
    scripts with no error. Raw bytes are converted to their hex string (so the
    script and any state built from the arg agree); every other kind is
    refused. Returns the (possibly rewritten) args; the input is not mutated.
    Same diagnostic in the TS/Go/Python/Ruby/Java/Rust tiers; Zig returns an
    error tag.
    """
    out = list(args)
    for i, (param, arg) in enumerate(zip(artifact.abi.constructor_params, args)):
        leaf_type = _unwrap_fixed_array_leaf_type(param.type)
        if leaf_type not in _BYTE_STRING_CTOR_TYPES:
            continue
        is_fixed_array = bool(getattr(param, 'fixed_array', None))

        def refuse():
            raise InvalidConstructorArgError(
                f"RunarContract: constructor arg '{param.name}' ({param.type}) "
                f"of {artifact.contract_name} must be an even-length hex string"
            )

        def width(h):
            # N-073: a fixed-width type must have its declared width (N-045).
            try:
                check_fixed_width_value(h, leaf_type, f"RunarContract: constructor arg '{param.name}'")
            except ValueError as e:
                raise InvalidConstructorArgError(str(e)) from None
            return h

        def norm(v):
            if isinstance(v, str):
                return width(v) if is_hex_bytes(v) else refuse()
            if isinstance(v, (bytes, bytearray)):
                return width(bytes(v).hex())
            if is_fixed_array and isinstance(v, (list, tuple)):
                return [norm(x) for x in v]
            return refuse()

        out[i] = norm(arg)
    return out


# F-0162: param types whose arg is encoded as a Script number / as OP_0 or OP_1.
_NUMERIC_ARG_TYPES = frozenset({'bigint', 'int', 'RabinSig', 'RabinPubKey'})
_BOOLEAN_ARG_TYPES = frozenset({'boolean', 'bool'})


def _typed_arg_problem(type_: str, value, refuse_none_all: bool) -> str | None:
    """F-0162: check a constructor / method arg against its numeric or
    boolean ABI type. ``_encode_arg`` dispatches on the value, not the type,
    and treats every ``str`` as hex: the decimal string ``"800001"`` for a
    bigint deadline was baked as 03 80 00 01 (65664), a decimal Rabin modulus
    string became raw bytes, and ``None`` became the text ``"None"``. A
    numeric param takes an ``int``, a boolean param a ``bool`` (bool/int
    cross-typing is byte-identical and left alone); str, bytes, None, float
    and everything else is refused, never parsed. With ``refuse_none_all``,
    None is refused for every type (callers that auto-resolve None slots run
    this after resolving them). FixedArray leaves are checked one by one.
    Returns the problem, or None. Same rule in all seven SDKs.
    """
    leaf = _unwrap_fixed_array_leaf_type(type_)
    fixed_array = type_.strip().startswith('FixedArray<')

    def check(v):
        if fixed_array and isinstance(v, (list, tuple)):
            for x in v:
                p = check(x)
                if p is not None:
                    return p
            return None
        if leaf in _NUMERIC_ARG_TYPES:
            return None if isinstance(v, int) else (
                'must be an integer (int), not a string or other value')
        if leaf in _BOOLEAN_ARG_TYPES:
            return None if isinstance(v, int) else 'must be a boolean, not a string or other value'
        if refuse_none_all and v is None:
            return 'must not be None'
        return None

    return check(value)


# D12 PQ-F1: public-key length each post-quantum verifier splits its pk operand
# at (WOTS+: pubSeed(32) || pkRoot(32); SLH-DSA: PK.seed(n) || PK.root(n)).
_PQ_PUBKEY_BYTES = {
    'verifyWOTS': 64,
    'verifyWOTSPlus': 104,
    'verifySLHDSA_SHA2_128s': 32, 'verifySLHDSA_SHA2_128f': 32,
    'verifySLHDSA_SHA2_192s': 48, 'verifySLHDSA_SHA2_192f': 48,
    'verifySLHDSA_SHA2_256s': 64, 'verifySLHDSA_SHA2_256f': 64,
}


def _pq_pub_key_params_from_anf(anf: dict, ctor_names: list[str]) -> list[dict]:
    """``pqPubKeyParams`` derived from an artifact's ANF exactly as the
    compilers do (packages/runar-ir-schema/src/pq-pubkey.ts): every method,
    nested if / loop bodies, ``@ref:`` aliases, pk = the verifier call's third
    arg, kept to constructor params, deduplicated, sorted by (index, scheme)."""
    out: list[dict] = []
    seen: set = set()
    for m in (anf or {}).get('methods', []):
        prop_of: dict = {}

        def walk(bindings: list) -> None:
            for b in bindings or []:
                v = b.get('value') or {}
                kind = v.get('kind')
                if kind == 'load_prop' and isinstance(v.get('name'), str):
                    prop_of[b.get('name')] = v['name']
                elif kind == 'load_const':
                    c = v.get('value')
                    if isinstance(c, str) and c.startswith('@ref:') and c[5:] in prop_of:
                        prop_of[b.get('name')] = prop_of[c[5:]]
                elif kind == 'call' and v.get('func') in _PQ_PUBKEY_BYTES:
                    args = v.get('args') or []
                    prop = prop_of.get(args[2]) if len(args) > 2 else None
                    if prop is not None and prop in ctor_names and (prop, v['func']) not in seen:
                        seen.add((prop, v['func']))
                        out.append({'index': ctor_names.index(prop), 'name': prop,
                                    'scheme': v['func'], 'length': _PQ_PUBKEY_BYTES[v['func']]})
                for nested in ('then', 'else', 'body'):
                    if isinstance(v.get(nested), list):
                        walk(v[nested])

        walk(m.get('body'))
    out.sort(key=lambda e: (e['index'], e['scheme']))
    return out


def _check_pq_pubkey_ctor_args(artifact: RunarArtifact, args: list) -> None:
    """PQ-F1: refuse a constructor arg that feeds a WOTS+ / SLH-DSA verifier's
    public key directly when it has the wrong length. The compiled verifier
    splits the key at fixed offsets, so a wrong-length key deploys an output
    that refuses the owner's valid signature forever. The params come from the
    artifact's ``pqPubKeyParams`` (stateless artifacts included); an artifact
    that predates the field falls back to the same walk over its ANF (stateful
    only). A hash-committed key cannot be checked. Same message in all seven
    SDKs."""
    params = artifact.pq_pub_key_params
    if params is None:
        if not artifact.anf:
            return
        params = _pq_pub_key_params_from_anf(
            artifact.anf, [p.name for p in artifact.abi.constructor_params])
    for p in params:
        idx = p['index']
        arg = args[idx] if 0 <= idx < len(args) else None
        if not isinstance(arg, str) or len(arg) % 2 != 0:
            continue
        got = len(arg) // 2
        if got != p['length']:
            raise InvalidConstructorArgError(
                f"RunarContract: constructor arg '{p['name']}' is the {p['scheme']} public key and must be "
                f"exactly {p['length']} bytes, got {got}. A locking script built from it would refuse every "
                "valid signature, so the output could never be spent (PQ-F1)"
            )


def _flatten_fixed_array_args(args: list, abi_params: list) -> list:
    """Expand grouped FixedArray constructor args to positional leaves."""
    out: list = []
    for i, value in enumerate(args):
        param = abi_params[i] if i < len(abi_params) else None
        if (
            param is not None
            and getattr(param, 'fixed_array', None)
            and isinstance(value, (list, tuple))
        ):
            dims = _parse_fixed_array_dims(param.type)
            if dims:
                out.extend(_flatten_nested(value, dims))
            else:
                out.extend(list(value))
        else:
            out.append(value)
    return out


def _normalize_witness_bytes(value) -> str:
    """Normalize a witness-value input (hex string or bytes-like) into a
    lowercase hex string suitable for ``encode_push_data``. Hex inputs may
    optionally carry a ``0x`` prefix and any casing.
    """
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if not isinstance(value, str):
        raise TypeError(
            f"witness value: expected str or bytes-like, got {type(value).__name__}"
        )
    h = value
    if h.startswith(('0x', '0X')):
        h = h[2:]
    if len(h) % 2 != 0:
        raise ValueError(
            f"witness value: hex string must have even length (got {len(h)})"
        )
    try:
        int(h, 16) if h else None
    except ValueError as exc:
        raise ValueError("witness value: invalid hex characters") from exc
    return h.lower()


def _is_finalize_signature(sig) -> bool:
    if is_empty_sig(sig):
        return True
    if isinstance(sig, str) and is_hex_bytes(sig):
        sig = bytes.fromhex(sig)
    return isinstance(sig, bytes) and is_checksig_format_or_empty(sig)


def _encode_arg(value) -> str:
    if is_empty_sig(value):
        # OP_0 — empty signature push for the failing OR-CHECKSIG branch (#106).
        return '00'
    if isinstance(value, bool):
        return '51' if value else '00'
    if isinstance(value, int):
        return _encode_script_number(value)
    if isinstance(value, str):
        return encode_push_data(value)
    if isinstance(value, bytes):
        return encode_push_data(value.hex())
    if value is None:
        # F-0451: str(None) would be pushed as if "None" were hex.
        raise ValueError('_encode_arg: None has no script encoding; pass an explicit value')
    return encode_push_data(str(value))


def _extract_all_prevouts(tx_hex: str) -> str:
    """Extract all input outpoints (txid+vout, 36 bytes each) from a raw tx hex."""
    raw = bytes.fromhex(tx_hex)
    offset = 4  # skip version
    input_count, varint_size = _read_varint(raw, offset)
    offset += varint_size
    prevouts = ''
    for _ in range(input_count):
        prevouts += raw[offset:offset + 36].hex()
        offset += 36  # txid + vout
        script_len, vs = _read_varint(raw, offset)
        offset += vs + script_len + 4  # scriptSig + sequence
    return prevouts


def _read_varint(data: bytes, offset: int) -> tuple[int, int]:
    """Read a Bitcoin varint. Returns (value, bytes_consumed)."""
    first = data[offset]
    if first < 0xFD:
        return first, 1
    elif first == 0xFD:
        return int.from_bytes(data[offset + 1:offset + 3], 'little'), 3
    elif first == 0xFE:
        return int.from_bytes(data[offset + 1:offset + 5], 'little'), 5
    else:
        return int.from_bytes(data[offset + 1:offset + 9], 'little'), 9


def _build_named_args(user_params: list, resolved_args: list) -> dict:
    """Map positional resolved_args to a dict keyed by parameter name."""
    result: dict = {}
    for i, param in enumerate(user_params):
        if i < len(resolved_args):
            result[param.name] = resolved_args[i]
    return result


def _find_codesep_offsets(script_hex: str) -> list[int]:
    """Walk a hex-encoded script and return the byte offsets of every
    OP_CODESEPARATOR (0xab) that sits at a real opcode boundary (i.e. not inside
    push-data). Correctly skips all BSV push opcodes (0x01..0x4b,
    OP_PUSHDATA1/2/4).

    Used by ``_get_code_sep_index`` to recover the true on-chain byte offsets
    when the in-memory constructor args don't reflect what was actually baked
    into the locking script (e.g. after ``from_txid`` populates dummy
    placeholders).
    """
    out: list[int] = []
    off = 0
    n = len(script_hex)

    def _b(i: int) -> int:
        try:
            return int(script_hex[i:i + 2], 16)
        except ValueError:
            return 0

    while off + 2 <= n:
        op = _b(off)
        byte_pos = off // 2
        if op == 0xAB:
            out.append(byte_pos)
            off += 2
        elif 0x01 <= op <= 0x4B:
            off += 2 + op * 2
        elif op == 0x4C:
            if off + 4 > n:
                break
            push_len = _b(off + 2)
            off += 4 + push_len * 2
        elif op == 0x4D:
            if off + 6 > n:
                break
            lo = _b(off + 2)
            hi = _b(off + 4)
            push_len = lo | (hi << 8)
            off += 6 + push_len * 2
        elif op == 0x4E:
            if off + 10 > n:
                break
            b0 = _b(off + 2)
            b1 = _b(off + 4)
            b2 = _b(off + 6)
            b3 = _b(off + 8)
            push_len = b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
            off += 10 + push_len * 2
        else:
            off += 2
    return out


def _encode_script_number(n: int) -> str:
    """Encode an integer as a Bitcoin Script opcode or push data."""
    if n == 0:
        return '00'  # OP_0
    if 1 <= n <= 16:
        return f'{0x50 + n:02x}'
    if n == -1:
        return '4f'  # OP_1NEGATE

    negative = n < 0
    abs_val = abs(n)

    result_bytes = []
    while abs_val > 0:
        result_bytes.append(abs_val & 0xFF)
        abs_val >>= 8

    if result_bytes[-1] & 0x80:
        result_bytes.append(0x80 if negative else 0x00)
    elif negative:
        result_bytes[-1] |= 0x80

    data_hex = bytes(result_bytes).hex()
    return encode_push_data(data_hex)
