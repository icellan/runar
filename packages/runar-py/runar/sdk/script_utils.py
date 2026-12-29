"""Script utilities — constructor arg extraction and artifact matching.

Ports extractConstructorArgs() and matchesArtifact() from the TypeScript SDK.
"""

from __future__ import annotations

from runar.sdk.errors import MalformedScriptError
from runar.sdk.ordinals import find_inscription_envelope
from runar.sdk.types import RunarArtifact
from runar.sdk.state import find_last_op_return


# ---------------------------------------------------------------------------
# Script element reading
# ---------------------------------------------------------------------------

def _need(hex_str: str, offset: int, chars: int, what: str) -> None:
    """Raise :class:`MalformedScriptError` unless ``chars`` hex chars are
    available from ``offset`` (F-238). Mirrors the Java tier's
    ``ScriptUtils.need`` guard -- the pattern already used for the on-chain
    state-section reader, applied here to the push-data reader used by
    constructor-arg extraction and artifact matching.
    """
    if offset + chars > len(hex_str):
        remaining = max(0, len(hex_str) - offset)
        raise MalformedScriptError(
            f"_read_script_element: truncated script -- {what} runs past the end "
            f"(needs {chars // 2} byte(s) at hex offset {offset}, only {remaining // 2} remain)"
        )


def _read_script_element(
    hex_str: str, offset: int
) -> tuple[str, int, int]:
    """Read a single script element at the given hex offset.

    Returns (data_hex, total_hex_chars, opcode).

    Raises :class:`MalformedScriptError` (F-238) if the opcode byte itself,
    an OP_PUSHDATA1/2/4 length prefix, or the declared push payload runs past
    the end of ``hex_str`` -- a provider-supplied script is untrusted input,
    and a truncated push must never come back as a short, silently-wrong
    ``data_hex`` (it would also desynchronise every later slot's offset in
    the caller's walk).
    """
    _need(hex_str, offset, 2, 'push opcode')
    try:
        opcode = int(hex_str[offset:offset + 2], 16)
    except ValueError as exc:
        raise MalformedScriptError(
            f"_read_script_element: non-hex byte at hex offset {offset}"
        ) from exc

    if opcode == 0x00:
        return '', 2, opcode
    if 0x01 <= opcode <= 0x4B:
        data_len = opcode * 2
        _need(hex_str, offset, 2 + data_len, 'push payload')
        return hex_str[offset + 2:offset + 2 + data_len], 2 + data_len, opcode
    if opcode == 0x4C:
        _need(hex_str, offset, 4, 'OP_PUSHDATA1 length prefix')
        length = int(hex_str[offset + 2:offset + 4], 16)
        data_len = length * 2
        _need(hex_str, offset, 4 + data_len, 'OP_PUSHDATA1 payload')
        return hex_str[offset + 4:offset + 4 + data_len], 4 + data_len, opcode
    if opcode == 0x4D:
        _need(hex_str, offset, 6, 'OP_PUSHDATA2 length prefix')
        lo = int(hex_str[offset + 2:offset + 4], 16)
        hi = int(hex_str[offset + 4:offset + 6], 16)
        length = lo | (hi << 8)
        data_len = length * 2
        _need(hex_str, offset, 6 + data_len, 'OP_PUSHDATA2 payload')
        return hex_str[offset + 6:offset + 6 + data_len], 6 + data_len, opcode
    if opcode == 0x4E:
        _need(hex_str, offset, 10, 'OP_PUSHDATA4 length prefix')
        b0 = int(hex_str[offset + 2:offset + 4], 16)
        b1 = int(hex_str[offset + 4:offset + 6], 16)
        b2 = int(hex_str[offset + 6:offset + 8], 16)
        b3 = int(hex_str[offset + 8:offset + 10], 16)
        length = b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
        data_len = length * 2
        _need(hex_str, offset, 10 + data_len, 'OP_PUSHDATA4 payload')
        return hex_str[offset + 10:offset + 10 + data_len], 10 + data_len, opcode

    # Single-byte opcode (no data)
    return '', 2, opcode


def _decode_script_number(data_hex: str) -> int:
    """Decode a Bitcoin Script number from hex (sign-magnitude LE)."""
    if not data_hex:
        return 0
    byte_list: list[int] = []
    for i in range(0, len(data_hex), 2):
        byte_list.append(int(data_hex[i:i + 2], 16))

    negative = (byte_list[-1] & 0x80) != 0
    byte_list[-1] &= 0x7F

    # N-320: one conversion. Shifting a byte in at a time is quadratic: a
    # 1 MiB constructor arg held from_utxo for ~90 s.
    result = int.from_bytes(bytes(byte_list), 'little')

    if result == 0:
        return 0
    return -result if negative else result


# How a constructor-slot value of a given ABI type is encoded in the script.
#
# TABLE, not a hand-maintained ``if`` chain: the two spellings missing from the
# old chain -- the ``bigint`` aliases ``RabinSig`` / ``RabinPubKey``, and the
# CANONICAL ``boolean`` (only the ``bool`` alias was handled) -- each silently
# turned a value into a hex string on the way back off chain. Mirrors
# ``packages/runar-ir-schema/src/abi-type-encoding.ts``, the same table the
# compiler stamps ``ConstructorSlot.valueEncoding`` from.
_ABI_VALUE_ENCODINGS = {
    'bigint': 'scriptnum',
    'int': 'scriptnum',
    # RabinSig / RabinPubKey are bigint aliases; ``verifyRabinSig`` lowers to
    # OP_MOD, which reads its operand as a little-endian sign-magnitude Script
    # number -- exactly what ``bigint`` gets.
    'RabinSig': 'scriptnum',
    'RabinPubKey': 'scriptnum',
    # ``boolean`` is canonical; ``bool`` is the alias several frontends spell.
    'boolean': 'bool',
    'bool': 'bool',
}


def _abi_value_encoding(type_name: str) -> str:
    """Classify an ABI type name: 'scriptnum', 'bool', or 'data'.

    ByteString and every fixed-width byte type default to 'data' (a raw push).
    """
    return _ABI_VALUE_ENCODINGS.get(type_name, 'data')


def _interpret_script_element(opcode: int, data_hex: str, field_type: str) -> object:
    """Interpret a script element based on the ABI parameter type."""
    encoding = _abi_value_encoding(field_type)
    if encoding == 'scriptnum':
        if opcode == 0x00:
            return 0
        if 0x51 <= opcode <= 0x60:
            return opcode - 0x50
        if opcode == 0x4F:
            return -1
        return _decode_script_number(data_hex)
    elif encoding == 'bool':
        if opcode == 0x00:
            return False
        if opcode == 0x51:
            return True
        return data_hex != '00'
    else:
        # S1: a ByteString (or other non-numeric) ctor arg whose 1-byte value
        # was MINIMALDATA-encoded as OP_1..OP_16 / OP_1NEGATE carries no
        # separate data bytes in the script — ``_read_script_element`` reports
        # an empty ``data_hex`` for these opcodes (they aren't direct pushes or
        # OP_PUSHDATA*). The opcode itself IS the value; reconstruct it instead
        # of forwarding the (empty) data_hex. OP_0 correctly falls through to
        # ``data_hex`` (the empty string), matching OP_0's true semantics
        # (pushes ``[]``, not a 1-byte ``0x00``).
        if 0x51 <= opcode <= 0x60:
            return f'{opcode - 0x50:02x}'
        if opcode == 0x4F:
            return '81'
        return data_hex


# ---------------------------------------------------------------------------
# Constructor arg extraction
# ---------------------------------------------------------------------------

def extract_constructor_args(
    artifact: RunarArtifact,
    script_hex: str,
) -> dict:
    """Extract constructor argument values from a compiled on-chain script.

    Uses artifact.constructor_slots to locate each constructor arg at its
    byte offset, reads the push data, and deserializes according to the
    ABI param type.
    """
    if not artifact.constructor_slots:
        return {}

    code_hex = script_hex
    if artifact.state_fields:
        op_return_pos = find_last_op_return(script_hex)
        if op_return_pos != -1:
            code_hex = script_hex[:op_return_pos]

    # Walk EVERY slot in byte order. A constructor param referenced more than
    # once in the contract body emits one slot per reference, and each
    # occurrence's encoded width contributes to the cumulative offset shift --
    # deduplicating before the walk drops those widths and mis-aligns every
    # later slot on artifacts with repeated references. The VALUE is taken
    # from the first occurrence per param. A codeSepIndex slot is a placeholder
    # too: its baked value can be wider than one byte, so it is walked for its
    # width only (param index -1).
    slots = sorted(
        [(s.byte_offset, s.param_index) for s in artifact.constructor_slots]
        + [(s.byte_offset, -1) for s in artifact.code_sep_index_slots],
        key=lambda s: s[0],
    )

    result: dict = {}
    assigned: set[int] = set()
    cumulative_shift = 0

    for byte_offset, param_index in slots:
        adjusted_hex_offset = (byte_offset + cumulative_shift) * 2
        data_hex, total_hex_chars, opcode = _read_script_element(code_hex, adjusted_hex_offset)
        # Template placeholders are exactly 1 byte, so the shift contributed by
        # each occurrence is its encoded width minus that byte.
        cumulative_shift += total_hex_chars // 2 - 1
        if param_index < 0:
            continue
        # Deploy only ever writes a push or a small-integer opcode at a
        # constructor slot; any other opcode would otherwise be reported as a
        # value the script does not hold. Checked at every occurrence.
        if not _is_push_opcode(opcode):
            raise MalformedScriptError(
                f"extract_constructor_args: opcode 0x{opcode:02x} at the constructor "
                f"slot at template byte {byte_offset} is not a push"
            )

        if param_index in assigned:
            continue
        assigned.add(param_index)
        if param_index >= len(artifact.abi.constructor_params):
            continue
        param = artifact.abi.constructor_params[param_index]
        result[param.name] = _interpret_script_element(opcode, data_hex, param.type)

    return result


def restore_constructor_args(
    artifact: RunarArtifact,
    script_hex: str,
) -> list:
    """Recover the positional constructor argument list from a deployed locking
    script (issue #119), so a restored contract (``from_utxo`` / ``from_txid``)
    operates on the real baked-in values rather than ``0`` placeholders.

    ``extract_constructor_args`` returns a name→value map keyed by ABI param
    name; ``abi.constructor_params`` is already ordered by paramIndex, so
    mapping over it yields the positional list the ``RunarContract`` constructor
    expects.

    Params that carry no constructor slot (mutable state fields — their value
    lives in the OP_RETURN state section, restored separately) are absent from
    the extracted map; they fall back to ``0``, matching the prior placeholder
    behaviour, and are immediately overwritten by ``extract_state_from_script``.
    """
    params = artifact.abi.constructor_params
    if not params:
        return []
    extracted = extract_constructor_args(artifact, script_hex)
    return [extracted[p.name] if p.name in extracted else 0 for p in params]


# ---------------------------------------------------------------------------
# Script matching
# ---------------------------------------------------------------------------

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def is_bare_p2pkh_script(script_hex: str) -> bool:
    """True when ``script_hex`` is exactly a 25-byte P2PKH script.

    Providers list only such outputs as funding (F-0198): an ordinal or token
    output also pays the address, and spending it as a fee input destroys the
    inscription or token.
    """
    s = script_hex.lower()
    return len(s) == 50 and is_hex_bytes(s) and s.startswith('76a914') and s.endswith('88ac')


def is_hex_bytes(s: str) -> bool:
    """True when ``s`` is an even-length string of hex digits (N-317)."""
    return len(s) % 2 == 0 and all(ch in _HEX_DIGITS for ch in s)


def matches_artifact(
    artifact: RunarArtifact,
    script_hex: str,
) -> bool:
    """Determine whether a given on-chain script was produced from the given
    contract artifact (regardless of what constructor args were used).
    """
    return _match_template(artifact, script_hex, allow_inscription=False)


def is_deployed_from_artifact(artifact: RunarArtifact, script_hex: str) -> bool:
    """True when the SDK could have deployed ``script_hex`` from ``artifact`` (F-0308).

    That is what ``matches_artifact`` accepts, in either hex case, and the same
    with one inscription envelope at the end of the code part
    (``with_inscription``).
    """
    return _match_template(artifact, script_hex.lower(), allow_inscription=True)


def _match_template(artifact: RunarArtifact, script_hex: str, *, allow_inscription: bool) -> bool:
    # N-317: refuse anything that is not whole bytes of hex up front, so no
    # reader below sees a partial byte and every tier makes the same call.
    if not is_hex_bytes(script_hex):
        raise MalformedScriptError(
            "matches_artifact: script is not an even-length hex string"
        )
    code_hex = script_hex
    # A stateful contract is deployed with an OP_RETURN and its state after the
    # code part, so a script with no OP_RETURN after it is not a deployment.
    # Only the OP_RETURN's presence is checked here, not the state's length.
    missing_state = False
    if artifact.state_fields:
        op_return_pos = find_last_op_return(script_hex)
        if op_return_pos != -1:
            code_hex = script_hex[:op_return_pos]
        else:
            missing_state = True

    template = artifact.script

    def tail_allowed(tail: str) -> bool:
        # tail is what follows the template in the code part.
        if not tail:
            return True
        envelope = find_inscription_envelope(tail) if allow_inscription else None
        return envelope is not None and envelope.start_hex == 0 and envelope.end_hex == len(tail)

    # N-316: compare literally only when the template has no slot of ANY kind.
    if (
        not artifact.constructor_slots
        and not artifact.code_sep_index_slots
        and not artifact.code_part_len_slots
    ):
        return (
            code_hex.startswith(template)
            and tail_allowed(code_hex[len(template):])
            and not missing_state
        )

    # Every OP_0 placeholder the SDK substitutes at deploy time -- constructor
    # args AND codeSepIndex slots -- is a variable element in the deployed
    # code. Skipping the codeSepIndex slots made every stateful artifact that
    # carries one (the placeholder bakes as OP_1) fail to match its own
    # honest deployment. Deduplicated, ascending.
    offsets = sorted(
        {s.byte_offset for s in artifact.constructor_slots}
        | {s.byte_offset for s in artifact.code_sep_index_slots}
    )

    # N-051: a `code_part_len_slots` field holds the DEPLOYED code-part length,
    # not the template's placeholder value. It must equal the length of the
    # code part being matched (everything before the state section,
    # inscription envelope included).
    len_fields = {s.byte_offset * 2 for s in artifact.code_part_len_slots}
    deployed_len = ((len(code_hex) // 2) & 0xFFFFFFFF).to_bytes(4, 'little').hex()

    def segment_matches(t_start: int, t_end: int, c_start: int) -> bool:
        t = t_start
        c = c_start
        while t < t_end:
            if t in len_fields:
                if c + 8 > len(code_hex) or code_hex[c:c + 8] != deployed_len:
                    return False
                t += 8
                c += 8
                continue
            if c >= len(code_hex) or template[t] != code_hex[c]:
                return False
            t += 1
            c += 1
        return True

    template_pos = 0
    code_pos = 0
    # N-318: the element read at each placeholder, keyed by template byte offset.
    elems: dict[int, str] = {}

    for offset in offsets:
        slot_hex_offset = offset * 2
        seg_len = slot_hex_offset - template_pos
        if code_pos + seg_len > len(code_hex):
            return False
        if not segment_matches(template_pos, slot_hex_offset, code_pos):
            return False
        template_pos = slot_hex_offset + 2
        elem_offset = code_pos + seg_len
        _, total_hex_chars, _ = _read_script_element(code_hex, elem_offset)
        elems[offset] = code_hex[elem_offset:elem_offset + total_hex_chars]
        code_pos = elem_offset + total_hex_chars

    if not (
        segment_matches(template_pos, len(template), code_pos)
        and tail_allowed(code_hex[code_pos + len(template) - template_pos:])
    ):
        return False

    # N-318: a codeSepIndex slot is not free. Deploy bakes exactly
    # _encode_script_number(code_sep_index + shift) there
    # (``_resolved_code_sep_slot_values``), shift = the growth of every
    # constructor slot before code_sep_index plus that of every earlier codeSep
    # slot before it. The matcher does not know the constructor args, so their
    # growth is taken from the elements actually read.
    from runar.sdk.contract import _encode_script_number  # contract imports this module

    resolved: list[tuple[int, int]] = []  # (byte_offset, width)
    for slot in sorted(artifact.code_sep_index_slots, key=lambda s: s.byte_offset):
        shift = 0
        for cs in artifact.constructor_slots:
            if cs.byte_offset < slot.code_sep_index:
                shift += len(elems[cs.byte_offset]) // 2 - 1
        for prev_offset, prev_width in resolved:
            if prev_offset < slot.code_sep_index:
                shift += prev_width - 1
        expected = _encode_script_number(slot.code_sep_index + shift)
        if elems.get(slot.byte_offset) != expected:
            return False
        resolved.append((slot.byte_offset, len(expected) // 2))

    # Deploy writes encodeArg(value) at every slot of a param: a push or a
    # small-integer opcode, the same bytes at every occurrence of the param,
    # and exactly fixedValueByteLength bytes where the artifact declares one.
    first_elem: dict[int, str] = {}
    for cs in artifact.constructor_slots:
        el = elems[cs.byte_offset].lower()
        if not _is_push_opcode(int(el[:2], 16)):
            return False
        if (
            cs.fixed_value_byte_length is not None
            and _pushed_byte_length(el) != cs.fixed_value_byte_length
        ):
            return False
        first = first_elem.get(cs.param_index)
        if first is not None and first != el:
            return False
        first_elem[cs.param_index] = el

    # Checked after the slot walk so a malformed script still raises
    # MalformedScriptError (N-317) rather than reporting a plain mismatch.
    if missing_state:
        return False
    return True


def _is_push_opcode(opcode: int) -> bool:
    """OP_0, a data push, OP_1NEGATE or OP_1..OP_16: what encode_arg can write."""
    return opcode <= 0x4F or 0x51 <= opcode <= 0x60


def _pushed_byte_length(element_hex: str) -> int:
    """Number of bytes a push element (as sliced by ``_read_script_element``)
    leaves on the stack."""
    data_hex, _, opcode = _read_script_element(element_hex, 0)
    if opcode == 0x4F or 0x51 <= opcode <= 0x60:
        return 1
    return len(data_hex) // 2
