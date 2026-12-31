"""State serialization — encode/decode state values as raw bytes matching NUM2BIN format."""

from __future__ import annotations
import re
from runar.sdk.errors import MalformedScriptError
from runar.sdk.types import RunarArtifact, StateField


def _parse_fixed_array_dims(type_str: str) -> list[int]:
    """Parse outer dimensions from a nested FixedArray type string.

    ``"FixedArray<FixedArray<bigint, 2>, 3>"`` -> ``[3, 2]``.
    Non-FixedArray types return ``[]``.
    """
    dims: list[int] = []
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
            return dims
        elem_type = inner[:split_at].strip()
        len_str = inner[split_at + 1:].strip()
        try:
            n = int(len_str)
        except ValueError:
            return dims
        if n <= 0:
            return dims
        dims.append(n)
        current = elem_type
    return dims


def _unwrap_fixed_array_leaf(type_str: str) -> str:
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


def _check_fixed_array_shape(value, dims: list[int], label: str) -> None:
    """Refuse a FixedArray value whose length differs from the declared one at
    any depth (F-0450). The leaves are written by position, so such a value
    would shift or drop elements without a sign."""
    if not dims:
        return
    if not isinstance(value, (list, tuple)):
        raise ValueError(
            f"serialize_state: state field '{label}' must be a list of {dims[0]} elements, "
            f"got {type(value).__name__}"
        )
    if len(value) != dims[0]:
        raise ValueError(
            f"serialize_state: state field '{label}' must have {dims[0]} elements, got {len(value)}"
        )
    for i, elem in enumerate(value):
        _check_fixed_array_shape(elem, dims[1:], f'{label}[{i}]')


def _flatten_nested(value, dims: list[int]) -> list:
    """Flatten a nested Python list of depth ``len(dims)`` to a flat leaf list."""
    if not dims:
        return [value]
    if not isinstance(value, (list, tuple)):
        total = 1
        for d in dims:
            total *= d
        return [None] * total
    rest = dims[1:]
    out: list = []
    for v in value:
        out.extend(_flatten_nested(v, rest))
    return out


def _regroup_nested(flat: list, dims: list[int], offset: int = 0):
    """Rebuild a nested list of depth ``len(dims)`` from ``flat``.

    Returns ``(value, consumed)``.
    """
    if not dims:
        return [], 0
    outer_len = dims[0]
    rest = dims[1:]
    value: list = [None] * outer_len
    consumed = 0
    if not rest:
        for i in range(outer_len):
            value[i] = flat[offset + i]
        consumed = outer_len
    else:
        for i in range(outer_len):
            sub, sub_consumed = _regroup_nested(flat, rest, offset + consumed)
            value[i] = sub
            consumed += sub_consumed
    return value, consumed


def serialize_state(fields: list[StateField], values: dict) -> str:
    """Encode state values into hex-encoded raw byte section (no push opcodes).

    Fields with a ``fixed_array`` annotation may be supplied either as a plain
    Python list on the grouped name (``values['board'] = [0, 0, ...]``) or as
    underlying scalar entries (``values['board__0'] = ...``). Scalars win if
    both are present.
    """
    sorted_fields = sorted(fields, key=lambda f: f.index)
    hex_str = ''
    for field in sorted_fields:
        fa = getattr(field, 'fixed_array', None)
        if fa:
            arr = values.get(field.name)
            names = fa['syntheticNames']
            leaf_type = _unwrap_fixed_array_leaf(field.type)
            dims = _parse_fixed_array_dims(field.type)
            if arr is not None:
                _check_fixed_array_shape(arr, dims, field.name)
            flat_from_arr = _flatten_nested(arr, dims) if isinstance(arr, (list, tuple)) else None
            for i, synth_name in enumerate(names):
                if synth_name in values:
                    elem = values[synth_name]
                elif flat_from_arr is not None:
                    elem = flat_from_arr[i]
                else:
                    elem = None
                hex_str += _encode_state_value(elem, leaf_type, synth_name)
        else:
            value = values.get(field.name)
            hex_str += _encode_state_value(value, field.type, field.name)
    return hex_str


def deserialize_state(fields: list[StateField], script_hex: str) -> dict:
    """Decode state values from a hex-encoded raw byte section.

    Fields with a ``fixed_array`` annotation are returned as a plain Python
    list (possibly nested) on the grouped name, not as N individual scalars.

    FAILS CLOSED (C2, porting TypeScript's C28). The blob is read back out of
    a locking script any third party can construct, so it is untrusted input,
    and the caller then builds and SIGNS a continuation output committing to
    the restored state. A state section that does not describe EXACTLY the
    artifact's ``state_fields`` is rejected:

    - truncation — a field running past the end of the blob raises instead of
      yielding a default. Every arm used to return ``False`` / ``0`` / ``''``
      and advance the nominal width ANYWAY, desynchronising every later field;
    - overlong tails — bytes left over after the last declared field raise
      instead of being silently dropped.

    Restoring wrong-but-plausible state from a corrupted continuation is worse
    than not restoring it at all.

    :raises ValueError: the blob does not match ``fields`` exactly.
    """
    if len(script_hex) % 2 != 0:
        raise ValueError(
            f'deserialize_state: state blob is {len(script_hex)} hex chars — '
            'not a whole number of bytes'
        )

    sorted_fields = sorted(fields, key=lambda f: f.index)
    result: dict = {}
    offset = 0
    for field in sorted_fields:
        fa = getattr(field, 'fixed_array', None)
        if fa:
            leaf_type = _unwrap_fixed_array_leaf(field.type)
            dims = _parse_fixed_array_dims(field.type)
            total = len(fa['syntheticNames'])
            flat: list = [None] * total
            for i in range(total):
                value, bytes_read = _decode_state_value(
                    script_hex, offset, leaf_type, f'{field.name}[{i}]')
                flat[i] = value
                offset += bytes_read
            result[field.name], _ = _regroup_nested(flat, dims)
        else:
            value, bytes_read = _decode_state_value(
                script_hex, offset, field.type, field.name)
            result[field.name] = value
            offset += bytes_read

    if offset != len(script_hex):
        raise ValueError(
            f'deserialize_state: {(len(script_hex) - offset) // 2} unexpected trailing '
            f'byte(s) after the last state field (consumed {offset // 2} of '
            f'{len(script_hex) // 2} bytes) — the state section does not match the '
            "artifact's state_fields"
        )

    return result


def extract_state_from_script(artifact: RunarArtifact, script_hex: str) -> dict | None:
    """Extract state values from a full locking script hex."""
    # N-320: the script is untrusted (from_utxo / from_txid). Refuse anything
    # that is not whole bytes of hex before any reader sees it -- the N-317
    # rule. Imported here: script_utils imports this module.
    from runar.sdk.script_utils import is_hex_bytes
    if not is_hex_bytes(script_hex):
        raise MalformedScriptError(
            "extract_state_from_script: script is not an even-length hex string"
        )
    if not artifact.state_fields:
        return None
    op_return_pos = find_last_op_return(script_hex)
    if op_return_pos == -1:
        return None
    state_hex = script_hex[op_return_pos + 2:]
    return deserialize_state(artifact.state_fields, state_hex)


_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def find_last_op_return(script_hex: str) -> int:
    """Find the first OP_RETURN (0x6a) at a real opcode boundary and stop.

    The name is kept for parity with the other six SDKs (TS, Go, Rust, Zig,
    Ruby, Java all expose the same name), but the walk returns immediately on
    the first opcode-boundary 0x6a it finds — it does not keep scanning for a
    later one. That is deliberate: the on-chain interpreter itself stops at
    the first OP_RETURN it executes (post-Genesis, OP_RETURN terminates
    script evaluation; success is decided by whatever is already on the
    stack), so nothing placed after it is ever interpreted as opcodes. The
    compiler emits the script as exactly `codePart + OP_RETURN + stateBytes`
    — one separator, with the state data living in the bytes that
    interpretation never reaches — so "first" and "last" coincide for every
    script this SDK will ever be asked to read. All seven SDKs implement this
    same "stop at the first real OP_RETURN" walk byte-for-byte.

    Returns the hex-char offset, or -1 if not found.
    """
    def byte_at(i: int) -> int:
        # N-320: a typed refusal, not the ValueError int(.., 16) raised on a
        # non-hex pair (and int() also took '+a' or ' a' as a byte).
        pair = script_hex[i:i + 2]
        if len(pair) != 2 or not all(ch in _HEX_DIGITS for ch in pair):
            raise MalformedScriptError(
                f"find_last_op_return: non-hex byte at hex offset {i}"
            )
        return int(pair, 16)

    offset = 0
    length = len(script_hex)

    while offset + 2 <= length:
        opcode = byte_at(offset)

        if opcode == 0x6A:
            # OP_RETURN at a real opcode boundary. Everything after is
            # raw state data (not opcodes), so stop walking immediately.
            return offset
        elif 0x01 <= opcode <= 0x4B:
            offset += 2 + opcode * 2
        elif opcode == 0x4C:
            if offset + 4 > length:
                break
            push_len = byte_at(offset + 2)
            offset += 4 + push_len * 2
        elif opcode == 0x4D:
            if offset + 6 > length:
                break
            lo = byte_at(offset + 2)
            hi = byte_at(offset + 4)
            push_len = lo | (hi << 8)
            offset += 6 + push_len * 2
        elif opcode == 0x4E:
            if offset + 10 > length:
                break
            b = bytes(byte_at(offset + k) for k in (2, 4, 6, 8))
            push_len = int.from_bytes(b, 'little')
            offset += 10 + push_len * 2
        else:
            offset += 2

    return -1


# ---------------------------------------------------------------------------
# Encoding helpers
# ---------------------------------------------------------------------------

def _encode_num2bin(n: int, width: int, label: str = '?') -> str:
    """Encode an integer as fixed-width LE sign-magnitude bytes (NUM2BIN format).

    FAILS CLOSED on an out-of-range magnitude. ``width`` bytes of
    sign-magnitude hold ``8*width - 1`` magnitude bits — the top bit of the
    last byte is the sign. The loop below writes the low ``width`` bytes and
    drops everything above, then ORs the sign bit in on top of whatever landed
    there, so an oversized value used to serialise to a plausible but WRONG
    word::

        2^63      -> 0000000000000080   reads back as 0   (negative zero)
        2^63 + 5  -> 0500000000000080   reads back as -5  (sign flip)
        2^64      -> 0000000000000000   reads back as 0

    The deploy then succeeded and the UTXO was unspendable: the covenant
    rebuilds the continuation with the compiler's own OP_NUM2BIN ``width``,
    which cannot produce those bytes from that number, so ``hash256(outputs)``
    never matches. Raising here is the only place a runtime-computed state
    value can be stopped — ``±(2^(8*width-1) - 1)`` remains representable and
    is unaffected.
    """
    limit = 1 << (8 * width - 1)
    if n >= limit or n <= -limit:
        raise ValueError(
            f'serialize_state: bigint state field "{label}" = {n} does not fit the '
            f'fixed {width}-byte sign-magnitude state word (magnitude must be < '
            f'2^{8 * width - 1}). Serializing it would write a different number into '
            f"the state section than the contract's on-chain OP_NUM2BIN {width} "
            f'rebuilds, leaving the output unspendable.'
        )

    result_bytes = bytearray(width)
    negative = n < 0
    abs_val = abs(n)

    for i in range(width):
        if abs_val == 0:
            break
        result_bytes[i] = abs_val & 0xFF
        abs_val >>= 8

    if negative:
        result_bytes[width - 1] |= 0x80

    return result_bytes.hex()


def _decode_num2bin(hex_str: str) -> int:
    """Decode a fixed-width LE sign-magnitude number from hex."""
    if not hex_str:
        return 0

    b = bytearray.fromhex(hex_str)
    negative = (b[-1] & 0x80) != 0
    b[-1] &= 0x7F

    result = 0
    for i in range(len(b) - 1, -1, -1):
        result = (result << 8) | b[i]

    if result == 0:
        return 0
    return -result if negative else result


def encode_push_data_state(data_hex: str) -> str:
    """Frame hex data as a state-section field: ``<len><data>``.

    Deliberately NOT the MINIMALDATA push encoding used by
    :func:`encode_push_data`. The state section is raw data after ``OP_RETURN``
    in the locking script; the interpreter never executes it, so
    ``SCRIPT_VERIFY_MINIMALDATA`` — a rule applied to push opcodes as they are
    executed — does not reach it. What does read it is the compiler's on-chain
    state codec (``emitPushDataEncode`` in
    packages/runar-compiler/src/passes/05-stack-lower.ts), which writes and
    parses ``<len><data>``. Both sides must agree byte for byte or the
    continuation hash check fails and the contract is unspendable.

    #110 applied the MINIMALDATA short-circuit here, in all seven SDKs and none
    of the seven compilers, so a 1-byte ``0x05`` state field serialised
    off-chain as ``55`` while the script rebuilt it as ``0105``.
    Byte-identical with the other six SDKs.
    """
    data_len = len(data_hex) // 2

    if data_len <= 75:
        return f'{data_len:02x}' + data_hex
    elif data_len <= 0xFF:
        return '4c' + f'{data_len:02x}' + data_hex
    elif data_len <= 0xFFFF:
        return '4d' + data_len.to_bytes(2, 'little').hex() + data_hex
    else:
        return '4e' + data_len.to_bytes(4, 'little').hex() + data_hex


def encode_push_data(data_hex: str) -> str:
    """Wrap hex data in a Bitcoin Script push data opcode.

    Applies BSV consensus rule ``SCRIPT_VERIFY_MINIMALDATA`` for single-byte
    pushes: a 1-byte payload whose value is in ``{0x01..=0x10, 0x81}`` MUST use
    the corresponding minimal opcode (``OP_1..OP_16`` / ``OP_1NEGATE``) rather
    than the direct push ``01 NN``. Non-minimal direct pushes are rejected at
    the relay layer with
    ``non-mandatory-script-verify-flag (Data push larger than necessary)``.

    NOTE: 0x00 is deliberately NOT in that set. ``OP_0`` pushes the EMPTY byte
    array, not a 1-byte ``0x00`` — so the minimal encoding of a 1-byte ``0x00``
    payload is the direct push ``01 00`` (matching the compiler's
    ``encodePushBytesHex`` in push-encoding.ts), not ``OP_0`` (C9 / S1).
    """
    data_len = len(data_hex) // 2

    # MINIMALDATA: single-byte payloads in the OP_N range must use the
    # corresponding minimal opcode. The script-number encoder already
    # short-circuits OP_N for Int fields; this brings the ByteString push
    # path to the same standard so a 1-byte ByteString value does not emit
    # a relay-rejected non-minimal direct push.
    if data_len == 1:
        byte = int(data_hex, 16)
        if 0x01 <= byte <= 0x10:
            return f'{0x50 + byte:02x}'  # OP_1..OP_16
        if byte == 0x81:
            return '4f'  # OP_1NEGATE

    if data_len <= 75:
        return f'{data_len:02x}' + data_hex
    elif data_len <= 0xFF:
        return '4c' + f'{data_len:02x}' + data_hex
    elif data_len <= 0xFFFF:
        return '4d' + data_len.to_bytes(2, 'little').hex() + data_hex
    else:
        return '4e' + data_len.to_bytes(4, 'little').hex() + data_hex


def decode_push_data(hex_str: str, offset: int) -> tuple[str, int]:
    """Decode a Bitcoin Script push data at the given hex offset.

    Returns (data_hex, hex_chars_consumed).

    Exact inverse of :func:`encode_push_data_state`, and deliberately as
    strict as the compiler's on-chain state reader: only ``<len><data>``
    framing is understood. ``OP_1..OP_16`` (0x51..0x60) and ``OP_1NEGATE``
    (0x4f) are NOT decoded as single-byte values — accepting them would let
    the SDK read a state section the contract's own script cannot parse.
    ``OP_0`` (0x00) falls through to the ``opcode <= 75`` branch below and
    correctly decodes as the empty byte array (0-length push).

    :raises ValueError: the framing is truncated, non-hex, or not a push at all.
    """
    def need(chars: int, what: str) -> None:
        """Assert ``chars`` hex chars are available from ``offset``, else fail closed."""
        if offset + chars > len(hex_str):
            raise ValueError(
                f'deserialize_state: truncated state — {what} runs past the end of the '
                f'state section (needs {chars // 2} byte(s) at offset {offset // 2}, '
                f'only {(len(hex_str) - offset) // 2} remain)'
            )

    need(2, 'push opcode')
    try:
        opcode = int(hex_str[offset:offset + 2], 16)
    except ValueError:
        raise ValueError(
            f'deserialize_state: non-hex byte at offset {offset // 2} in the state section'
        ) from None

    if opcode <= 75:
        data_len = opcode * 2
        need(2 + data_len, 'push payload')
        return hex_str[offset + 2:offset + 2 + data_len], 2 + data_len
    elif opcode == 0x4C:
        need(4, 'OP_PUSHDATA1 length prefix')
        length = int(hex_str[offset + 2:offset + 4], 16)
        data_len = length * 2
        need(4 + data_len, 'OP_PUSHDATA1 payload')
        return hex_str[offset + 4:offset + 4 + data_len], 4 + data_len
    elif opcode == 0x4D:
        need(6, 'OP_PUSHDATA2 length prefix')
        lo = int(hex_str[offset + 2:offset + 4], 16)
        hi = int(hex_str[offset + 4:offset + 6], 16)
        length = lo | (hi << 8)
        data_len = length * 2
        need(6 + data_len, 'OP_PUSHDATA2 payload')
        return hex_str[offset + 6:offset + 6 + data_len], 6 + data_len
    elif opcode == 0x4E:
        need(10, 'OP_PUSHDATA4 length prefix')
        b = bytes.fromhex(hex_str[offset + 2:offset + 10])
        length = int.from_bytes(b, 'little')
        data_len = length * 2
        need(10 + data_len, 'OP_PUSHDATA4 payload')
        return hex_str[offset + 10:offset + 10 + data_len], 10 + data_len

    # Not a push opcode at all — encode_push_data_state can never emit one, so
    # the state section is malformed. This used to consume one byte and return
    # an empty value, desynchronising every subsequent field.
    raise ValueError(
        f'deserialize_state: byte 0x{opcode:02x} at offset {offset // 2} is not a push '
        'opcode; the state section is malformed'
    )


# ---------------------------------------------------------------------------
# Internal encode/decode for state values
# ---------------------------------------------------------------------------

# Type width map (bytes) for known fixed-width types
_TYPE_WIDTHS = {
    'PubKey': 33,
    'Addr': 20,
    'Ripemd160': 20,
    'Sha256': 32,
    'Point': 64,
    # runar-lang's P256Point / P384Point cast constructors hard-assert 64 / 96
    # bytes and all seven compilers emit them as fixed raw slices; framing them
    # instead deploys a state section 1-2 bytes long and the first spend fails.
    'P256Point': 64,
    'P384Point': 96,
}


def check_fixed_width_value(value, field_type: str, what: str) -> None:
    """N-045 (defence in depth): refuse a fixed-width byte value — PubKey 33,
    Addr / Ripemd160 20, Sha256 32, Point / P256Point 64, P384Point 96 bytes —
    that is not a hex string of exactly its declared width.

    The on-chain reader slices each such field at its declared width, so a
    wrong-width value in a state section (or an argument a covenant copies
    into one) shifts every later field. The compiled covenant refuses such a
    continuation on chain (``OP_SIZE <width> OP_NUMEQUALVERIFY``); this is the
    off-chain refusal. No-op for every other type.
    """
    width = _TYPE_WIDTHS.get(field_type)
    if width is None:
        return
    if not isinstance(value, str):
        raise ValueError(
            f'{what} ({field_type}) must be exactly {width} bytes of hex, got {type(value).__name__}'
        )
    if len(value) % 2 != 0 or any(c not in '0123456789abcdefABCDEF' for c in value):
        raise ValueError(
            f'{what} ({field_type}) must be exactly {width} bytes of hex, got a non-hex string'
        )
    if len(value) != width * 2:
        raise ValueError(
            f'{what} ({field_type}) must be exactly {width} bytes of hex, got {len(value) // 2} bytes. '
            f'A wrong-width {field_type} shifts every later state field when the '
            f"contract's on-chain reader slices it at {width} bytes"
        )


# F-035: RabinSig / RabinPubKey are bigint aliases; every compiler stores them
# as the same 8-byte OP_NUM2BIN word.
_NUM2BIN8_TYPES = ('int', 'bigint', 'RabinSig', 'RabinPubKey')



def encode_change_pkh(change_pkh_hex: str) -> str:
    """#213 (defence in depth): push-encode the compiler-injected ``_changePKH``
    arg of a stateful method, refusing anything that is not exactly 20 bytes of
    hex. Every change-PKH push site goes through it. The covenant gates the
    width on chain; this is the off-chain refusal.
    """
    check_fixed_width_value(change_pkh_hex, 'Ripemd160', 'changePKH')
    return encode_push_data(change_pkh_hex)

def _encode_state_value(value, field_type: str, label: str = '?') -> str:
    if field_type in _NUM2BIN8_TYPES:
        # N-084: only an int (not a bool) or a decimal integer string, with the
        # optional JSON "n" suffix (e.g. "0n", "1000n"), is a num2bin value.
        # None used to write 0, and int() coerced True -> 1 and 1.5 -> 1.
        if isinstance(value, int) and not isinstance(value, bool):
            n = value
        elif isinstance(value, str) and re.fullmatch(r'-?[0-9]+n?', value):
            n = int(value[:-1] if value.endswith('n') else value)
        else:
            got = ('a non-decimal string' if isinstance(value, str)
                   else 'None' if value is None else type(value).__name__)
            raise ValueError(
                f'serialize_state: state field {label!r} ({field_type}) must be an integer '
                f'or a decimal integer string, got {got}. Serializing anything else would '
                'write a number the caller never supplied into the state section'
            )
        return _encode_num2bin(n, 8, label)
    elif field_type in ('bool', 'boolean'):
        # 1 raw byte. The canonical Runar primitive name is `boolean` — that is
        # what every compiler writes into stateFields[].type, alongside
        # encoding 'bool1' / byteLength 1 — and 'bool' is an accepted alias.
        # Matching only on 'bool' meant a REAL boolean state field fell through
        # to the push-data branch below, where a Python bool is not a str and
        # became the empty string, i.e. a constant '00' — the deploy always
        # said False whatever the caller passed, and the first call that set
        # the flag built a continuation the covenant rejects.
        #
        # GK-BUG-010: only a real bool. Truthiness wrote 01 for 1 / 'false' /
        # '00', and each peer tier had its own coercion rule, so one input gave
        # different on-chain bytes per tier. Refused in all seven, as the
        # num2bin arm above refuses a non-integer.
        if not isinstance(value, bool):
            got = 'None' if value is None else type(value).__name__
            raise ValueError(
                f'serialize_state: state field {label!r} ({field_type}) must be a boolean, '
                f'got {got}. Coercing anything else would write a flag the caller never '
                'supplied into the state section'
            )
        return '01' if value else '00'
    elif field_type in _TYPE_WIDTHS:
        # Fixed-size byte types: raw hex, no framing needed.
        #
        # A MISSING value is refused rather than coerced. Python wrote '' —
        # zero bytes for a field the artifact declares N bytes wide — where Go
        # wrote '<nil>', Java 'null' and TS 'undefined': four different non-hex
        # placeholders for the same mistake, a silent byte divergence on a path
        # whose bytes are committed on chain. Refusing is the only answer that
        # is the same in every tier.
        if not isinstance(value, str):
            raise ValueError(
                f'serialize_state: state field {label!r} ({field_type}) has no value. '
                "Writing a placeholder would deploy a state section the contract's own "
                'on-chain reader cannot parse, leaving the output unspendable'
            )
        # N-045: a wrong-width value shifts every later field for the reader.
        check_fixed_width_value(value, field_type, f'serialize_state: state field {label!r}')
        return value
    else:
        # Variable-length types (ByteString, etc.): use push-data encoding
        # so the decoder can determine the length.
        hex_val = value if isinstance(value, str) else ''
        if not hex_val:
            return '00'  # OP_0
        return encode_push_data_state(hex_val)


def _state_field_byte_width(field_type: str) -> int | None:
    """Fixed on-wire width of a state field type in bytes, or None if variable.

    The single table ``_encode_state_value``'s raw branch and
    ``_decode_state_value``'s bounds check both read, so the writer and the
    reader cannot drift.
    """
    if field_type in ('bool', 'boolean'):
        return 1
    if field_type in _NUM2BIN8_TYPES:
        return 8
    return _TYPE_WIDTHS.get(field_type)


def _decode_state_value(hex_str: str, offset: int, field_type: str,
                        label: str = '?') -> tuple:
    width = _state_field_byte_width(field_type)
    if width is not None:
        hex_width = width * 2
        if offset + hex_width > len(hex_str):
            raise ValueError(
                f'deserialize_state: truncated state — field {label!r} ({field_type}) '
                f'needs {width} byte(s) at offset {offset // 2} but only '
                f'{(len(hex_str) - offset) // 2} byte(s) remain'
            )
        data = hex_str[offset:offset + hex_width]
        if field_type in ('bool', 'boolean'):
            # 1 raw byte: 0x00 = False, 0x01 = True. Both spellings, matching
            # _encode_state_value — a reader that knows only 'bool' walks a real
            # boolean field as push data and desynchronises every field after it.
            return data != '00', hex_width
        if field_type in _NUM2BIN8_TYPES:
            # 8 raw bytes LE sign-magnitude
            return _decode_num2bin(data), hex_width
        # Raw fixed-size byte types
        return data, hex_width

    # Variable-length / unknown types: push-data decoding
    return decode_push_data(hex_str, offset)
