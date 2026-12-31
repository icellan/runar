"""Stack IR to Bitcoin Script emission.

Converts Stack IR (list of ``StackOp``) to hex-encoded Bitcoin Script and
human-readable ASM.

Port of ``compilers/go/codegen/emit.go``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from runar_compiler.codegen.stack import StackOp, StackMethod, PushValue
from runar_compiler.ir.types import SourceLocation


# ---------------------------------------------------------------------------
# Opcode table -- complete BSV opcode set
# ---------------------------------------------------------------------------

OPCODES: dict[str, int] = {
    "OP_0":                   0x00,
    "OP_FALSE":               0x00,
    "OP_PUSHDATA1":           0x4c,
    "OP_PUSHDATA2":           0x4d,
    "OP_PUSHDATA4":           0x4e,
    "OP_1NEGATE":             0x4f,
    "OP_1":                   0x51,
    "OP_TRUE":                0x51,
    "OP_2":                   0x52,
    "OP_3":                   0x53,
    "OP_4":                   0x54,
    "OP_5":                   0x55,
    "OP_6":                   0x56,
    "OP_7":                   0x57,
    "OP_8":                   0x58,
    "OP_9":                   0x59,
    "OP_10":                  0x5a,
    "OP_11":                  0x5b,
    "OP_12":                  0x5c,
    "OP_13":                  0x5d,
    "OP_14":                  0x5e,
    "OP_15":                  0x5f,
    "OP_16":                  0x60,
    "OP_NOP":                 0x61,
    "OP_IF":                  0x63,
    "OP_NOTIF":               0x64,
    "OP_ELSE":                0x67,
    "OP_ENDIF":               0x68,
    "OP_VERIFY":              0x69,
    "OP_RETURN":              0x6a,
    "OP_TOALTSTACK":          0x6b,
    "OP_FROMALTSTACK":        0x6c,
    "OP_2DROP":               0x6d,
    "OP_2DUP":                0x6e,
    "OP_3DUP":                0x6f,
    "OP_2OVER":               0x70,
    "OP_2ROT":                0x71,
    "OP_2SWAP":               0x72,
    "OP_IFDUP":               0x73,
    "OP_DEPTH":               0x74,
    "OP_DROP":                0x75,
    "OP_DUP":                 0x76,
    "OP_NIP":                 0x77,
    "OP_OVER":                0x78,
    "OP_PICK":                0x79,
    "OP_ROLL":                0x7a,
    "OP_ROT":                 0x7b,
    "OP_SWAP":                0x7c,
    "OP_TUCK":                0x7d,
    "OP_CAT":                 0x7e,
    "OP_SPLIT":               0x7f,
    "OP_NUM2BIN":             0x80,
    "OP_BIN2NUM":             0x81,
    "OP_SIZE":                0x82,
    "OP_INVERT":              0x83,
    "OP_AND":                 0x84,
    "OP_OR":                  0x85,
    "OP_XOR":                 0x86,
    "OP_EQUAL":               0x87,
    "OP_EQUALVERIFY":         0x88,
    "OP_1ADD":                0x8b,
    "OP_1SUB":                0x8c,
    "OP_2MUL":                0x8d,  # Chronicle: multiply by 2
    "OP_2DIV":                0x8e,  # Chronicle: divide by 2
    "OP_NEGATE":              0x8f,
    "OP_ABS":                 0x90,
    "OP_NOT":                 0x91,
    "OP_0NOTEQUAL":           0x92,
    "OP_ADD":                 0x93,
    "OP_SUB":                 0x94,
    "OP_MUL":                 0x95,
    "OP_DIV":                 0x96,
    "OP_MOD":                 0x97,
    "OP_LSHIFT":              0x98,
    "OP_RSHIFT":              0x99,
    "OP_BOOLAND":             0x9a,
    "OP_BOOLOR":              0x9b,
    "OP_NUMEQUAL":            0x9c,
    "OP_NUMEQUALVERIFY":      0x9d,
    "OP_NUMNOTEQUAL":         0x9e,
    "OP_LESSTHAN":            0x9f,
    "OP_GREATERTHAN":         0xa0,
    "OP_LESSTHANOREQUAL":     0xa1,
    "OP_GREATERTHANOREQUAL":  0xa2,
    "OP_MIN":                 0xa3,
    "OP_MAX":                 0xa4,
    "OP_WITHIN":              0xa5,
    "OP_RIPEMD160":           0xa6,
    "OP_SHA1":                0xa7,
    "OP_SHA256":              0xa8,
    "OP_HASH160":             0xa9,
    "OP_HASH256":             0xaa,
    "OP_CODESEPARATOR":       0xab,
    "OP_CHECKSIG":            0xac,
    "OP_CHECKSIGVERIFY":      0xad,
    "OP_CHECKMULTISIG":       0xae,
    "OP_CHECKMULTISIGVERIFY": 0xaf,
    "OP_SUBSTR":              0xb3,  # Chronicle: substring
    "OP_LEFT":                0xb4,  # Chronicle: left N chars
    "OP_RIGHT":               0xb5,  # Chronicle: right N chars
    "OP_LSHIFTNUM":           0xb6,  # Chronicle: numeric left-shift
    "OP_RSHIFTNUM":           0xb7,  # Chronicle: numeric right-shift
}


# ---------------------------------------------------------------------------
# ConstructorSlot
# ---------------------------------------------------------------------------

@dataclass
class ConstructorSlot:
    """Records the byte offset of a constructor parameter placeholder."""
    param_index: int = 0
    byte_offset: int = 0


@dataclass
class SourceMapping:
    """Maps an emitted opcode to a source location."""
    opcode_index: int = 0
    source_file: str = ""
    line: int = 0
    column: int = 0


@dataclass
class RawScriptSpan:
    """Records a byte range produced by a raw_script ANF node.

    The bytes are emitted verbatim by ``emit_raw_bytes``; the static analyzer
    reads these spans so it can skip the contents (which are opaque,
    peephole-barrier-protected, and not guaranteed to form a well-formed
    opcode stream).
    """
    offset: int = 0
    length: int = 0
    in_arity: int = 0
    out_arity: int = 0


# ---------------------------------------------------------------------------
# EmitResult
# ---------------------------------------------------------------------------

@dataclass
class EmitResult:
    """Holds the outputs of the emission pass."""
    script_hex: str = ""
    script_asm: str = ""
    source_map: list[SourceMapping] = field(default_factory=list)
    constructor_slots: list[ConstructorSlot] = field(default_factory=list)
    code_sep_index_slots: list[dict] = field(default_factory=list)
    # N-051 -- ``verify_code_part_len`` length fields the SDK patches at deploy
    # time with the deployed code-part length. Each entry is
    # ``{"byteOffset": N}`` (TEMPLATE offset of the first of the 4 LE bytes).
    # Empty when every pin is exact at compile time.
    code_part_len_slots: list[dict] = field(default_factory=list)
    code_separator_index: int = -1
    code_separator_indices: list[int] = field(default_factory=list)
    # Byte ranges produced by raw_bytes StackOps (asm({...}) calls).
    raw_script_spans: list[RawScriptSpan] = field(default_factory=list)


def _count_opcodes(raw: bytes) -> int:
    """Number of script opcodes in a raw byte span, a push with its data
    counting as one.

    This is the parse every script interpreter does, so it is what the source
    map's opcode index has to agree with (F-0197). The span may be any bytes: a
    push whose length or data runs past the end of the span counts as one
    opcode and takes the rest of it.
    """
    count = 0
    i = 0
    while i < len(raw):
        op = raw[i]
        i += 1
        count += 1
        if 0x01 <= op <= 0x4B:
            i += op
        elif op in (0x4C, 0x4D, 0x4E):
            # OP_PUSHDATA1/2/4: a 1/2/4-byte little-endian length, then the data.
            len_bytes = 1 << (op - 0x4C)
            i += len_bytes + int.from_bytes(raw[i:i + len_bytes], "little")
    return count


# ---------------------------------------------------------------------------
# Emit context
# ---------------------------------------------------------------------------

class _EmitContext:
    def __init__(self) -> None:
        self.hex_parts: list[str] = []
        self.asm_parts: list[str] = []
        self.byte_length: int = 0
        self.opcode_index: int = 0
        self.source_map: list[SourceMapping] = []
        self.pending_source_loc: Optional[SourceLocation] = None
        self.constructor_slots: list[ConstructorSlot] = []
        self.code_sep_index_slots: list[dict] = []
        # N-051 -- pin length fields the SDK patches at deploy time.
        self.code_part_len_slots: list[dict] = []
        self.code_separator_index: int = -1
        self.code_separator_indices: list[int] = []
        self.raw_script_spans: list[RawScriptSpan] = []
        # R-095 -- verify_code_part_len length fields awaiting back-patch.
        # Each entry is {"value_byte_offset", "asm_index", "delta"}.
        self.code_part_len_fixups: list[dict] = []

    def set_source_loc(self, loc: Optional[SourceLocation]) -> None:
        self.pending_source_loc = loc

    def _record_source_mapping(self) -> None:
        if self.pending_source_loc:
            self.source_map.append(SourceMapping(
                opcode_index=self.opcode_index,
                source_file=self.pending_source_loc.file,
                line=self.pending_source_loc.line,
                column=self.pending_source_loc.column,
            ))

    def _advance_opcode_index(self) -> int:
        idx = self.opcode_index
        self.opcode_index += 1
        return idx

    def append_hex(self, h: str) -> None:
        self.hex_parts.append(h)
        self.byte_length += len(h) // 2

    def append_asm(self, a: str) -> None:
        self.asm_parts.append(a)

    def emit_opcode(self, name: str) -> None:
        b = OPCODES.get(name)
        if b is None:
            raise ValueError(f"unknown opcode: {name}")
        if name == "OP_CODESEPARATOR":
            self.code_separator_index = self.byte_length
            self.code_separator_indices.append(self.byte_length)
        self._record_source_mapping()
        self._advance_opcode_index()
        self.append_hex(f"{b:02x}")
        self.append_asm(name)

    def emit_push(self, value: PushValue) -> None:
        h, a = encode_push_value(value)
        self._record_source_mapping()
        self._advance_opcode_index()
        self.append_hex(h)
        self.append_asm(a)

    def emit_placeholder(self, param_index: int) -> None:
        byte_offset = self.byte_length
        self._record_source_mapping()
        self._advance_opcode_index()
        self.append_hex("00")  # OP_0 placeholder byte
        self.append_asm("OP_0")
        self.constructor_slots.append(ConstructorSlot(
            param_index=param_index,
            byte_offset=byte_offset,
        ))

    def emit_raw_bytes(self, raw: bytes, in_arity: int, out_arity: int) -> None:
        """Write a verbatim byte span emitted by a raw_bytes StackOp.

        No re-encoding takes place -- the bytes go out as supplied. The ASM
        column shows ``<raw N bytes>`` so the human-readable disassembly is
        honest about the opacity. A RawScriptSpan capturing the span's
        offset, length, and declared stack-effect arities is recorded so the
        static analyzer can treat the span as one opaque stack-effect step.

        The source map gets one entry for the span, at its first opcode; the
        opcode index then moves past every opcode in the span (F-0197).
        """
        if len(raw) == 0:
            return
        offset = self.byte_length
        self._record_source_mapping()
        self.append_hex(raw.hex())
        self.append_asm(f"<raw {len(raw)} bytes>")
        self.opcode_index += _count_opcodes(raw)
        self.raw_script_spans.append(RawScriptSpan(
            offset=offset,
            length=len(raw),
            in_arity=in_arity,
            out_arity=out_arity,
        ))

    def emit_verify_code_part_len(self, delta: int, exact: bool) -> None:
        """R-095 -- emit the 9-byte ``SIZE(_codePart)`` pin and register its
        length field for back-patching.

            OP_DUP <04 LL LL LL LL> OP_BIN2NUM OP_NUMEQUAL OP_VERIFY

        ``LL LL LL LL`` is a fixed-width little-endian field, not a minimal
        Script number push: the value being patched IS the length of the script
        that contains it, so a width that varied with the value would be
        self-referential. ``OP_BIN2NUM`` normalises the fixed-width field back
        to a minimal Script number so the comparison is numeric.

        ``exact`` is known here (the stack lowerer resolved it once every method
        had been lowered), so only the four length bytes need patching.

        N-051 -- the comparison is ALWAYS an equality. It used to degrade to
        OP_GREATERTHANOREQUAL when a variable-width readonly arg made the
        deployed length unknown here, and a lower bound lets a spender claim a
        TRUNCATED ``_codePart`` that ends at any 0x6a byte inside the baked
        value (clause 8b's ``rest[0] == 0x6a`` is then satisfied by the
        script's own bytes), planting attacker-chosen code in the continuation.
        When the length is not exact at compile time, the field is recorded as
        a ``codePartLenSlots`` entry and the SDK writes the real deployed
        code-part length into it at deploy time. The template keeps the
        compile-time lower bound, so an SDK that does not patch produces a
        contract whose honest spends fail (funds stuck), never one that accepts
        a truncated code part.
        """
        self.emit_opcode("OP_DUP")
        # +1 skips the single-byte push header the 4-byte data push carries.
        value_byte_offset = self.byte_length + 1
        asm_index = len(self.asm_parts)
        self.emit_push(PushValue(kind="bytes", bytes_val=bytes(4)))
        self.emit_opcode("OP_BIN2NUM")
        self.emit_opcode("OP_NUMEQUAL")
        self.emit_opcode("OP_VERIFY")
        self.code_part_len_fixups.append({
            "value_byte_offset": value_byte_offset,
            "asm_index": asm_index,
            "delta": delta,
        })
        if not exact:
            self.code_part_len_slots.append({"byteOffset": value_byte_offset})

    def _code_sep_index_growth(self) -> int:
        """Deploy-time byte growth contributed by the codeSepIndex placeholders.

        Each is a 1-byte OP_0 in the template that the SDK replaces with a push
        of the adjusted separator index. Post-R-010 that index is always 1 (the
        separator sits at offset 1 and no constructor slot precedes it), which
        bakes as the single opcode byte OP_1 -- zero growth. The guard is not
        decoration: if the separator ever moves, the pin's arithmetic goes
        silently wrong and every honest spend of a variable-length-state
        contract becomes unspendable, so fail loudly instead.
        """
        for slot in self.code_sep_index_slots:
            if slot.get("codeSepIndex") != 1:
                raise ValueError(
                    f"emit: codeSepIndex placeholder resolves to "
                    f"{slot.get('codeSepIndex')}, not 1. The verify_code_part_len "
                    f"pin assumes the post-R-010 layout (a single "
                    f"OP_CODESEPARATOR at offset 1, so the placeholder bakes as "
                    f"OP_1 and adds no bytes). Recompute the placeholder growth "
                    f"before moving the separator."
                )
        return 0

    def _apply_code_part_len_fixups(self) -> None:
        """R-095 -- resolve every ``verify_code_part_len`` length field.

        Runs once the whole script has been emitted, because the value each
        field carries is the DEPLOYED length of the very script it sits in::

            deployedCodeLen = emitted template length
                            + growth of the constructor-arg placeholders (delta)
                            + growth of the codeSepIndex placeholders (0)

        Idempotent: it overwrites a fixed-width field rather than splicing, so
        the script's length never changes and re-running produces the same
        bytes.
        """
        if not self.code_part_len_fixups:
            return
        code_sep_growth = self._code_sep_index_growth()
        h = "".join(self.hex_parts)
        for fixup in self.code_part_len_fixups:
            deployed_len = self.byte_length + fixup["delta"] + code_sep_growth
            if deployed_len < 0 or deployed_len > 0x7FFFFFFF:
                raise ValueError(
                    f"emit: code part length {deployed_len} does not fit the "
                    f"4-byte pin field"
                )
            le = "".join(
                f"{(deployed_len >> (8 * i)) & 0xFF:02x}" for i in range(4)
            )
            start = fixup["value_byte_offset"] * 2
            h = h[:start] + le + h[start + 8:]
            asm_index = fixup["asm_index"]
            if 0 <= asm_index < len(self.asm_parts):
                self.asm_parts[asm_index] = f"<{le}>"
        self.hex_parts = [h]

    def get_hex(self) -> str:
        self._apply_code_part_len_fixups()
        return "".join(self.hex_parts)

    def get_asm(self) -> str:
        self._apply_code_part_len_fixups()
        return " ".join(self.asm_parts)


# ---------------------------------------------------------------------------
# Script number encoding
# ---------------------------------------------------------------------------

def encode_script_number(n: int) -> bytes:
    """Encode an integer as a Bitcoin Script number.

    Little-endian, sign-magnitude with sign bit in MSB.
    """
    if n == 0:
        return b""

    negative = n < 0
    abs_n = abs(n)

    result = bytearray()
    while abs_n > 0:
        result.append(abs_n & 0xFF)
        abs_n >>= 8

    last_byte = result[-1]
    if last_byte & 0x80:
        if negative:
            result.append(0x80)
        else:
            result.append(0x00)
    elif negative:
        result[-1] = last_byte | 0x80

    return bytes(result)


# ---------------------------------------------------------------------------
# Push data encoding
# ---------------------------------------------------------------------------

def encode_push_data(data: bytes) -> bytes:
    """Encode raw bytes as a Bitcoin Script push-data operation."""
    length = len(data)

    if length == 0:
        return bytes([0x00])  # OP_0

    # MINIMALDATA: single-byte values 1-16 must use OP_1..OP_16, 0x81 must use OP_1NEGATE.
    # Note: 0x00 is NOT converted to OP_0 because OP_0 pushes empty [] not [0x00].
    if length == 1:
        b = data[0]
        if 1 <= b <= 16:
            return bytes([0x50 + b])  # OP_1 through OP_16
        if b == 0x81:
            return bytes([0x4F])  # OP_1NEGATE

    if 1 <= length <= 75:
        return bytes([length]) + data

    if 76 <= length <= 255:
        return bytes([0x4C, length]) + data  # OP_PUSHDATA1

    if 256 <= length <= 65535:
        return bytes([0x4D, length & 0xFF, (length >> 8) & 0xFF]) + data  # OP_PUSHDATA2

    # OP_PUSHDATA4
    return bytes([
        0x4E,
        length & 0xFF,
        (length >> 8) & 0xFF,
        (length >> 16) & 0xFF,
        (length >> 24) & 0xFF,
    ]) + data


# ---------------------------------------------------------------------------
# Push value encoding
# ---------------------------------------------------------------------------

def encode_push_value(value: PushValue) -> tuple[str, str]:
    """Convert a PushValue to (hex_str, asm_str)."""
    if value.kind == "bool":
        if value.bool_val:
            return "51", "OP_TRUE"
        return "00", "OP_FALSE"

    if value.kind == "bigint":
        if value.big_int is None:
            raise ValueError('push of kind "bigint" carries no value: refusing to emit a silent OP_0 for it')
        return encode_push_big_int(value.big_int)

    if value.kind == "bytes":
        data = value.bytes_val
        if data is None:
            raise ValueError('push of kind "bytes" carries no value: refusing to emit a silent OP_0 for it')
        encoded = encode_push_data(data)
        h = encoded.hex()
        if len(data) == 0:
            return h, "OP_0"
        return h, f"<{data.hex()}>"

    # F-0529: this used to return OP_0, a valid push of the wrong value.
    raise ValueError(f"unknown push kind {value.kind!r}: refusing to emit a silent OP_0 for it")


def encode_push_big_int(n: int) -> tuple[str, str]:
    """Encode an int as a push operation, using small-integer opcodes where possible."""
    if n == 0:
        return "00", "OP_0"

    if n == -1:
        return "4f", "OP_1NEGATE"

    if 0 < n <= 16:
        opcode = 0x50 + n
        return f"{opcode:02x}", f"OP_{n}"

    num_bytes = encode_script_number(n)
    encoded = encode_push_data(num_bytes)
    return encoded.hex(), f"<{num_bytes.hex()}>"


# ---------------------------------------------------------------------------
# Emit a single StackOp
# ---------------------------------------------------------------------------

def _emit_stack_op(op: StackOp, ctx: _EmitContext) -> None:
    _emit_ops([op], ctx)


def _emit_ops(root: list[StackOp], ctx: _EmitContext) -> None:
    """Emit ``root`` in order, descending into if-op arms on an explicit stack.

    N-264: this used to recurse (``_emit_stack_op`` -> ``_emit_if`` ->
    ``_emit_stack_op``), one level per nested if-op. Private methods are
    inlined, so a chain of D helpers each calling the next under K nested ifs
    nests D*K if-ops, past the recursion limit. Each op is emitted in the same
    order with the same source-location bookkeeping as before: an op's
    location is set before it, cleared after it, and an if-op's OP_ELSE /
    OP_ENDIF are emitted under whatever location its last arm op left.
    """
    # Frames: [ops, next index, arm, else ops]; arm is "root", "then", "else".
    stack: list[list] = [[root, 0, "root", None]]
    while stack:
        frame = stack[-1]
        ops, i, arm, else_ops = frame
        if i < len(ops):
            frame[1] = i + 1
            op = ops[i]
            # Propagate source location from StackOp to the emit context
            if op.source_loc:
                ctx.set_source_loc(op.source_loc)
            if op.op == "if":
                # An OP_IF / OP_ELSE / OP_ENDIF structure: the arms follow.
                ctx.emit_opcode("OP_IF")
                stack.append([op.then, 0, "then", op.else_ops])
                continue
            _emit_leaf_op(op, ctx)
            # Clear after emitting so the location doesn't leak to the next op
            ctx.set_source_loc(None)
            continue
        stack.pop()
        if arm == "root":
            continue
        if arm == "then" and else_ops:
            ctx.emit_opcode("OP_ELSE")
            stack.append([else_ops, 0, "else", None])
            continue
        ctx.emit_opcode("OP_ENDIF")
        # The if-op is done: clear its location like any other op's.
        ctx.set_source_loc(None)


def _emit_leaf_op(op: StackOp, ctx: _EmitContext) -> None:
    """Emit one op that is not an if-op."""
    if op.op == "push":
        ctx.emit_push(op.value)
    elif op.op == "dup":
        ctx.emit_opcode("OP_DUP")
    elif op.op == "swap":
        ctx.emit_opcode("OP_SWAP")
    elif op.op == "roll":
        ctx.emit_opcode("OP_ROLL")
    elif op.op == "pick":
        ctx.emit_opcode("OP_PICK")
    elif op.op == "drop":
        ctx.emit_opcode("OP_DROP")
    elif op.op == "nip":
        ctx.emit_opcode("OP_NIP")
    elif op.op == "over":
        ctx.emit_opcode("OP_OVER")
    elif op.op == "rot":
        ctx.emit_opcode("OP_ROT")
    elif op.op == "tuck":
        ctx.emit_opcode("OP_TUCK")
    elif op.op == "opcode":
        ctx.emit_opcode(op.code)
    elif op.op == "placeholder":
        ctx.emit_placeholder(op.param_index)
    elif op.op == "raw_bytes":
        # Opaque opcode-byte span from a raw_script ANF node. Written
        # verbatim with no re-encoding; the declared arities are recorded
        # into the artifact's rawScriptSpans so the analyzer can treat the
        # span as one opaque stack-effect step.
        ctx.emit_raw_bytes(op.raw_bytes or b"", op.in_arity, op.out_arity)
    elif op.op == "verify_code_part_len":
        # R-095: pin SIZE(_codePart) against the code part's own deployed byte
        # length. Fixed-width field, back-patched after the whole script exists.
        ctx.emit_verify_code_part_len(op.code_part_len_delta, op.code_part_len_exact)
    elif op.op == "push_codesep_index":
        # Emit an OP_0 placeholder that the SDK will replace with the
        # adjusted codeSeparatorIndex at runtime.
        code_sep_idx = ctx.code_separator_index if ctx.code_separator_index >= 0 else 0
        byte_off = ctx.byte_length
        ctx._record_source_mapping()
        ctx.append_hex("00")  # OP_0 placeholder
        ctx.append_asm("OP_0")
        ctx.opcode_index += 1
        ctx.code_sep_index_slots.append({
            "byteOffset": byte_off,
            "codeSepIndex": code_sep_idx,
        })
    else:
        raise ValueError(f"unknown stack op: {op.op}")


# ---------------------------------------------------------------------------
# Method dispatch
# ---------------------------------------------------------------------------

def _emit_method_dispatch(methods: list[StackMethod], ctx: _EmitContext) -> None:
    """Emit a method selector preamble for multi-method contracts."""
    from runar_compiler.codegen.stack import big_int_push

    for i, method in enumerate(methods):
        is_last = i == len(methods) - 1

        if not is_last:
            ctx.emit_opcode("OP_DUP")
            ctx.emit_push(big_int_push(i))
            ctx.emit_opcode("OP_NUMEQUAL")
            ctx.emit_opcode("OP_IF")
            ctx.emit_opcode("OP_DROP")
        else:
            # Last method — verify the index matches (fail-closed for invalid selectors)
            ctx.emit_push(big_int_push(i))
            ctx.emit_opcode("OP_NUMEQUALVERIFY")

        for op in method.ops:
            _emit_stack_op(op, ctx)

        if not is_last:
            ctx.emit_opcode("OP_ELSE")

    # Close all nested OP_IF/OP_ELSE blocks
    for _ in range(len(methods) - 1):
        ctx.emit_opcode("OP_ENDIF")


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def emit(methods: list[StackMethod]) -> EmitResult:
    """Convert a list of StackMethods into Bitcoin Script hex and ASM.

    For contracts with multiple public methods, generates a method dispatch
    preamble using OP_IF/OP_ELSE chains.

    Note: peephole optimization (VERIFY combinations, SWAP elimination) is
    handled by ``optimize_stack_ops`` in optimizer.py, which runs before emit.
    """
    ctx = _EmitContext()

    # Filter to public methods (exclude constructor)
    public_methods = [m for m in methods if m.name != "constructor"]

    if not public_methods:
        return EmitResult(script_hex="", script_asm="", source_map=[], constructor_slots=[])

    # R-010 / CL-BUG-091: a contract that authenticates a `_codePart` witness
    # gets ONE OP_CODESEPARATOR, at offset 1 of the locking script, behind a
    # single OP_NOP. Contracts with no `_codePart` keep the pre-R-010 per-method
    # separators (emitted by _lower_check_preimage) instead. Emitting it per method (at the method's entry) hid the dispatch
    # preamble and every preceding method body from scriptCode — exactly the
    # bytes the spender-supplied `_codePart` witness claims to reproduce.
    #
    # Offset 1, not 0: implementations that store "index of the last executed
    # OP_CODESEPARATOR" in a zero-initialised field cannot tell "separator at
    # offset 0" from "no separator seen" and fall back to the whole script (the
    # BSV go-sdk interpreter does exactly this). Offset 1 keeps every
    # implementation on the same side of that guard, and costs one byte.
    if any(m.needs_code_separator for m in public_methods):
        ctx.emit_opcode("OP_NOP")
        ctx.emit_opcode("OP_CODESEPARATOR")

    if len(public_methods) == 1:
        # Single public method -- no dispatch needed
        for op in public_methods[0].ops:
            _emit_stack_op(op, ctx)
    else:
        # Multiple public methods -- emit dispatch table
        _emit_method_dispatch(public_methods, ctx)

    return EmitResult(
        script_hex=ctx.get_hex(),
        script_asm=ctx.get_asm(),
        source_map=ctx.source_map,
        constructor_slots=ctx.constructor_slots,
        code_sep_index_slots=ctx.code_sep_index_slots,
        code_part_len_slots=ctx.code_part_len_slots,
        code_separator_index=ctx.code_separator_index,
        code_separator_indices=ctx.code_separator_indices,
        raw_script_spans=ctx.raw_script_spans,
    )


def emit_method(method: StackMethod) -> EmitResult:
    """Emit a single method's ops.  Useful for testing."""
    ctx = _EmitContext()
    for op in method.ops:
        _emit_stack_op(op, ctx)
    return EmitResult(
        script_hex=ctx.get_hex(),
        script_asm=ctx.get_asm(),
        source_map=ctx.source_map,
        constructor_slots=ctx.constructor_slots,
        code_sep_index_slots=ctx.code_sep_index_slots,
        code_part_len_slots=ctx.code_part_len_slots,
        code_separator_index=ctx.code_separator_index,
        code_separator_indices=ctx.code_separator_indices,
        raw_script_spans=ctx.raw_script_spans,
    )
