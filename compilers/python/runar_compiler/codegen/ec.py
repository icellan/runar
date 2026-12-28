"""EC codegen -- secp256k1 elliptic curve operations for Bitcoin Script.

Follows the slh_dsa.py pattern: self-contained module imported by stack.py.
Uses an ECTracker (similar to SLHTracker) for named stack state tracking.

Point representation: 64 bytes (x[32] || y[32], big-endian unsigned).
Internal arithmetic uses Jacobian coordinates for scalar multiplication.

Direct port of ``compilers/go/codegen/ec.go``.
"""

from __future__ import annotations

from typing import Callable, TYPE_CHECKING

if TYPE_CHECKING:
    from runar_compiler.codegen.stack import StackOp, PushValue

# ===========================================================================
# Constants
# ===========================================================================

# secp256k1 field prime p = 2^256 - 2^32 - 977
EC_FIELD_P: int = int("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", 16)

# p - 2, used for Fermat's little theorem modular inverse
EC_FIELD_P_MINUS_2: int = EC_FIELD_P - 2

# secp256k1 generator x-coordinate
EC_GEN_X: int = int("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", 16)

# secp256k1 generator y-coordinate
EC_GEN_Y: int = int("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8", 16)


def _bigint_to_bytes32(n: int) -> bytes:
    """Convert an int to a 32-byte big-endian byte string."""
    return n.to_bytes(32, byteorder="big")


# ---------------------------------------------------------------------------
# Lazy imports to avoid circular dependency with stack.py
# ---------------------------------------------------------------------------

def _make_stack_op(*, op: str, **kwargs) -> "StackOp":
    from runar_compiler.codegen.stack import StackOp
    # Map convenience kwarg names to StackOp field names
    if "else_" in kwargs:
        kwargs["else_ops"] = kwargs.pop("else_")
    return StackOp(op=op, **kwargs)


def _make_push_value(*, kind: str, **kwargs) -> "PushValue":
    from runar_compiler.codegen.stack import PushValue
    # Map convenience kwarg names to PushValue field names
    if "bytes_" in kwargs:
        kwargs["bytes_val"] = kwargs.pop("bytes_")
    return PushValue(kind=kind, **kwargs)


def _big_int_push(n: int) -> "PushValue":
    from runar_compiler.codegen.stack import big_int_push
    return big_int_push(n)


# ===========================================================================
# ECTracker -- named stack state tracker (mirrors TS ECTracker)
# ===========================================================================

class ECTracker:
    """Tracks named stack positions and emits StackOps for EC codegen."""

    def __init__(self, init: list[str], emit: Callable[["StackOp"], None]) -> None:
        self.nm: list[str] = list(init)
        self.e = emit

    def find_depth(self, name: str) -> int:
        for i in range(len(self.nm) - 1, -1, -1):
            if self.nm[i] == name:
                return len(self.nm) - 1 - i
        raise RuntimeError(f"ECTracker: '{name}' not on stack {self.nm}")

    def push_bytes(self, n: str, v: bytes) -> None:
        self.e(_make_stack_op(op="push", value=_make_push_value(kind="bytes", bytes_=v)))
        self.nm.append(n)

    def push_big_int(self, n: str, v: int) -> None:
        self.e(_make_stack_op(op="push", value=_make_push_value(kind="bigint", big_int=v)))
        self.nm.append(n)

    def push_int(self, n: str, v: int) -> None:
        self.e(_make_stack_op(op="push", value=_big_int_push(v)))
        self.nm.append(n)

    def dup(self, n: str) -> None:
        self.e(_make_stack_op(op="dup"))
        self.nm.append(n)

    def drop(self) -> None:
        self.e(_make_stack_op(op="drop"))
        if self.nm:
            self.nm.pop()

    def nip(self) -> None:
        self.e(_make_stack_op(op="nip"))
        L = len(self.nm)
        if L >= 2:
            self.nm[L - 2:L] = [self.nm[L - 1]]

    def over(self, n: str) -> None:
        self.e(_make_stack_op(op="over"))
        self.nm.append(n)

    def swap(self) -> None:
        self.e(_make_stack_op(op="swap"))
        L = len(self.nm)
        if L >= 2:
            self.nm[L - 1], self.nm[L - 2] = self.nm[L - 2], self.nm[L - 1]

    def rot(self) -> None:
        self.e(_make_stack_op(op="rot"))
        L = len(self.nm)
        if L >= 3:
            r = self.nm[L - 3]
            del self.nm[L - 3]
            self.nm.append(r)

    def op(self, code: str) -> None:
        self.e(_make_stack_op(op="opcode", code=code))

    def roll(self, d: int) -> None:
        if d == 0:
            return
        if d == 1:
            self.swap()
            return
        if d == 2:
            self.rot()
            return
        self.e(_make_stack_op(op="push", value=_big_int_push(d)))
        self.nm.append("")
        self.e(_make_stack_op(op="roll", depth=d))
        self.nm.pop()  # pop the push placeholder
        idx = len(self.nm) - 1 - d
        r = self.nm[idx]
        del self.nm[idx]
        self.nm.append(r)

    def pick(self, d: int, n: str) -> None:
        if d == 0:
            self.dup(n)
            return
        if d == 1:
            self.over(n)
            return
        self.e(_make_stack_op(op="push", value=_big_int_push(d)))
        self.nm.append("")
        self.e(_make_stack_op(op="pick", depth=d))
        self.nm.pop()  # pop the push placeholder
        self.nm.append(n)

    def to_top(self, name: str) -> None:
        self.roll(self.find_depth(name))

    def copy_to_top(self, name: str, n: str) -> None:
        self.pick(self.find_depth(name), n)

    def to_alt(self) -> None:
        self.op("OP_TOALTSTACK")
        if self.nm:
            self.nm.pop()

    def from_alt(self, n: str) -> None:
        self.op("OP_FROMALTSTACK")
        self.nm.append(n)

    def rename(self, n: str) -> None:
        if self.nm:
            self.nm[-1] = n

    def raw_block(
        self,
        consume: list[str],
        produce: str,
        fn: Callable[[Callable[["StackOp"], None]], None],
    ) -> None:
        """Emit raw opcodes; tracker only records net stack effect.

        *produce* = "" means no output pushed.
        """
        for _ in reversed(consume):
            if self.nm:
                self.nm.pop()
        fn(self.e)
        if produce:
            self.nm.append(produce)

    def emit_if(
        self,
        cond_name: str,
        then_fn: Callable[[Callable[["StackOp"], None]], None],
        else_fn: Callable[[Callable[["StackOp"], None]], None],
        result_name: str,
    ) -> None:
        """Emit if/else with tracked stack effect.

        *result_name* = "" means no result pushed.
        """
        self.to_top(cond_name)
        # condition consumed
        if self.nm:
            self.nm.pop()
        then_ops: list["StackOp"] = []
        else_ops: list["StackOp"] = []
        then_fn(lambda op: then_ops.append(op))
        else_fn(lambda op: else_ops.append(op))
        self.e(_make_stack_op(op="if", then=then_ops, else_=else_ops))
        if result_name:
            self.nm.append(result_name)


# ===========================================================================
# Field arithmetic helpers
# ===========================================================================

def _ec_push_field_p(t: ECTracker, name: str) -> None:
    """Push the field prime p onto the stack as a script number."""
    t.push_big_int(name, EC_FIELD_P)


def _ec_field_mod(t: ECTracker, a_name: str, result_name: str) -> None:
    """Reduce TOS mod p, ensuring non-negative result."""
    t.to_top(a_name)
    _ec_push_field_p(t, "_fmod_p")
    # (a % p + p) % p
    def _fn(e: Callable) -> None:
        e(_make_stack_op(op="opcode", code="OP_2DUP"))   # a p a p
        e(_make_stack_op(op="opcode", code="OP_MOD"))     # a p (a%p)
        e(_make_stack_op(op="rot"))                        # p (a%p) a
        e(_make_stack_op(op="drop"))                       # p (a%p)
        e(_make_stack_op(op="over"))                       # p (a%p) p
        e(_make_stack_op(op="opcode", code="OP_ADD"))      # p (a%p+p)
        e(_make_stack_op(op="swap"))                       # (a%p+p) p
        e(_make_stack_op(op="opcode", code="OP_MOD"))      # ((a%p+p)%p)
    t.raw_block([a_name, "_fmod_p"], result_name, _fn)


def _ec_field_add(t: ECTracker, a_name: str, b_name: str, result_name: str) -> None:
    """Compute (a + b) mod p."""
    t.to_top(a_name)
    t.to_top(b_name)
    t.raw_block([a_name, b_name], "_fadd_sum", lambda e: e(_make_stack_op(op="opcode", code="OP_ADD")))
    _ec_field_mod(t, "_fadd_sum", result_name)


def _ec_field_sub(t: ECTracker, a_name: str, b_name: str, result_name: str) -> None:
    """Compute (a - b) mod p (non-negative)."""
    t.to_top(a_name)
    t.to_top(b_name)
    t.raw_block([a_name, b_name], "_fsub_diff", lambda e: e(_make_stack_op(op="opcode", code="OP_SUB")))
    _ec_field_mod(t, "_fsub_diff", result_name)


def _ec_field_mul(t: ECTracker, a_name: str, b_name: str, result_name: str) -> None:
    """Compute (a * b) mod p."""
    t.to_top(a_name)
    t.to_top(b_name)
    t.raw_block([a_name, b_name], "_fmul_prod", lambda e: e(_make_stack_op(op="opcode", code="OP_MUL")))
    _ec_field_mod(t, "_fmul_prod", result_name)


def _ec_field_mul_const(t: ECTracker, a_name: str, c: int, result_name: str) -> None:
    """Compute (a * c) mod p where c is a small constant."""
    t.to_top(a_name)

    def _fmc_body(e: Callable[["StackOp"], None]) -> None:
        if c == 2:
            # Use OP_2MUL (single opcode, no push needed)
            e(_make_stack_op(op="opcode", code="OP_2MUL"))
        else:
            e(_make_stack_op(op="push", value=_big_int_push(c)))
            e(_make_stack_op(op="opcode", code="OP_MUL"))

    t.raw_block([a_name], "_fmc_prod", _fmc_body)
    _ec_field_mod(t, "_fmc_prod", result_name)


def _ec_field_sqr(t: ECTracker, a_name: str, result_name: str) -> None:
    """Compute (a * a) mod p."""
    t.copy_to_top(a_name, "_fsqr_copy")
    _ec_field_mul(t, a_name, "_fsqr_copy", result_name)


def _ec_field_inv(t: ECTracker, a_name: str, result_name: str) -> None:
    """Compute a^(p-2) mod p via square-and-multiply.

    Consumes *a_name* from the tracker.
    """
    # p-2 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2D
    # Bits 255..32: 224 bits, all 1 except bit 32 which is 0
    # Bits 31..0: 0xFFFFFC2D

    # Start: result = a (bit 255 = 1)
    t.copy_to_top(a_name, "_inv_r")
    # Bits 254 down to 33: all 1's (222 bits). Bit 32 is 0 (handled below).
    for _ in range(222):
        _ec_field_sqr(t, "_inv_r", "_inv_r2")
        t.rename("_inv_r")
        t.copy_to_top(a_name, "_inv_a")
        _ec_field_mul(t, "_inv_r", "_inv_a", "_inv_m")
        t.rename("_inv_r")
    # Bit 32 is 0: square only (no multiply)
    _ec_field_sqr(t, "_inv_r", "_inv_r2")
    t.rename("_inv_r")
    # Bits 31 down to 0 of p-2
    low_bits = EC_FIELD_P_MINUS_2 & 0xFFFFFFFF
    for i in range(31, -1, -1):
        _ec_field_sqr(t, "_inv_r", "_inv_r2")
        t.rename("_inv_r")
        if (low_bits >> i) & 1 == 1:
            t.copy_to_top(a_name, "_inv_a")
            _ec_field_mul(t, "_inv_r", "_inv_a", "_inv_m")
            t.rename("_inv_r")
    # Clean up original input and rename result
    t.to_top(a_name)
    t.drop()
    t.to_top("_inv_r")
    t.rename(result_name)


# ===========================================================================
# Point decompose / compose
# ===========================================================================

def _ec_emit_reverse32(e: Callable) -> None:
    """Emit inline byte reversal for a 32-byte value on TOS."""
    # Push empty accumulator, swap with data
    e(_make_stack_op(op="opcode", code="OP_0"))
    e(_make_stack_op(op="swap"))
    # 32 iterations: peel first byte, prepend to accumulator
    for _ in range(32):
        # Stack: [accum, remaining]
        e(_make_stack_op(op="push", value=_big_int_push(1)))
        e(_make_stack_op(op="opcode", code="OP_SPLIT"))
        # Stack: [accum, byte0, rest]
        e(_make_stack_op(op="rot"))
        # Stack: [byte0, rest, accum]
        e(_make_stack_op(op="rot"))
        # Stack: [rest, accum, byte0]
        e(_make_stack_op(op="swap"))
        # Stack: [rest, byte0, accum]
        e(_make_stack_op(op="opcode", code="OP_CAT"))
        # Stack: [rest, byte0||accum]
        e(_make_stack_op(op="swap"))
        # Stack: [byte0||accum, rest]
    # Stack: [reversed, empty]
    e(_make_stack_op(op="drop"))


def emit_point_len_verify(e: Callable, want: int) -> None:
    """CL-BUG-095 -- length gate for a ``Point`` argument, ABORTING form.

    A ``Point`` is DEFINED as exactly *want* bytes (x || y, big-endian, no
    prefix). Nothing checked that: ``Point`` carries no width in the builtin
    table, and every one of these values arrives as an unlock argument, so the
    blob is attacker-sized. Surplus bytes were then silently DISCARDED, because
    ``_ec_decompose_point`` splits at the coordinate width and
    ``_ec_emit_reverse32`` reverses exactly 32 bytes and drops whatever is left
    over -- so ``ecOnCurve(G || 0xff)`` returned TRUE and ``ecEncodeCompressed``
    took its parity bit from the surplus.

    This is NOT a new failure channel. An UNDER-length point already aborted, by
    accident: ``OP_SPLIT`` runs off the end of the value. The gate makes the same
    outcome explicit, and extends it to the over-length case that used to pass.

    Aborting is right for every Point consumer that produces a VALUE and has no
    error channel to report through -- ``ecAdd``, ``ecMul``, ``ecNegate``,
    ``ecPointX``, ``ecPointY``, ``ecEncodeCompressed``. There is no correct value
    to return for a blob that is not a point. The PREDICATES (``ecOnCurve`` and
    friends) use ``emit_point_length_gate`` below instead, because for them "no"
    is an answer.
    """
    e(_make_stack_op(op="opcode", code="OP_SIZE"))
    e(_make_stack_op(op="push", value=_big_int_push(want)))
    e(_make_stack_op(op="opcode", code="OP_NUMEQUALVERIFY"))


def emit_point_length_gate(t: ECTracker, name: str, want: int, flag_name: str) -> None:
    """CL-BUG-095 -- length gate for a ``Point`` argument, CLAMPING form.

    Leaves ``[flag, clamped]``, where ``clamped`` is the value forced to exactly
    *want* bytes (``v || 00*want`` split at *want*, tail dropped) and ``flag`` is
    ``OP_SIZE(v) == want``.

    Same shape, and the same reasoning, as ``_c_emit_length_gate`` in
    p256_p384.py: the clamp exists so the gate can stay a FLAG. It is used by the
    on-curve predicates, whose whole job is to answer "is this an acceptable
    point?" over untrusted bytes -- and for a wrong-length blob the correct
    answer is ``false``, not an aborted script. Aborting would break
    ``if (ecOnCurve(p)) { ... } else { ... }``, which is the exact idiom this
    module's own comments tell contract authors to write. The caller ANDs *flag*
    into its boolean result, so whatever the clamped bytes happen to compute can
    never make a wrong-length point certify as on-curve.

    Branch-free: the emitted op sequence, and the tracker's static stack model,
    are identical for every input length.
    """
    t.to_top(name)

    def _gate(e: Callable) -> None:
        e(_make_stack_op(op="opcode", code="OP_SIZE"))
        e(_make_stack_op(op="push", value=_big_int_push(want)))
        e(_make_stack_op(op="opcode", code="OP_NUMEQUAL"))
        e(_make_stack_op(op="swap"))
        e(_make_stack_op(op="push", value=_make_push_value(kind="bytes", bytes_=bytes(want))))
        e(_make_stack_op(op="opcode", code="OP_CAT"))
        e(_make_stack_op(op="push", value=_big_int_push(want)))
        e(_make_stack_op(op="opcode", code="OP_SPLIT"))
        e(_make_stack_op(op="drop"))

    t.raw_block([name], "", _gate)
    t.nm.append(flag_name)
    t.nm.append(name)


def _ec_decompose_point(t: ECTracker, point_name: str, x_name: str, y_name: str) -> None:
    """Decompose a 64-byte Point into (x_num, y_num) on stack.

    Consumes *point_name*, produces *x_name* and *y_name*.
    """
    t.to_top(point_name)
    # OP_SPLIT at 32 produces x_bytes (bottom) and y_bytes (top) -- but only for
    # a value that really is 64 bytes. CL-BUG-095: gate the width first, here,
    # so every consumer that decomposes a Point inherits the check.
    def _split(e: Callable) -> None:
        emit_point_len_verify(e, 64)
        e(_make_stack_op(op="push", value=_big_int_push(32)))
        e(_make_stack_op(op="opcode", code="OP_SPLIT"))
    t.raw_block([point_name], "", _split)
    # Manually track the two new items
    t.nm.append("_dp_xb")
    t.nm.append("_dp_yb")

    # Convert y_bytes (on top) to num
    # Reverse from BE to LE, append 0x00 sign byte to ensure unsigned, then BIN2NUM
    def _convert_y(e: Callable) -> None:
        _ec_emit_reverse32(e)
        e(_make_stack_op(op="push", value=_make_push_value(kind="bytes", bytes_=b"\x00")))
        e(_make_stack_op(op="opcode", code="OP_CAT"))
        e(_make_stack_op(op="opcode", code="OP_BIN2NUM"))
    t.raw_block(["_dp_yb"], y_name, _convert_y)

    # Convert x_bytes to num
    t.to_top("_dp_xb")
    def _convert_x(e: Callable) -> None:
        _ec_emit_reverse32(e)
        e(_make_stack_op(op="push", value=_make_push_value(kind="bytes", bytes_=b"\x00")))
        e(_make_stack_op(op="opcode", code="OP_CAT"))
        e(_make_stack_op(op="opcode", code="OP_BIN2NUM"))
    t.raw_block(["_dp_xb"], x_name, _convert_x)

    # Stack: [yName, xName] -- swap to standard order [xName, yName]
    t.swap()


def _ec_compose_point(t: ECTracker, x_name: str, y_name: str, result_name: str) -> None:
    """Compose (x_num, y_num) into a 64-byte Point.

    Consumes *x_name* and *y_name*, produces *result_name*.
    """
    # Convert x to 32-byte big-endian
    t.to_top(x_name)
    def _convert_x(e: Callable) -> None:
        e(_make_stack_op(op="push", value=_big_int_push(33)))
        e(_make_stack_op(op="opcode", code="OP_NUM2BIN"))
        # Drop the sign byte (last byte) -- split at 32, keep left
        e(_make_stack_op(op="push", value=_big_int_push(32)))
        e(_make_stack_op(op="opcode", code="OP_SPLIT"))
        e(_make_stack_op(op="drop"))
        _ec_emit_reverse32(e)
    t.raw_block([x_name], "_cp_xb", _convert_x)

    # Convert y to 32-byte big-endian
    t.to_top(y_name)
    def _convert_y(e: Callable) -> None:
        e(_make_stack_op(op="push", value=_big_int_push(33)))
        e(_make_stack_op(op="opcode", code="OP_NUM2BIN"))
        e(_make_stack_op(op="push", value=_big_int_push(32)))
        e(_make_stack_op(op="opcode", code="OP_SPLIT"))
        e(_make_stack_op(op="drop"))
        _ec_emit_reverse32(e)
    t.raw_block([y_name], "_cp_yb", _convert_y)

    # Cat: x_be || y_be (x is below y after the two to_top calls)
    t.to_top("_cp_xb")
    t.to_top("_cp_yb")
    t.raw_block(["_cp_xb", "_cp_yb"], result_name, lambda e: e(_make_stack_op(op="opcode", code="OP_CAT")))


# ===========================================================================
# Affine point addition (for ecAdd)
# ===========================================================================

def _ec_emit_coord_canon_verify(t: ECTracker, x_name: str, y_name: str) -> None:
    """R-117: a Point's two coordinates must be FIELD ELEMENTS, aborting form.

    ``_ec_decompose_point`` BIN2NUMs each half of the blob as an unsigned
    integer, so any value that fits in the coordinate width is accepted --
    ``x + p`` included, whenever ``x + p < 2**256`` (on secp256k1 that is every
    ``x < 2**32 + 977``). Downstream field arithmetic reduces mod p, so
    ``(x+p)||y`` behaves as the point ``(x, y)``; ``_ec_affine_add``'s two case
    selectors do NOT reduce, and they are bare OP_NUMEQUAL on these raw values::

        cond   = (px == qx) AND (py == qy)      "same point" -> tangent
        notinf = NOT(px == qx AND NOT cond)     "P and -P"   -> the O mask

    so for P and its alias both read 0, the chord path runs on two equal points,
    ``den_chord = qx - px == 0 (mod p)``, and ``_ec_field_inv`` is Fermat with
    inv(0) = 0. Measured before this gate landed, x = 1: ``ecAdd(P, P)`` gave
    the correct 2P and ``ecAdd(P, P')`` gave x = p-2 -- a script that SUCCEEDED
    and returned a blob that is not a point. Both the doubling case and the
    P + (-P) case are driven by these selectors, so both are defeated by the
    same trick.

    REJECT rather than reduce: ``emit_ec_on_curve`` already answers "no" to a
    non-canonical encoding, so reducing here would leave the predicate and the
    value builtins disagreeing about whether the blob is a point at all. This is
    also the policy CL-BUG-095 set for the WIDTH -- predicates clamp and flag,
    value producers OP_VERIFY.

    Callers are the user-facing value builtins only; deliberately NOT folded
    into ``_ec_decompose_point``, which also runs inside ``emit_ec_on_curve``
    and must stay total.

    ``x`` and ``y`` are unsigned by construction, so "< p" is the whole check.
    """
    t.copy_to_top(x_name, "_cc_x")
    _ec_push_field_p(t, "_cc_px")
    t.raw_block(["_cc_x", "_cc_px"], "_cc_xok", lambda e: e(_make_stack_op(op="opcode", code="OP_LESSTHAN")))
    t.copy_to_top(y_name, "_cc_y")
    _ec_push_field_p(t, "_cc_py")
    t.raw_block(["_cc_y", "_cc_py"], "_cc_yok", lambda e: e(_make_stack_op(op="opcode", code="OP_LESSTHAN")))

    def _and_verify(e):
        e(_make_stack_op(op="opcode", code="OP_BOOLAND"))
        e(_make_stack_op(op="opcode", code="OP_VERIFY"))

    t.raw_block(["_cc_xok", "_cc_yok"], "", _and_verify)


def _ec_emit_point_canon_verify(emit: Callable) -> None:
    """F-0044: gate the Point on TOS, aborting form: 64 bytes, x < p and y < p.
    Checks a copy, so the point stays in place for the caller.

    For ecEncodeCompressed, which works on the raw bytes. Width alone left one
    point with several accepted encodings: p is odd, so (x, y + p) compressed to
    the key of -P, and (x + p, y) gave a key that is no field element at all. A
    nullifier or key-hash check could be passed twice with one point. The point
    at infinity (64 zero bytes) passes: 0 < p. There is no on-curve check here;
    ecOnCurve is that check.
    """
    t = ECTracker(["_pt"], emit)
    t.copy_to_top("_pt", "_pcv")
    _ec_decompose_point(t, "_pcv", "_pcv_x", "_pcv_y")
    _ec_emit_coord_canon_verify(t, "_pcv_x", "_pcv_y")
    t.drop()
    t.drop()


def _ec_affine_add(t: ECTracker) -> None:
    """Perform affine point addition.

    Expects px, py, qx, qy on tracker. Produces rx, ry. Consumes all four inputs.
    """
    # The chord slope s = (qy - py) / (qx - px) is undefined when P == Q: the
    # denominator is zero and the correct slope is the TANGENT, 3px^2 / (2py).
    # Without this, ecAdd(P, P) silently produced a wrong point, so every
    # contract that doubled deployed an unspendable script.
    #
    # Both cases are `s = num / den`, so only the NUMERATOR and DENOMINATOR are
    # selected and the single expensive field_inv still runs exactly once.
    # rx and ry below are already correct for doubling.
    #
    #   cond   = (px == qx) AND (py == qy)     1 when doubling, else 0
    #   num    = cond ? 3*px^2 : (qy - py)
    #   den    = cond ? 2*py   : (qx - px)
    #
    # selected as `b + cond*(a - b)`, which needs no branch and keeps the
    # emitted op sequence identical on both paths.
    #
    # THE THIRD CASE, P == -Q: px == qx but py != qy. Testing px == qx ALONE
    # sends it down the tangent path and returns 2P -- an on-curve, entirely
    # plausible, WRONG point. Before the doubling fix the chord path ran there,
    # divided by zero (_ec_field_inv is Fermat, inv(0) = 0) and produced an
    # OFF-curve blob, so `assert(ecOnCurve(ecAdd(a, b)))` -- the idiom this
    # codegen tells authors to write -- happened to reject it. Selecting on px
    # alone would have silently disarmed that.
    #
    # P + (-P) is the point at infinity, which affine x||y cannot represent.
    # This codegen already has a representation for O: the ALL-ZERO blob, which
    # is what `ecMul(P, 0n)` returns and what the `ec-mulgen-linear` rewrite in
    # optimizer/ec-rules.json produces for k1 + k2 == 0 (mod n). So return that,
    # by masking the result with `notinf = NOT(px == qx AND NOT cond)`:
    #
    #   - it agrees with the rewrite, so the same source cannot give two answers
    #     depending on whether the optimizer fired;
    #   - O is not on the curve (0^2 != 0^3 + 7), so the on-curve gate rejects
    #     it and the idiom above works again;
    #   - it adds no failure channel to what is a pure value-producing
    #     expression, the same reason _ec_emit_scalar_reduce reduces instead of
    #     rejecting.
    #
    # The mask is a bare OP_MUL with no reduction: rx, ry are already in [0, p)
    # and notinf is 0 or 1, so the product is canonical either way.
    t.copy_to_top("px", "_px_eq")
    t.copy_to_top("qx", "_qx_eq")

    def _eq(e: Callable[["StackOp"], None]) -> None:
        e(_make_stack_op(op="opcode", code="OP_NUMEQUAL"))

    t.raw_block(["_px_eq", "_qx_eq"], "_xeq", _eq)
    t.copy_to_top("py", "_py_eq")
    t.copy_to_top("qy", "_qy_eq")
    t.raw_block(["_py_eq", "_qy_eq"], "_yeq", _eq)
    t.copy_to_top("_xeq", "_xeq_c")
    t.to_top("_yeq")
    t.raw_block(["_xeq_c", "_yeq"], "_cond",
                lambda e: e(_make_stack_op(op="opcode", code="OP_BOOLAND")))

    # notinf = NOT(xeq - cond): xeq - cond is 1 exactly when px == qx and the
    # points are not equal, i.e. exactly the P == -Q case.
    t.to_top("_xeq")
    t.copy_to_top("_cond", "_cond_c")

    def _sub_not(e: Callable[["StackOp"], None]) -> None:
        e(_make_stack_op(op="opcode", code="OP_SUB"))
        e(_make_stack_op(op="opcode", code="OP_NOT"))

    t.raw_block(["_xeq", "_cond_c"], "_notinf", _sub_not)

    # N-110: the tangent has no denominator when py == 0 (2*py == 0, and
    # _ec_field_inv is Fermat, so inv(0) = 0 would silently return
    # (p - 2px, 0)). No secp256k1 point has y == 0, so only an off-curve
    # operand gets here. ABORT — the one failure channel this adder has
    # besides the operand gates:
    #   ok = NOT(cond AND px != 0 AND py == 0)
    # px != 0 exempts O + O, which is cond = 1 with py == 0 and must stay O.
    t.copy_to_top("px", "_px_g")
    t.copy_to_top("py", "_py_g")
    t.copy_to_top("_cond", "_cond_g")

    def _tangent_y0_verify(e: Callable[["StackOp"], None]) -> None:
        e(_make_stack_op(op="opcode", code="OP_SWAP"))
        e(_make_stack_op(op="opcode", code="OP_NOT"))
        e(_make_stack_op(op="opcode", code="OP_BOOLAND"))
        e(_make_stack_op(op="opcode", code="OP_BOOLAND"))
        e(_make_stack_op(op="opcode", code="OP_NOT"))
        e(_make_stack_op(op="opcode", code="OP_VERIFY"))

    t.raw_block(["_px_g", "_py_g", "_cond_g"], "", _tangent_y0_verify)

    # chord numerator / denominator
    t.copy_to_top("qy", "_qy1")
    t.copy_to_top("py", "_py1")
    _ec_field_sub(t, "_qy1", "_py1", "_num_chord")
    t.copy_to_top("qx", "_qx1")
    t.copy_to_top("px", "_px1")
    _ec_field_sub(t, "_qx1", "_px1", "_den_chord")

    # tangent numerator / denominator: 3*px^2 and 2*py
    t.copy_to_top("px", "_px_t")
    _ec_field_sqr(t, "_px_t", "_px_sq")
    _ec_field_mul_const(t, "_px_sq", 3, "_num_tan")
    t.copy_to_top("py", "_py_t")
    _ec_field_mul_const(t, "_py_t", 2, "_den_tan")

    # num = num_chord + cond*(num_tan - num_chord)
    t.copy_to_top("_num_chord", "_num_chord_c")
    _ec_field_sub(t, "_num_tan", "_num_chord_c", "_num_diff")
    t.copy_to_top("_cond", "_cond_n")
    _ec_field_mul(t, "_num_diff", "_cond_n", "_num_sel")
    _ec_field_add(t, "_num_chord", "_num_sel", "_s_num")

    # den = den_chord + cond*(den_tan - den_chord)
    t.copy_to_top("_den_chord", "_den_chord_c")
    _ec_field_sub(t, "_den_tan", "_den_chord_c", "_den_diff")
    t.to_top("_cond")
    t.rename("_cond_d")
    _ec_field_mul(t, "_den_diff", "_cond_d", "_den_sel")
    _ec_field_add(t, "_den_chord", "_den_sel", "_s_den")

    # s = s_num / s_den mod p
    _ec_field_inv(t, "_s_den", "_s_den_inv")
    _ec_field_mul(t, "_s_num", "_s_den_inv", "_s")

    # rx = s^2 - px - qx mod p
    t.copy_to_top("_s", "_s_keep")
    _ec_field_sqr(t, "_s", "_s2")
    t.copy_to_top("px", "_px2")
    _ec_field_sub(t, "_s2", "_px2", "_rx1")
    t.copy_to_top("qx", "_qx2")
    _ec_field_sub(t, "_rx1", "_qx2", "rx")

    # ry = s * (px - rx) - py mod p
    t.copy_to_top("px", "_px3")
    t.copy_to_top("rx", "_rx2")
    _ec_field_sub(t, "_px3", "_rx2", "_px_rx")
    _ec_field_mul(t, "_s_keep", "_px_rx", "_s_px_rx")
    t.copy_to_top("py", "_py2")
    _ec_field_sub(t, "_s_px_rx", "_py2", "ry")

    # CL-BUG-096: select over the infinity operands and the P == -Q case, and
    # consume px/py/qx/qy in doing so. This subsumes the standalone `notinf`
    # mask that used to live here. See emit_affine_infinity_select.
    emit_affine_infinity_select(t)


def emit_affine_infinity_select(t: ECTracker) -> None:
    """CL-BUG-096 -- the infinity-operand case of affine addition, shared by
    secp256k1 and the two NIST curves because it is pure integer masking and
    touches no field parameter.

    The group law has an identity, and this codegen has a representation for it:
    the ALL-ZERO blob. It is not a theoretical value -- the codegen MANUFACTURES
    it, from ``ecMul(P, k)`` whenever k == 0 (mod n), from affine_add's own
    P + (-P) masking, and from the ``ec-mul-zero`` / ``ec-add-negate-cancel``
    rewrites in optimizer/ec-rules.json. ``_ec_affine_add`` nonetheless had no
    case for it: fed (G, O) it took the chord path with s = Gy/Gx and returned
    an off-curve blob from a script that SUCCEEDED.

    And the always-on EC optimizer already believed the right answer:
    ``ec-add-identity-right`` / ``-left`` rewrite ``ecAdd($x, INFINITY)`` to
    ``$x``. So the same source meant "P" with the optimizer on and "garbage"
    with it off. Fixing the adder rather than deleting the two rules is the only
    option that works, because the rules cannot see a zero scalar that only
    exists at runtime -- deleting them would leave the runtime path just as
    wrong and rewrite nothing.

    Branch-free, in the style the rest of this adder uses. Exactly one of the
    three masks is 1 and the other two are 0, so the sum selects one term::

        pinf = (px == 0) AND (py == 0)          P is O
        qinf = (qx == 0) AND (qy == 0)          Q is O
        usep = qinf AND NOT pinf                -> answer is P
        useq = pinf                             -> answer is Q  (covers O + O = O)
        user = notinf AND NOT(pinf OR qinf)     -> answer is the computed sum

    ``user`` folds in the pre-existing ``notinf`` mask (the P == -Q case), so
    P + (-P) still yields the all-zero blob and nothing about that case changes.

    Requiring BOTH coordinates to be zero is load-bearing, not belt-and-braces.
    x = 0 has genuine curve points whenever the curve's b is a quadratic residue
    -- (0, sqrt(b)) -- and testing x alone would map them to O. y = 0 has none
    on any of these three curves (all have prime order, so no point of order 2),
    but the conjunction makes that fact not need to be true.

    Plain OP_MUL / OP_ADD with no field reduction: px, qx, rx are already in
    [0, p) and the masks are 0 or 1, so each product and the sum are canonical.

    Consumes px, py, qx, qy and the field-computed rx, ry; leaves the selected
    rx, ry in their place.
    """
    def _numequal(e: Callable[["StackOp"], None]) -> None:
        e(_make_stack_op(op="opcode", code="OP_NUMEQUAL"))

    def _booland(e: Callable[["StackOp"], None]) -> None:
        e(_make_stack_op(op="opcode", code="OP_BOOLAND"))

    def _boolor(e: Callable[["StackOp"], None]) -> None:
        e(_make_stack_op(op="opcode", code="OP_BOOLOR"))

    def _not_booland(e: Callable[["StackOp"], None]) -> None:
        e(_make_stack_op(op="opcode", code="OP_NOT"))
        e(_make_stack_op(op="opcode", code="OP_BOOLAND"))

    def _mul(e: Callable[["StackOp"], None]) -> None:
        e(_make_stack_op(op="opcode", code="OP_MUL"))

    def _add(e: Callable[["StackOp"], None]) -> None:
        e(_make_stack_op(op="opcode", code="OP_ADD"))

    # pinf = (px == 0) AND (py == 0)
    t.copy_to_top("px", "_px_z")
    t.push_int("_zero_px", 0)
    t.raw_block(["_px_z", "_zero_px"], "_pxz", _numequal)
    t.copy_to_top("py", "_py_z")
    t.push_int("_zero_py", 0)
    t.raw_block(["_py_z", "_zero_py"], "_pyz", _numequal)
    t.raw_block(["_pxz", "_pyz"], "_pinf", _booland)

    # qinf = (qx == 0) AND (qy == 0)
    t.copy_to_top("qx", "_qx_z")
    t.push_int("_zero_qx", 0)
    t.raw_block(["_qx_z", "_zero_qx"], "_qxz", _numequal)
    t.copy_to_top("qy", "_qy_z")
    t.push_int("_zero_qy", 0)
    t.raw_block(["_qy_z", "_zero_qy"], "_qyz", _numequal)
    t.raw_block(["_qxz", "_qyz"], "_qinf", _booland)

    # usep = qinf AND NOT pinf
    t.copy_to_top("_qinf", "_usep_q")
    t.copy_to_top("_pinf", "_usep_p")
    t.raw_block(["_usep_q", "_usep_p"], "_usep", _not_booland)

    # useq = pinf
    t.copy_to_top("_pinf", "_useq")

    # user = notinf AND NOT(pinf OR qinf)
    t.to_top("_pinf")
    t.to_top("_qinf")
    t.raw_block(["_pinf", "_qinf"], "_anyinf", _boolor)
    t.to_top("_notinf")
    t.to_top("_anyinf")
    t.raw_block(["_notinf", "_anyinf"], "_user", _not_booland)

    # rx = px*usep + qx*useq + rx*user
    t.to_top("px")
    t.copy_to_top("_usep", "_usep_x")
    t.raw_block(["px", "_usep_x"], "_selx_p", _mul)
    t.to_top("qx")
    t.copy_to_top("_useq", "_useq_x")
    t.raw_block(["qx", "_useq_x"], "_selx_q", _mul)
    t.to_top("rx")
    t.copy_to_top("_user", "_user_x")
    t.raw_block(["rx", "_user_x"], "_selx_r", _mul)
    t.raw_block(["_selx_q", "_selx_r"], "_selx_qr", _add)
    t.raw_block(["_selx_p", "_selx_qr"], "rx", _add)

    # ry = py*usep + qy*useq + ry*user  (last use of each mask: consume them)
    t.to_top("py")
    t.to_top("_usep")
    t.raw_block(["py", "_usep"], "_sely_p", _mul)
    t.to_top("qy")
    t.to_top("_useq")
    t.raw_block(["qy", "_useq"], "_sely_q", _mul)
    t.to_top("ry")
    t.to_top("_user")
    t.raw_block(["ry", "_user"], "_sely_r", _mul)
    t.raw_block(["_sely_q", "_sely_r"], "_sely_qr", _add)
    t.raw_block(["_sely_p", "_sely_qr"], "ry", _add)


# ===========================================================================
# Jacobian point operations (for ecMul)
# ===========================================================================

def _ec_jacobian_double(t: ECTracker) -> None:
    """Perform Jacobian point doubling (a=0 for secp256k1).

    Expects jx, jy, jz on tracker. Replaces with updated values.
    """
    # Save copies of jx, jy, jz for later use
    t.copy_to_top("jy", "_jy_save")
    t.copy_to_top("jx", "_jx_save")
    t.copy_to_top("jz", "_jz_save")

    # A = jy^2
    _ec_field_sqr(t, "jy", "_A")

    # B = 4 * jx * A
    t.copy_to_top("_A", "_A_save")
    _ec_field_mul(t, "jx", "_A", "_xA")
    t.push_int("_four", 4)
    _ec_field_mul(t, "_xA", "_four", "_B")

    # C = 8 * A^2
    _ec_field_sqr(t, "_A_save", "_A2")
    t.push_int("_eight", 8)
    _ec_field_mul(t, "_A2", "_eight", "_C")

    # D = 3 * X^2
    _ec_field_sqr(t, "_jx_save", "_x2")
    t.push_int("_three", 3)
    _ec_field_mul(t, "_x2", "_three", "_D")

    # nx = D^2 - 2*B
    t.copy_to_top("_D", "_D_save")
    t.copy_to_top("_B", "_B_save")
    _ec_field_sqr(t, "_D", "_D2")
    t.copy_to_top("_B", "_B1")
    _ec_field_mul_const(t, "_B1", 2, "_2B")
    _ec_field_sub(t, "_D2", "_2B", "_nx")

    # ny = D*(B - nx) - C
    t.copy_to_top("_nx", "_nx_copy")
    _ec_field_sub(t, "_B_save", "_nx_copy", "_B_nx")
    _ec_field_mul(t, "_D_save", "_B_nx", "_D_B_nx")
    _ec_field_sub(t, "_D_B_nx", "_C", "_ny")

    # nz = 2 * Y * Z
    _ec_field_mul(t, "_jy_save", "_jz_save", "_yz")
    _ec_field_mul_const(t, "_yz", 2, "_nz")

    # Clean up leftovers: _B and old jz (only copied, never consumed)
    t.to_top("_B")
    t.drop()
    t.to_top("jz")
    t.drop()
    t.to_top("_nx")
    t.rename("jx")
    t.to_top("_ny")
    t.rename("jy")
    t.to_top("_nz")
    t.rename("jz")


def _ec_jacobian_to_affine(t: ECTracker, rx_name: str, ry_name: str) -> None:
    """Convert Jacobian to affine coordinates.

    Consumes jx, jy, jz; produces *rx_name*, *ry_name*.
    """
    _ec_field_inv(t, "jz", "_zinv")
    t.copy_to_top("_zinv", "_zinv_keep")
    _ec_field_sqr(t, "_zinv", "_zinv2")
    t.copy_to_top("_zinv2", "_zinv2_keep")
    _ec_field_mul(t, "_zinv_keep", "_zinv2", "_zinv3")
    _ec_field_mul(t, "jx", "_zinv2_keep", rx_name)
    _ec_field_mul(t, "jy", "_zinv3", ry_name)


# ===========================================================================
# Jacobian mixed addition (P_jacobian + Q_affine)
# ===========================================================================

def _ec_build_jacobian_add_affine_inline(e: Callable, t: ECTracker) -> None:
    """Build Jacobian mixed-add ops for use inside OP_IF.

    Uses an inner ECTracker to leverage field arithmetic helpers.

    Stack layout: [..., ax, ay, _k, jx, jy, jz]
    After:        [..., ax, ay, _k, jx', jy', jz']
    """
    # Create inner tracker with cloned stack state
    _ec_jacobian_add_affine_body(ECTracker(list(t.nm), e), False)


def _ec_jacobian_add_affine_body(it: ECTracker, keep_hr: bool) -> None:
    """The mixed-add itself, emitting through a tracker the caller owns.

    ``keep_hr`` additionally leaves copies of H and R on the stack. They are the
    exception detector: H = U2 - X1 and R = S2 - Y1 are both zero exactly when
    the Jacobian accumulator is the same curve point as the affine operand, the
    one case these formulas cannot compute (see
    _ec_build_jacobian_add_or_double_inline).
    """
    # Save copies of values that get consumed but are needed later
    it.copy_to_top("jz", "_jz_for_z1cu")   # consumed by Z1sq, needed for Z1cu
    it.copy_to_top("jz", "_jz_for_z3")     # needed for Z3
    it.copy_to_top("jy", "_jy_for_y3")     # consumed by R, needed for Y3
    it.copy_to_top("jx", "_jx_for_u1h2")   # consumed by H, needed for U1H2

    # Z1sq = jz^2
    _ec_field_sqr(it, "jz", "_Z1sq")

    # Z1cu = _jz_for_z1cu * Z1sq (copy Z1sq for U2)
    it.copy_to_top("_Z1sq", "_Z1sq_for_u2")
    _ec_field_mul(it, "_jz_for_z1cu", "_Z1sq", "_Z1cu")

    # U2 = ax * Z1sq_for_u2
    it.copy_to_top("ax", "_ax_c")
    _ec_field_mul(it, "_ax_c", "_Z1sq_for_u2", "_U2")

    # S2 = ay * Z1cu
    it.copy_to_top("ay", "_ay_c")
    _ec_field_mul(it, "_ay_c", "_Z1cu", "_S2")

    # H = U2 - jx
    _ec_field_sub(it, "_U2", "jx", "_H")

    # R = S2 - jy
    _ec_field_sub(it, "_S2", "jy", "_R")

    if keep_hr:
        it.copy_to_top("_H", "_H_keep")
        it.copy_to_top("_R", "_R_keep")

    # Save copies of H (consumed by H2 sqr, needed for H3 and Z3)
    it.copy_to_top("_H", "_H_for_h3")
    it.copy_to_top("_H", "_H_for_z3")

    # H2 = H^2
    _ec_field_sqr(it, "_H", "_H2")

    # Save H2 for U1H2
    it.copy_to_top("_H2", "_H2_for_u1h2")

    # H3 = H_for_h3 * H2
    _ec_field_mul(it, "_H_for_h3", "_H2", "_H3")

    # U1H2 = _jx_for_u1h2 * H2_for_u1h2
    _ec_field_mul(it, "_jx_for_u1h2", "_H2_for_u1h2", "_U1H2")

    # Save R, U1H2, H3 for Y3 computation
    it.copy_to_top("_R", "_R_for_y3")
    it.copy_to_top("_U1H2", "_U1H2_for_y3")
    it.copy_to_top("_H3", "_H3_for_y3")

    # X3 = R^2 - H3 - 2*U1H2
    _ec_field_sqr(it, "_R", "_R2")
    _ec_field_sub(it, "_R2", "_H3", "_x3_tmp")
    _ec_field_mul_const(it, "_U1H2", 2, "_2U1H2")
    _ec_field_sub(it, "_x3_tmp", "_2U1H2", "_X3")

    # Y3 = R_for_y3*(U1H2_for_y3 - X3) - jy_for_y3*H3_for_y3
    it.copy_to_top("_X3", "_X3_c")
    _ec_field_sub(it, "_U1H2_for_y3", "_X3_c", "_u_minus_x")
    _ec_field_mul(it, "_R_for_y3", "_u_minus_x", "_r_tmp")
    _ec_field_mul(it, "_jy_for_y3", "_H3_for_y3", "_jy_h3")
    _ec_field_sub(it, "_r_tmp", "_jy_h3", "_Y3")

    # Z3 = _jz_for_z3 * _H_for_z3
    _ec_field_mul(it, "_jz_for_z3", "_H_for_z3", "_Z3")

    # Rename results to jx/jy/jz
    it.to_top("_X3")
    it.rename("jx")
    it.to_top("_Y3")
    it.rename("jy")
    it.to_top("_Z3")
    it.rename("jz")


def _ec_select_coord(
    t: ECTracker, add_name: str, dbl_name: str, cond_name: str, result_name: str
) -> None:
    """Branchless select of one Jacobian coordinate: ``add + cond*(dbl - add)``.

    Same shape as the numerator/denominator select in _ec_affine_add, so both
    paths emit the identical op sequence and the tracker's static stack model
    holds. Consumes add_name, dbl_name and cond_name.
    """
    t.copy_to_top(add_name, "_sel_add_c")
    _ec_field_sub(t, dbl_name, "_sel_add_c", "_sel_diff")
    _ec_field_mul(t, "_sel_diff", cond_name, "_sel_scaled")
    _ec_field_add(t, add_name, "_sel_scaled", result_name)


def _ec_build_jacobian_add_or_double_inline(e: Callable, t: ECTracker) -> None:
    """The ladder's LAST conditional step: mixed-add, but correct when the
    accumulator already equals the point being added.

    The Jacobian mixed-add cannot double. It computes H = U2 - X1, and when the
    two operands are the same curve point H = 0, so Z3 = Z1*H = 0 -- the point
    at infinity -- and since _ec_field_inv is Fermat (inv(0) = 0),
    _ec_jacobian_to_affine turns that into the ALL-ZERO point instead of 2P.
    ecMul(P, 2n) and ecMulGen(2n) returned 64 zero bytes.

    WHY ONLY THE LAST STEP. After step i the accumulator holds c_i*P where
    c_i = k' >> i and k' = k + 3n, so the conditional step adds P to
    (c_i - 1)*P. secp256k1 has cofactor 1, so P has order n and the degenerate
    cases are exactly c_i == 2 (mod n) -- accumulator == P -- and c_i == 0 or 1
    (mod n) -- accumulator == -P or O. c_i ranges over a CONTIGUOUS interval
    determined only by i, so this is decidable by interval arithmetic rather
    than by sampling, and over the whole domain k in [0, n-1] only two steps
    qualify, both at i = 0:

      k = 2  ->  c_0 = 3n+2 == 2, odd, so the add runs: accumulator == P. <- bug
      k = 0  ->  c_0 = 3n   == 0, odd, so the add runs: accumulator == -P,
                 true result the point at infinity, which affine coordinates
                 cannot represent; it stays the all-zero point, as before.

    At i >= 1, c_i lies in [3n>>i, (4n-1)>>i] -- the lower bound is 3n, not
    3n+1, because the reduce puts k = 0 in the domain -- and that interval
    contains no value == 0, 1 or 2 (mod n) that is also odd; c_256 = 2 is even,
    so no add runs. Handling H == 0 at every one of the 257 steps would cost
    ~70% more script bytes; handling it here costs 0.26%. The operand P is
    caller-supplied but cannot move the exception, because the condition depends
    only on c_i mod ord(P) and ord(P) = n for every point on the curve. Points
    that are NOT on the curve carry no such guarantee -- gate untrusted input on
    ecOnCurve first.

    THE ENTIRE ARGUMENT IS CONDITIONED ON k in [0, n-1], which is only true
    because emit_ec_mul reduces k mod n before adding 3n. That reduce landed one
    commit AFTER this select (03f50d48 then f16790a9). 03f50d48 ON ITS OWN IS
    UNSOUND: a last-step-only select while the scalar is still unbounded leaves
    c_i free to hit 0, 1 or 2 (mod n) at other steps. The two commits must land
    together and must never be bisected, cherry-picked or reverted apart.

    The interval argument does 100% of the work; there is no defence in depth
    here. In particular c_i == 1 (mod n) -- a pre-add accumulator of O -- is
    UNREACHABLE, not handled: were it reachable the select would still take the
    ADD path, because O is carried as Z1 = 0, which makes U2 = 0 and
    H = -X1 != 0. Anything that changes the +3n offset, the iteration count or
    the reduce must redo the interval check, not assume this still holds.

    Stack layout: [..., ax, ay, _k, jx, jy, jz] -- same in and out.
    """
    it = ECTracker(list(t.nm), e)

    # Keep the pre-add accumulator: it is what must be DOUBLED in the
    # exceptional case, and the add below consumes jx/jy/jz.
    it.copy_to_top("jx", "_sx")
    it.copy_to_top("jy", "_sy")
    it.copy_to_top("jz", "_sz")

    _ec_jacobian_add_affine_body(it, True)

    # cond = (H == 0) AND (R == 0). Requiring R == 0 too keeps the
    # accumulator == -P case (k = 0) on the add path, where Z3 = 0 correctly
    # signals the point at infinity.
    it.to_top("_H_keep")
    it.push_int("_zero_h", 0)
    it.raw_block(["_H_keep", "_zero_h"], "_h_is0",
                 lambda e2: e2(_make_stack_op(op="opcode", code="OP_NUMEQUAL")))
    it.to_top("_R_keep")
    it.push_int("_zero_r", 0)
    it.raw_block(["_R_keep", "_zero_r"], "_r_is0",
                 lambda e2: e2(_make_stack_op(op="opcode", code="OP_NUMEQUAL")))
    it.to_top("_h_is0")
    it.to_top("_r_is0")
    it.raw_block(["_h_is0", "_r_is0"], "_cond",
                 lambda e2: e2(_make_stack_op(op="opcode", code="OP_BOOLAND")))

    # Move the add result aside so _ec_jacobian_double can work on jx/jy/jz
    # again, this time holding the saved accumulator.
    it.to_top("jx")
    it.rename("_add_x")
    it.to_top("jy")
    it.rename("_add_y")
    it.to_top("jz")
    it.rename("_add_z")
    it.to_top("_sx")
    it.rename("jx")
    it.to_top("_sy")
    it.rename("jy")
    it.to_top("_sz")
    it.rename("jz")
    _ec_jacobian_double(it)
    it.to_top("jx")
    it.rename("_dbl_x")
    it.to_top("jy")
    it.rename("_dbl_y")
    it.to_top("jz")
    it.rename("_dbl_z")

    it.copy_to_top("_cond", "_cond_x")
    _ec_select_coord(it, "_add_x", "_dbl_x", "_cond_x", "jx")
    it.copy_to_top("_cond", "_cond_y")
    _ec_select_coord(it, "_add_y", "_dbl_y", "_cond_y", "jy")
    it.to_top("_cond")
    it.rename("_cond_z")
    _ec_select_coord(it, "_add_z", "_dbl_z", "_cond_z", "jz")


# ===========================================================================
# Public entry points (called from stack lowerer)
# ===========================================================================

def emit_ec_add(emit: Callable) -> None:
    """Add two points.

    Stack in: [point_a, point_b] (b on top)
    Stack out: [result_point]
    """
    t = ECTracker(["_pa", "_pb"], emit)
    _ec_decompose_point(t, "_pa", "px", "py")
    _ec_decompose_point(t, "_pb", "qx", "qy")
    # R-117: _ec_affine_add's selectors compare these four values RAW.
    _ec_emit_coord_canon_verify(t, "px", "py")
    _ec_emit_coord_canon_verify(t, "qx", "qy")
    _ec_affine_add(t)
    _ec_compose_point(t, "rx", "ry", "_result")


def _ec_emit_scalar_reduce(t: ECTracker, k_name: str, result_name: str, curve_n: int) -> None:
    """Reduce a scalar to [0, n-1]: ((k mod n) + n) mod n.

    OP_MOD takes the sign of the DIVIDEND, so ``k mod n`` alone lands in
    (-n, n); the ``+ n, mod n`` normalises the negative half. One push of n
    covers both reductions -- the same shape as ``emit_ec_mod_reduce``.

    Without it, ``emit_ec_mul``'s ladder is only correct while
    2^257 <= k + 3n < 2^258: a scalar >= ~n sets bit 258, the 257-iteration
    loop never sees it, and the ladder returns a DIFFERENT multiple of P rather
    than failing. Scalars are contract input, so that is attacker-chosen.
    Reducing costs 1 push + 8 opcodes (42 bytes) against a ~429 KB script, and
    makes k >= n, k < 0 and k = 0 all well defined.
    """
    t.push_big_int("_n_red", curve_n)

    def _body(e: Callable) -> None:
        e(_make_stack_op(op="opcode", code="OP_2DUP"))
        e(_make_stack_op(op="opcode", code="OP_MOD"))
        e(_make_stack_op(op="rot"))
        e(_make_stack_op(op="drop"))
        e(_make_stack_op(op="over"))
        e(_make_stack_op(op="opcode", code="OP_ADD"))
        e(_make_stack_op(op="swap"))
        e(_make_stack_op(op="opcode", code="OP_MOD"))

    t.raw_block([k_name, "_n_red"], result_name, _body)


def _ec_emit_point_gate(emit: Callable, emit_on_curve: Callable, coord_bytes: int) -> None:
    """R-157 -- gate a Point operand of the scalar ladder: it must be ON the curve, or
    be the point at infinity. ABORTS otherwise. Raw ops, straight-line, run before
    the ladder's tracker exists.
    
    ecMul(P, k) does not compute k*P. It computes ((k mod n) + 3n)*P: the MSB-first
    ladder adds 3n so a fixed high bit is always set, and +3n is a no-op ONLY when
    ord(P) divides n. Cofactor 1 gives ord(P) = n for every point on the curve, so
    the trick is sound there and nowhere else. An off-curve point lies on some other
    curve y^2 = x^3 + b' of unrelated order, and the ladder silently answers a
    different question. Measured on @bsv/sdk's Spend with the off-curve P = (5, 7),
    which lies on y^2 = x^3 - 76: ecMul(P, 1n) -> c8b039d1...9438f2ff, which is NOT
    P, and matches (1 + 3n)*P on that other curve exactly. So the primitive violated
    its own contract for EVERY off-curve input.
    
    The degenerate sub-case is worse. For a 2-torsion point of the other curve --
    any (x, 0) -- every multiple collapses to the all-zero blob, because the
    ladder's unguarded mixed-add hits H = R = 0 mid-ladder, sets Z3 = 0, and a
    Jacobian accumulator at infinity never leaves it. Combined with R-053, which
    correctly taught ecAdd that the all-zero blob is the identity, that turns a
    Schnorr-shaped s*G == R + e*P check into a free pass.
    
    WHY HERE AND NOT IN THE CALLER: the +3n offset is INTERNAL to ecMul. A caller
    cannot see it, cannot know the obligation exists without reading this codegen,
    and gains nothing by checking what ecMul can check more cheaply (ecOnCurve is
    0.2% of ecMul). The obligation WAS written down, in all seven tiers, in the
    ladder's own docstring -- and nothing enforced it.
    
    WHY NOT ecAdd: affineAdd implements the group law with no n-dependent trick, so
    on an off-curve operand it returns the CORRECT sum on that operand's own curve.
    It does not lie. And O must keep flowing through ecAdd for R-053 to hold.
    
    WHY O IS EXEMPT, and it is load-bearing: ecMul(P, 0n) returns the all-zero blob,
    ecAdd(P, -P) returns it, and the EC optimizer folds to it, so O is a reachable
    runtime operand -- while ecOnCurve(O) is false by construction. A bare on-curve
    gate would reject the identity this codegen manufactures itself.
    
    This SUBSUMES R-117's coordinate-canonicity gate on the mul builtins, which is
    why that call is removed here: a non-canonical coordinate makes ecOnCurve false
    and cannot equal the all-zero blob, so it still aborts.
    
    Stack in/out: [point, scalar] -- unchanged.
    """
    emit(_make_stack_op(op="over"))
    emit(_make_stack_op(op="push", value=_make_push_value(kind="bytes", bytes_=bytes(coord_bytes * 2))))
    emit(_make_stack_op(op="opcode", code="OP_EQUAL"))
    emit(_make_stack_op(op="push", value=_big_int_push(2)))
    emit(_make_stack_op(op="pick", depth=2))
    emit_on_curve(emit)
    emit(_make_stack_op(op="opcode", code="OP_BOOLOR"))
    emit(_make_stack_op(op="opcode", code="OP_VERIFY"))


def emit_ec_mul(emit: Callable) -> None:
    """Perform scalar multiplication P * k.

    Stack in: [point, scalar] (scalar on top)
    Stack out: [result_point]

    Uses a 257-iteration double-and-add ladder with Jacobian coordinates.
    """
    # R-157: the ladder's +3n trick is a no-op only for ord(P) | n.
    _ec_emit_point_gate(emit, emit_ec_on_curve, 32)
    t = ECTracker(["_pt", "_k"], emit)
    # Decompose to affine base point
    _ec_decompose_point(t, "_pt", "ax", "ay")

    # k' = k + 3n: guarantees bit 257 is set.
    # k ∈ [1, n-1], so k+3n ∈ [3n+1, 4n-1]. Since 3n > 2^257, bit 257
    # is always 1. Adding 3n (≡ 0 mod n) preserves the EC point: k*G = (k+3n)*G.
    #
    # "k in [1, n-1]" is a PRECONDITION the caller cannot enforce -- the scalar
    # is usually an unlock argument -- so reduce it first.
    curve_n = int("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)
    t.to_top("_k")
    _ec_emit_scalar_reduce(t, "_k", "_kr", curve_n)
    t.push_big_int("_n", curve_n)
    t.raw_block(["_kr", "_n"], "_kn", lambda e: e(_make_stack_op(op="opcode", code="OP_ADD")))
    t.push_big_int("_n2", curve_n)
    t.raw_block(["_kn", "_n2"], "_kn2", lambda e: e(_make_stack_op(op="opcode", code="OP_ADD")))
    t.push_big_int("_n3", curve_n)
    t.raw_block(["_kn2", "_n3"], "_kn3", lambda e: e(_make_stack_op(op="opcode", code="OP_ADD")))
    t.rename("_k")

    # Init accumulator = P (bit 257 of k+3n is always 1)
    t.copy_to_top("ax", "jx")
    t.copy_to_top("ay", "jy")
    t.push_int("jz", 1)

    # 257 iterations: bits 256 down to 0
    for bit in range(256, -1, -1):
        # Double accumulator
        _ec_jacobian_double(t)

        # Extract bit: (k >> bit) & 1, using OP_RSHIFTNUM / OP_2DIV
        t.copy_to_top("_k", "_k_copy")
        if bit == 1:
            # Single-bit shift: OP_2DIV (no push needed)
            t.raw_block(["_k_copy"], "_shifted", lambda e: e(_make_stack_op(op="opcode", code="OP_2DIV")))
        elif bit > 1:
            # Multi-bit shift: push shift amount, OP_RSHIFTNUM
            t.push_int("_shift", bit)
            t.raw_block(["_k_copy", "_shift"], "_shifted", lambda e: e(_make_stack_op(op="opcode", code="OP_RSHIFTNUM")))
        else:
            t.rename("_shifted")
        t.push_int("_two", 2)
        t.raw_block(["_shifted", "_two"], "_bit", lambda e: e(_make_stack_op(op="opcode", code="OP_MOD")))

        # Move _bit to TOS and remove from tracker BEFORE generating add ops,
        # because OP_IF consumes _bit and the add ops run with _bit already gone.
        t.to_top("_bit")
        t.nm.pop()  # _bit consumed by IF
        add_ops: list = []
        add_emit = lambda op: add_ops.append(op)
        # Only the final step can be handed two equal operands -- see
        # _ec_build_jacobian_add_or_double_inline for why, and for what it
        # costs not to.
        if bit == 0:
            _ec_build_jacobian_add_or_double_inline(add_emit, t)
        else:
            _ec_build_jacobian_add_affine_inline(add_emit, t)
        emit(_make_stack_op(op="if", then=add_ops, else_=[]))

    # Convert Jacobian to affine
    _ec_jacobian_to_affine(t, "_rx", "_ry")

    # Clean up base point and scalar
    t.to_top("ax")
    t.drop()
    t.to_top("ay")
    t.drop()
    t.to_top("_k")
    t.drop()

    # Compose result
    _ec_compose_point(t, "_rx", "_ry", "_result")


def emit_ec_mul_gen(emit: Callable) -> None:
    """Perform scalar multiplication G * k.

    Stack in: [scalar]
    Stack out: [result_point]
    """
    # Push generator point as 64-byte blob, then delegate to ecMul
    g_point = _bigint_to_bytes32(EC_GEN_X) + _bigint_to_bytes32(EC_GEN_Y)
    emit(_make_stack_op(op="push", value=_make_push_value(kind="bytes", bytes_=g_point)))
    emit(_make_stack_op(op="swap"))  # [point, scalar]
    emit_ec_mul(emit)


def emit_ec_negate(emit: Callable) -> None:
    """Negate a point (x, p - y).

    Stack in: [point]
    Stack out: [negated_point]
    """
    t = ECTracker(["_pt"], emit)
    _ec_decompose_point(t, "_pt", "_nx", "_ny")
    _ec_emit_coord_canon_verify(t, "_nx", "_ny")
    _ec_push_field_p(t, "_fp")
    _ec_field_sub(t, "_fp", "_ny", "_neg_y")
    _ec_compose_point(t, "_nx", "_neg_y", "_result")


def emit_ec_on_curve(emit: Callable) -> None:
    """Check if point is on secp256k1 (y^2 = x^3 + 7 mod p).

    Stack in: [point]
    Stack out: [boolean]
    """
    t = ECTracker(["_pt"], emit)

    # CL-BUG-095: width. ``ecOnCurve(G || 0xff)`` returned TRUE --
    # _ec_decompose_point discarded the surplus byte, so 2^8 distinct blobs all
    # certified as the same point and a point's identity AS BYTES stopped being
    # unique. Clamp and remember the width, rather than abort, because this is
    # the predicate contracts are told to gate untrusted points on and it must
    # stay total; the flag is ANDed into the result at the end.
    emit_point_length_gate(t, "_pt", 64, "_len_ok")

    _ec_decompose_point(t, "_pt", "_x", "_y")

    # GAP-301: coordinate canonicity. ``_ec_decompose_point`` BIN2NUMs each
    # coordinate as an unsigned value that may be >= p; the field arithmetic
    # below would silently reduce it mod p, so a non-canonical encoding of a
    # valid point would pass. Reject it: require x < p AND y < p (coordinates
    # are unsigned, so the 0 <= lower bound holds by construction). Combined
    # with the curve equation at the end via OP_BOOLAND so ecOnCurve still
    # returns a boolean.
    t.copy_to_top("_x", "_x_lt")
    _ec_push_field_p(t, "_p_for_x")
    t.raw_block(["_x_lt", "_p_for_x"], "_x_canon", lambda e: e(_make_stack_op(op="opcode", code="OP_LESSTHAN")))
    t.copy_to_top("_y", "_y_lt")
    _ec_push_field_p(t, "_p_for_y")
    t.raw_block(["_y_lt", "_p_for_y"], "_y_canon", lambda e: e(_make_stack_op(op="opcode", code="OP_LESSTHAN")))
    t.to_top("_x_canon")
    t.to_top("_y_canon")
    t.raw_block(["_x_canon", "_y_canon"], "_canon", lambda e: e(_make_stack_op(op="opcode", code="OP_BOOLAND")))

    # lhs = y^2
    _ec_field_sqr(t, "_y", "_y2")

    # rhs = x^3 + 7
    t.copy_to_top("_x", "_x_copy")
    _ec_field_sqr(t, "_x", "_x2")
    _ec_field_mul(t, "_x2", "_x_copy", "_x3")
    t.push_int("_seven", 7)
    _ec_field_add(t, "_x3", "_seven", "_rhs")

    # Compare curve equation
    t.to_top("_y2")
    t.to_top("_rhs")
    t.raw_block(["_y2", "_rhs"], "_curve_eq", lambda e: e(_make_stack_op(op="opcode", code="OP_EQUAL")))

    # on-curve = right width AND canonical AND curve-equation
    t.to_top("_canon")
    t.to_top("_curve_eq")
    t.raw_block(["_canon", "_curve_eq"], "_eq_ok", lambda e: e(_make_stack_op(op="opcode", code="OP_BOOLAND")))
    t.to_top("_len_ok")
    t.to_top("_eq_ok")
    t.raw_block(["_len_ok", "_eq_ok"], "_result", lambda e: e(_make_stack_op(op="opcode", code="OP_BOOLAND")))


def emit_ec_mod_reduce(emit: Callable) -> None:
    """Compute ((value % mod) + mod) % mod.

    Stack in: [value, mod]
    Stack out: [result]
    """
    emit(_make_stack_op(op="opcode", code="OP_2DUP"))
    emit(_make_stack_op(op="opcode", code="OP_MOD"))
    emit(_make_stack_op(op="rot"))
    emit(_make_stack_op(op="drop"))
    emit(_make_stack_op(op="over"))
    emit(_make_stack_op(op="opcode", code="OP_ADD"))
    emit(_make_stack_op(op="swap"))
    emit(_make_stack_op(op="opcode", code="OP_MOD"))


def emit_ec_encode_compressed(emit: Callable) -> None:
    """Encode a point as a 33-byte compressed pubkey.

    Stack in: [point (64 bytes)]
    Stack out: [compressed (33 bytes)]
    """
    # CL-BUG-095, and the reason this one is the sharpest edge of it: the parity
    # byte used to be taken from the blob's LAST byte (OP_SIZE 1 OP_SUB
    # OP_SPLIT), not from a fixed offset. So appending one byte FLIPPED THE SIGN
    # of the compressed encoding -- the same 64-byte point compressed to 02||x or
    # 03||x at the caller's choice, and anything that hashes a compressed pubkey
    # (a P2PKH address, a commitment) became forgeable between the two
    # spellings. Two independent fixes, both kept: the width is verified, and
    # the parity byte is read from offset 31 of y whatever the caller sent.
    # F-0044: the coordinates are verified too, by the same gate.
    _ec_emit_point_canon_verify(emit)
    # Split at 32: [x_bytes, y_bytes]
    emit(_make_stack_op(op="push", value=_big_int_push(32)))
    emit(_make_stack_op(op="opcode", code="OP_SPLIT"))
    # Take y[31] at a FIXED offset: [x_bytes, y_head, y_last]
    emit(_make_stack_op(op="push", value=_big_int_push(31)))
    emit(_make_stack_op(op="opcode", code="OP_SPLIT"))
    emit(_make_stack_op(op="opcode", code="OP_NIP"))  # drop y_head
    # Stack: [x_bytes, last_byte]
    emit(_make_stack_op(op="opcode", code="OP_BIN2NUM"))
    emit(_make_stack_op(op="push", value=_big_int_push(2)))
    emit(_make_stack_op(op="opcode", code="OP_MOD"))
    # Stack: [x_bytes, parity]
    emit(_make_stack_op(
        op="if",
        then=[_make_stack_op(op="push", value=_make_push_value(kind="bytes", bytes_=b"\x03"))],
        else_=[_make_stack_op(op="push", value=_make_push_value(kind="bytes", bytes_=b"\x02"))],
    ))
    # Stack: [x_bytes, prefix_byte]
    emit(_make_stack_op(op="swap"))
    emit(_make_stack_op(op="opcode", code="OP_CAT"))


def _ec_emit_field_element_verify(emit: Callable) -> None:
    """R-156 -- verify that the script number on TOS is a FIELD ELEMENT, 0 <= v < p.
    Leaves the value in place (OP_DUP feeds the check, OP_VERIFY consumes the
    flag), so the caller's stack shape is unchanged.
    
    ecMakePoint converts each coordinate with `push 33, OP_NUM2BIN, push 32,
    OP_SPLIT, OP_DROP`. NUM2BIN(33) writes a 33-byte little-endian SIGN-MAGNITUDE
    script number, so byte 32 is exactly where the sign bit lives AND where any
    bits >= 2^256 land -- and the split drops precisely that byte. The result was
    an ecMakePoint that is NOT INJECTIVE:
    
        ecMakePoint( 1n, y) == ecMakePoint(-1n, y)            sign discarded
        ecMakePoint( 1n, y) == ecMakePoint(1n + 2^256, y)     magnitude truncated
        ecMakePoint( x,  y) == ecMakePoint(x, -y)             and on the y half
    
    all three measured on @bsv/sdk's Spend. The y-half collision is the sharpest:
    `ecMakePoint(x, 0n - y)` is how an author spells negation by hand, and it
    silently produced (x, +y) -- the point being negated -- rather than (x, p-y).
    
    R-117's coordinate-canonicity gate does not cover this and cannot: the bytes
    emitted for -1n are the perfectly canonical encoding of 1, so no downstream
    consumer can tell. The aliasing happens before any Point exists.
    
    REJECT rather than reduce, for the reason R-117 gives: ecOnCurve answers "no"
    to a coordinate outside [0, p), so reducing here would leave the constructor
    and the predicate disagreeing about what a point is. Rejecting also restores
    injectivity, which is the property the defect broke.
    
    OP_WITHIN(v, 0, p) is `0 <= v < p` in one opcode -- the same half-open bound
    the `within` builtin exposes to contract authors.
    """
    emit(_make_stack_op(op="dup"))
    emit(_make_stack_op(op="push", value=_big_int_push(0)))
    emit(_make_stack_op(op="push", value=_big_int_push(EC_FIELD_P)))
    emit(_make_stack_op(op="opcode", code="OP_WITHIN"))
    emit(_make_stack_op(op="opcode", code="OP_VERIFY"))


def emit_ec_make_point(emit: Callable) -> None:
    """Convert (x: bigint, y: bigint) to a 64-byte Point.

    Stack in: [x_num, y_num] (y on top)
    Stack out: [point_bytes (64 bytes)]
    """
    # R-156: y must be a field element before its sign byte is dropped.
    _ec_emit_field_element_verify(emit)
    # Convert y to 32 bytes big-endian
    emit(_make_stack_op(op="push", value=_big_int_push(33)))
    emit(_make_stack_op(op="opcode", code="OP_NUM2BIN"))
    emit(_make_stack_op(op="push", value=_big_int_push(32)))
    emit(_make_stack_op(op="opcode", code="OP_SPLIT"))
    emit(_make_stack_op(op="drop"))
    _ec_emit_reverse32(emit)
    # Stack: [x_num, y_be]
    emit(_make_stack_op(op="swap"))
    # Stack: [y_be, x_num]
    # R-156: and so must x.
    _ec_emit_field_element_verify(emit)
    emit(_make_stack_op(op="push", value=_big_int_push(33)))
    emit(_make_stack_op(op="opcode", code="OP_NUM2BIN"))
    emit(_make_stack_op(op="push", value=_big_int_push(32)))
    emit(_make_stack_op(op="opcode", code="OP_SPLIT"))
    emit(_make_stack_op(op="drop"))
    _ec_emit_reverse32(emit)
    # Stack: [y_be, x_be]
    emit(_make_stack_op(op="swap"))
    # Stack: [x_be, y_be]
    emit(_make_stack_op(op="opcode", code="OP_CAT"))


def emit_ec_point_x(emit: Callable) -> None:
    """Extract the x-coordinate from a Point.

    Stack in: [point (64 bytes)]
    Stack out: [x as bigint]
    """
    # CL-BUG-095: a 32-byte blob used to SUCCEED here and return itself as x --
    # the split at 32 left an empty tail that ``drop`` happily removed. ecPointY
    # on the identical input already aborted, which is how the hole survived: a
    # short point looked "already rejected". _ec_decompose_point gates the width.
    # F-0044: both coordinates must be below p, also the one that is dropped.
    t = ECTracker(["_pt"], emit)
    _ec_decompose_point(t, "_pt", "_x", "_y")
    _ec_emit_coord_canon_verify(t, "_x", "_y")
    t.drop()


def emit_ec_point_y(emit: Callable) -> None:
    """Extract the y-coordinate from a Point.

    Stack in: [point (64 bytes)]
    Stack out: [y as bigint]
    """
    # The same gates as emit_ec_point_x.
    t = ECTracker(["_pt"], emit)
    _ec_decompose_point(t, "_pt", "_x", "_y")
    _ec_emit_coord_canon_verify(t, "_x", "_y")
    t.swap()
    t.drop()


# ===========================================================================
# Dispatch table (called from stack.py)
# ===========================================================================

EC_BUILTIN_NAMES: frozenset[str] = frozenset({
    "ecAdd", "ecMul", "ecMulGen",
    "ecNegate", "ecOnCurve", "ecModReduce",
    "ecEncodeCompressed", "ecMakePoint",
    "ecPointX", "ecPointY",
})


def is_ec_builtin(name: str) -> bool:
    """Return True if *name* is a recognized EC builtin function."""
    return name in EC_BUILTIN_NAMES


_EC_DISPATCH: dict[str, Callable] = {
    "ecAdd": emit_ec_add,
    "ecMul": emit_ec_mul,
    "ecMulGen": emit_ec_mul_gen,
    "ecNegate": emit_ec_negate,
    "ecOnCurve": emit_ec_on_curve,
    "ecModReduce": emit_ec_mod_reduce,
    "ecEncodeCompressed": emit_ec_encode_compressed,
    "ecMakePoint": emit_ec_make_point,
    "ecPointX": emit_ec_point_x,
    "ecPointY": emit_ec_point_y,
}


def dispatch_ec_builtin(func_name: str, emit: Callable) -> None:
    """Call the appropriate EC emit function for *func_name*.

    Raises ``RuntimeError`` if *func_name* is not a known EC builtin.
    """
    fn = _EC_DISPATCH.get(func_name)
    if fn is None:
        raise RuntimeError(f"unknown EC builtin: {func_name}")
    fn(emit)
