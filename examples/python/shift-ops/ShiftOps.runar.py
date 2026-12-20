"""ShiftOps -- Exercises bitshift operators ``<<`` and ``>>`` on Bigint values."""

from runar import SmartContract, Bigint, public, assert_


class ShiftOps(SmartContract):
    """Exercises bitshift operators on Bigint values."""

    a: Bigint

    def __init__(self, a: Bigint):
        super().__init__(a)
        self.a = a

    @public
    def test_shift(self, expected_left: Bigint, expected_right: Bigint):
        """Apply left shift and right shift, then check the caller-supplied results."""
        left = self.a << 3
        right = self.a >> 2
        assert_(left == expected_left)
        assert_(right == expected_right)

# WARNING — read before copying this shape. `<<` and `>>` compile to
# OP_LSHIFT / OP_RSHIFT, which operate on the operand's raw stack BYTES and
# PRESERVE its byte length; they are NOT numeric shifts
# (docs/language-reference.md). So 16 << 3 leaves the 1-byte 0x80 and 1 >> 1
# leaves 0x00, neither of which is a MINIMALLY encoded script number. A
# numeric read of the result decodes with fRequireMinimal=true and ABORTS on
# a non-minimal operand, so the spend fails for such an input whatever
# expected values the caller supplies. Where the result is minimal it equals
# a * 8 (left) or a / 4 (right) only while no set bit leaves its byte. This
# file is a CODEGEN fixture for the shift opcodes
# (conformance/tests/shift-ops), not a contract to imitate. For numeric
# shifting use a / pow(2, b) and a * pow(2, b), which compile to OP_DIV /
# OP_MUL.
