package runar.examples.shiftops;

import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.Bigint;

import static runar.lang.Builtins.assertThat;

/**
 * ShiftOps -- exercises bigint shift operators ({@code <<}, {@code >>}).
 * The caller supplies the expected results and the contract checks them;
 * see the TS source for the byte-array semantics of the shift opcodes.
 */
class ShiftOps extends SmartContract {

    @Readonly Bigint a;

    ShiftOps(Bigint a) {
        super(a);
        this.a = a;
    }

    @Public
    void testShift(Bigint expectedLeft, Bigint expectedRight) {
        Bigint left = this.a.shl(Bigint.of(3));
        Bigint right = this.a.shr(Bigint.of(2));
        assertThat(left.eq(expectedLeft));
        assertThat(right.eq(expectedRight));
    }
}

// WARNING — read before copying this shape. `<<` and `>>` compile to
// OP_LSHIFT / OP_RSHIFT, which operate on the operand's raw stack BYTES and
// PRESERVE its byte length; they are NOT numeric shifts
// (docs/language-reference.md). So 16 << 3 leaves the 1-byte 0x80 and 1 >> 1
// leaves 0x00, neither of which is a MINIMALLY encoded script number. A
// numeric read of the result decodes with fRequireMinimal=true and ABORTS on
// a non-minimal operand, so the spend fails for such an input whatever
// expected values the caller supplies. Where the result is minimal it equals
// a * 8 (left) or a / 4 (right) only while no set bit leaves its byte. This
// file is a CODEGEN fixture for the shift opcodes
// (conformance/tests/shift-ops), not a contract to imitate. For numeric
// shifting use a / pow(2, b) and a * pow(2, b), which compile to OP_DIV /
// OP_MUL.
