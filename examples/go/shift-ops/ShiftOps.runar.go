package contract

import runar "github.com/icellan/runar/packages/runar-go"

// ShiftOps exercises bitshift operators << and >> on Bigint values.
type ShiftOps struct {
	runar.SmartContract
	A runar.Bigint `runar:"readonly"`
}

// TestShift applies left shift and right shift, then checks the caller-supplied results.
func (c *ShiftOps) TestShift(expectedLeft runar.Bigint, expectedRight runar.Bigint) {
	left := c.A << 3
	right := c.A >> 2
	runar.Assert(left == expectedLeft)
	runar.Assert(right == expectedRight)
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
