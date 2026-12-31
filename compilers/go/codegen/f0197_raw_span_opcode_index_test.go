package codegen

import (
	"encoding/hex"
	"testing"

	"github.com/icellan/runar/compilers/go/ir"
)

// F-0197: the source map's opcodeIndex counted a whole raw byte span (the
// checkPreimage binding block, an asm() body) as one opcode, while every
// consumer counts script opcodes, so every later mapping pointed too early.
//
// What this proves: the op after a raw span gets the index of the opcode it is
// in the script, for pushes of every encoding and for truncated bodies. The
// same table is in all seven tiers.
// What it does not prove: the other tiers, or the line/column of a mapping.
func TestF0197RawSpanAdvancesOpcodeIndexPerOpcode(t *testing.T) {
	for _, tc := range []struct {
		span  string
		count int
	}{
		{"51", 1},
		{"515293", 3},
		{"004f75", 3},
		{"0351525375", 2}, // direct push whose data looks like opcodes
		{"4c02515175", 2},
		{"4d0200515175", 2},
		{"4e02000000515175", 2},
		{"055151", 1}, // truncated pushes run to the end of the span
		{"514c", 2},
		{"4d01", 1},
		{"4dffff51", 1},
		{"4e0000", 1},
		{"4effffffff51", 1},
	} {
		raw, err := hex.DecodeString(tc.span)
		if err != nil {
			t.Fatal(err)
		}
		res, err := EmitMethod(&StackMethod{Name: "m", Ops: []StackOp{
			{Op: "raw_bytes", RawBytes: raw, SourceLoc: &ir.SourceLocation{File: "C.runar.ts", Line: 1}},
			{Op: "opcode", Code: "OP_ADD", SourceLoc: &ir.SourceLocation{File: "C.runar.ts", Line: 2}},
		}})
		if err != nil {
			t.Fatalf("%s: %v", tc.span, err)
		}
		if res.ScriptHex != tc.span+"93" {
			t.Errorf("%s: script = %s", tc.span, res.ScriptHex)
		}
		// One mapping for the whole span, at its first opcode.
		m := res.SourceMap
		if len(m) != 2 || m[0].OpcodeIndex != 0 || m[0].Line != 1 || m[1].OpcodeIndex != tc.count || m[1].Line != 2 {
			t.Errorf("%s: source map = %+v, want opcode 0 -> line 1, opcode %d -> line 2", tc.span, m, tc.count)
		}
	}
}
