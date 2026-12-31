package runar.compiler.passes;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.HexFormat;
import java.util.List;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import runar.compiler.ir.stack.OpcodeOp;
import runar.compiler.ir.stack.RawBytesOp;
import runar.compiler.ir.stack.StackMethod;
import runar.compiler.ir.stack.StackProgram;
import runar.compiler.ir.stack.StackSourceLoc;

/**
 * F-0197: the source map's opcode index counted a whole raw byte span (the
 * checkPreimage binding block, an asm() body) as one opcode, while every
 * consumer counts script opcodes, so every later mapping pointed too early.
 *
 * What this proves: the op after a raw span gets the index of the opcode it is
 * in the script, for pushes of every encoding and for truncated bodies. The
 * same table is in all seven tiers.
 * What it does not prove: the other tiers, or the line/column of a mapping.
 */
class F0197RawSpanOpcodeIndexTest {

    @ParameterizedTest
    @CsvSource({
        "51, 1",
        "515293, 3",
        "004f75, 3",
        "0351525375, 2",
        "4c02515175, 2",
        "4d0200515175, 2",
        "4e02000000515175, 2",
        "055151, 1",
        "514c, 2",
        "4d01, 1",
        "4dffff51, 1",
        "4e0000, 1",
        "4effffffff51, 1"
    })
    void rawSpanAdvancesOpcodeIndexPerOpcode(String span, int count) {
        Emit.EmitResultFull r = Emit.runResultFull(new StackProgram("T", List.of(new StackMethod("m", List.of(
            new RawBytesOp(HexFormat.of().parseHex(span), 0, 0, new StackSourceLoc("C.runar.ts", 1, 0)),
            new OpcodeOp("OP_ADD", new StackSourceLoc("C.runar.ts", 2, 0))), 0L))));

        assertEquals(span + "93", r.scriptHex());
        // One mapping for the whole span, at its first opcode.
        assertEquals(List.of(List.of(0, 1), List.of(count, 2)),
            r.sourceMap().stream().map(m -> List.of(m.opcodeIndex(), m.line())).toList());
    }
}
