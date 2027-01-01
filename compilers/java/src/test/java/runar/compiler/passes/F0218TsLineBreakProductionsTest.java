package runar.compiler.passes;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * F-0218: TypeScript allows no line break before a postfix {@code ++} /
 * {@code --} or between {@code return} and its value.
 *
 * <p>This tier dropped line breaks, so {@code this.last = a} followed by a line
 * {@code ++this.uses} parsed as {@code this.last = a++; this.uses}: the
 * increment was lost and a use-limited covenant could be spent past its limit.
 *
 * <p>Proves: each semicolon-free source compiles to the hex of the same source
 * written with semicolons (a line break inside a comment counts), and
 * {@code return} followed by a line break returns nothing. Does not prove: the
 * other tiers
 * (conformance/negatives/f0218-ts-line-break-restricted-productions-parity.test.ts).
 */
class F0218TsLineBreakProductionsTest {

    private static final String TAIL = "\n    assert(this.uses <= 3n)";

    private static String hex(String body, String helper) throws Exception {
        String out = PipelineTestSupport.hex(
            "import { StatefulSmartContract, assert } from 'runar-lang'\n"
                + "class Uses extends StatefulSmartContract {\n"
                + "  last: bigint\n  uses: bigint\n"
                + "  constructor(last: bigint, uses: bigint) { super(last, uses); this.last = last; this.uses = uses }\n"
                + helper
                + "  public use(a: bigint) {\n" + body + "\n  }\n}\n",
            "Uses.runar.ts");
        assertFalse(out.isEmpty());
        return out;
    }

    @Test
    void lineBreakEndsTheStatementBeforeIncrement() throws Exception {
        for (String op : new String[] {"++", "--"}) {
            String want = hex("    this.last = a;\n    " + op + "this.uses;" + TAIL + ";", "");
            for (String gap : new String[] {"\n    ", " /* c\n */ ", " // c\n    "}) {
                assertEquals(want, hex("    this.last = a" + gap + op + "this.uses" + TAIL, ""), op + " after '" + gap + "'");
            }
        }
    }

    @Test
    void postfixOnTheOperandLineStillBinds() throws Exception {
        assertEquals(
            hex("    this.uses++;\n    this.last = a;" + TAIL + ";", ""),
            hex("    this.uses++\n    this.last = a" + TAIL, ""));
    }

    @Test
    void returnDoesNotTakeAValueFromTheNextLine() throws Exception {
        String helper = "  private f(a: bigint): bigint {\n    return%sa + 1n\n  }\n";
        String body = "    this.last = this.f(a)" + TAIL;
        hex(body, String.format(helper, " "));
        Exception e = assertThrows(Exception.class, () -> hex(body, String.format(helper, "\n    ")));
        assertTrue(e.getMessage().contains("expression value has no effect"), e.getMessage());
    }
}
