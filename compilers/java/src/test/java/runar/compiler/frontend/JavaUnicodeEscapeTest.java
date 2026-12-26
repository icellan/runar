package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * javac decodes a unicode escape before it reads comments; the other lexers do not.
 * What this proves, for this tier: an escape is refused at its position in the raw
 * text, and an even run of backslashes and a capital U are left alone. The other
 * tiers and the emitted script: conformance/negatives/java-unicode-escape-parity.test.ts.
 *
 * <p>Also: a control character that javac skips (NUL, DEL) or reads as the end
 * of the file (SUB) is refused.
 */
class JavaUnicodeEscapeTest {

    private static final String B = "\\";

    private static String refusal(String src) {
        return assertThrows(JavaParser.ParseException.class, () -> JavaParser.parse(src, "P.runar.java"), src).getMessage();
    }

    private static void refused(String src, int line, int col) {
        assertEquals("unicode escape (" + B + "u) at line " + line + ", column " + col
            + " is not allowed in a .runar.java source file; write the character itself", refusal(src));
    }

    @Test
    void anEscapeIsRefused() {
        refused(B + "u0041", 1, 1);
        refused("a\n// é" + B + "u000a", 2, 6);
        refused("// " + B.repeat(3) + "u000a", 1, 6);
        refused('"' + B + "uu0022" + '"', 1, 2);
        refused("// c:" + B + "users", 1, 6);
    }

    @Test
    void anythingElseIsNot() {
        for (String src : new String[] {"// " + B.repeat(2) + "u000a", "// " + B.repeat(4) + "u000a", "// " + B + "U000a", "/* " + B + "*/", B}) {
            assertFalse(refusal(src).contains("unicode escape"), src);
        }
    }

    @Test
    void aControlCharacterOutsideACommentIsRefused() {
        String src = """
            import runar.lang.SmartContract;
            import runar.lang.annotations.Public;
            import java.math.BigInteger;
            import static runar.lang.Builtins.assertThat;
            class P extends SmartContract {
                @Public
                void go(BigInteger x) { assertThat(x.equals(BigInteger.ONE)); }
            }
            """;
        JavaParser.parse(src, "P.runar.java");
        JavaParser.parse(src + "// \0 \177", "P.runar.java");
        for (String bad : new String[] {src.replace("x.", "x\0."), src.replace("x.", "x\1."), src.replace("x.", "x\177."), src + "\32 junk"}) {
            assertTrue(refusal(bad).contains("Unexpected character"), bad);
        }
    }
}
