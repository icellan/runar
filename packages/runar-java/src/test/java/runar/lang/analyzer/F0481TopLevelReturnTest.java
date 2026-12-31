package runar.lang.analyzer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * F-0481 (CL-BUG-459): everything after a top-level OP_RETURN is data, never
 * executed, but the analyzers matched OP_IF/OP_ENDIF and looked for OP_CHECKSIG
 * in it. A data byte 0x63 gave a false UNBALANCED_IF_ENDIF and lost every path;
 * a data byte 0xac hid a missing signature check.
 *
 * Proves: control flow and signature opcodes after a top-level OP_RETURN do not
 * count, the unreachable opcodes are still reported, and an OP_RETURN inside an
 * OP_IF does not end the script.
 */
class F0481TopLevelReturnTest {
    private static boolean has(String script, String code) {
        return Analyzer.analyzeScript(script).findings.stream().anyMatch(f -> f.code.equals(code));
    }

    @Test
    void bytesAfterATopLevelReturnAreData() {
        for (String script : new String[] {"51ac6a63", "6a68", "6a67", "51635168ac6a6363"}) {
            assertFalse(has(script, "UNBALANCED_IF_ENDIF"), script);
        }
        assertEquals(1, Analyzer.analyzeScript("516a635168").paths.size());
        assertFalse(Analyzer.analyzeScript("516aac").paths.get(0).hasCheckSig);
        assertTrue(has("516aac", "NO_SIG_CHECK"));
        assertTrue(has("516aac", "UNREACHABLE_AFTER_RETURN"));
    }

    @Test
    void returnInsideAnIfDoesNotEndTheScript() {
        assertTrue(has("636a63", "UNBALANCED_IF_ENDIF"));
        assertTrue(Analyzer.analyzeScript("636a68ac").paths.get(0).hasCheckSig);
    }
}
