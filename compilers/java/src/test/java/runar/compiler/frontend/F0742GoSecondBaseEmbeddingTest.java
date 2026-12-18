package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

// F-0742 (CX-BUG-041): a .runar.go struct that embeds a second Rúnar base is
// refused at that embedding, in every tier with one sentence.
//
// Pre-fix this tier took the last recognized base, while TS and Ruby kept
// StatefulSmartContract once seen, so `runar.StatefulSmartContract` then
// `runar.SmartContract` compiled stateless here and stateful there.
//
// What this proves: each two-base order (the same base twice included) is
// refused with the shared sentence at the second embedding (1-based line,
// 0-based column); a single base parses.
// What it does not prove: the other tiers
// (conformance/negatives/f0742-go-second-base-embedding-parity.test.ts), or
// anything about pointer embeddings or named base fields (F-0273).
class F0742GoSecondBaseEmbeddingTest {

    private static final String FILE = "A.runar.go";

    private static String src(String... bases) {
        StringBuilder b = new StringBuilder(
            "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\ntype A struct {\n");
        for (String base : bases) b.append("\trunar.").append(base).append('\n');
        b.append("\tK runar.Bigint `runar:\"readonly\"`\n}\n\nfunc (c *A) Unlock(x runar.Bigint) {\n\trunar.Assert(x == c.K)\n}\n");
        return b.toString();
    }

    private static String refusal(String source) {
        try {
            ParserDispatch.parse(source, FILE);
            return null;
        } catch (ParserDispatch.ParseException e) {
            return e.getMessage();
        }
    }

    @Test
    void secondBaseEmbeddingIsRefused() {
        String[][] pairs = {
            {"SmartContract", "StatefulSmartContract"},
            {"StatefulSmartContract", "SmartContract"},
            {"SmartContract", "UnsafeSmartContract"},
            {"SmartContract", "SmartContract"},
        };
        for (String[] p : pairs) {
            String msg = refusal(src(p[0], p[1]));
            assertNotNull(msg, p[0] + " then " + p[1] + ": accepted");
            String want = FILE + ":7:1: a second Rúnar base embedding 'runar." + p[1] + "' (after 'runar." + p[0] + "'); "
                + "a contract struct embeds exactly one of runar.SmartContract, runar.StatefulSmartContract or runar.UnsafeSmartContract";
            assertTrue(msg.contains(want), "want " + want + ", got " + msg);
        }
    }

    @Test
    void singleBaseIsAccepted() {
        assertDoesNotThrow(() -> ParserDispatch.parse(src("StatefulSmartContract"), FILE));
    }
}
