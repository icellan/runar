package runar.compiler.passes;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import runar.compiler.frontend.ParserDispatch;

/**
 * Shapes a parser must refuse instead of dropping, Java tier. The rows are the
 * cross-tier ones in conformance/negatives/parser-refusal-cases.json.
 *
 * <p>Proves: this tier's parser refuses every {@code refuse} row with the
 * shared text and parses every {@code accept} row without an error. Does not
 * prove: the other tiers, or the emitted bytes (parser-refusal-parity.test.ts).
 */
class ParserRefusalTest {

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> rows(String kind) throws IOException {
        for (Path p = Paths.get("").toAbsolutePath(); p != null; p = p.getParent()) {
            Path f = p.resolve("conformance/negatives/parser-refusal-cases.json");
            if (!Files.exists(f)) continue;
            List<Map<String, Object>> rows = (List<Map<String, Object>>)
                ((Map<String, Object>) AnfLoader.parseJsonTree(Files.readString(f))).get(kind);
            assertFalse(rows.isEmpty());
            return rows;
        }
        throw new IOException("corpus not found");
    }

    /** The parse error, or null when the source parses. */
    private static String error(Map<String, Object> row) {
        try {
            ParserDispatch.parse((String) row.get("src"), (String) row.get("file"));
            return null;
        } catch (ParserDispatch.ParseException e) {
            return e.getMessage();
        }
    }

    @Test
    void everyRefuseRowIsRefusedWithTheSharedText() throws IOException {
        List<String> bad = new ArrayList<>();
        for (Map<String, Object> row : rows("refuse")) {
            String got = error(row);
            String want = row.get("want") == null ? "" : (String) row.get("want");
            if (got == null || !got.contains(want)) bad.add(row.get("item") + " " + row.get("name") + ": " + got);
        }
        assertEquals(List.of(), bad);
    }

    @Test
    void everyAcceptRowParses() throws IOException {
        List<String> bad = new ArrayList<>();
        for (Map<String, Object> row : rows("accept")) {
            String got = error(row);
            if (got != null) bad.add(row.get("name") + ": " + got);
        }
        assertEquals(List.of(), bad);
    }
}
