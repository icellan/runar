package runar.compiler.passes;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.io.TempDir;
import runar.compiler.Cli;

/**
 * F-0204 / F-0250: the {@code --emit-artifact} JSON records which part of the
 * locking script each Sig and SigHashPreimage param is checked against.
 *
 * <p>Proves: the exact {@code scriptCodeParams} and {@code scriptCodePaths}
 * text (key order included, after stripping whitespace), or their absence, for every contract in the {@code
 * shapes} list of {@code conformance/sdk-call/script-code-params.json}, whose
 * expectations are written by hand. Does NOT prove what an SDK does with it.
 */
class F0204ScriptCodeParamsTest {
    @TempDir
    Path dir;

    @TestFactory
    @SuppressWarnings("unchecked")
    List<DynamicTest> shapes() throws IOException {
        Map<String, Object> vector = (Map<String, Object>) AnfLoader.parseJsonTree(
            Files.readString(Path.of("../../conformance/sdk-call/script-code-params.json")));
        List<DynamicTest> tests = new ArrayList<>();
        for (Object s : (List<Object>) vector.get("shapes")) {
            Map<String, Object> shape = (Map<String, Object>) s;
            tests.add(DynamicTest.dynamicTest((String) shape.get("name"), () -> {
                String artifact = artifact((String) shape.get("source")).replaceAll("\\s", "");
                Map<String, String> ends = Map.of("scriptCodeParams", "}]", "scriptCodePaths", "]}]");
                ends.forEach((field, end) -> {
                    Matcher m = Pattern.compile("\"" + field + "\":(\\[.*?" + Pattern.quote(end) + ")")
                        .matcher(artifact);
                    assertEquals(shape.get(field), m.find() ? m.group(1) : null, field);
                });
            }));
        }
        assertFalse(tests.isEmpty());
        return tests;
    }

    private String artifact(String source) throws IOException {
        Path src = dir.resolve("C.runar.ts");
        Path out = dir.resolve("artifact.json");
        Files.writeString(src, source);
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int exit = new Cli(
            new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8),
            new PrintStream(err, true, StandardCharsets.UTF_8))
            .run(new String[] {"--source", src.toString(), "--emit-artifact", out.toString()});
        assertEquals(0, exit, err.toString(StandardCharsets.UTF_8));
        return Files.readString(out);
    }
}
