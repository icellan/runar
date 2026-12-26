package runar.compiler;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * F-0445 (CL-BUG-284): the ANF inside the artifact carried the absolute path of
 * the source in every {@code sourceLoc}. The source map beside it was already
 * repo-relative in this tier.
 *
 * <p>Proves: the directory of a source outside the repository appears nowhere
 * in the artifact, and a source inside it is named by its repo-relative path.
 */
class F0445ArtifactPathsTest {
    private static final String REL = "examples/ts/stateful-counter/Counter.runar.ts";

    @TempDir
    Path tmp;

    private void assertPaths(Path source, String want) throws Exception {
        Path out = tmp.resolve("artifact.json");
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = new Cli(new PrintStream(new ByteArrayOutputStream()), new PrintStream(err))
            .run(new String[] {"--source", source.toString(), "--emit-artifact", out.toString()});
        assertEquals(0, code, err::toString);
        String artifact = Files.readString(out);
        assertFalse(artifact.contains(source.getParent().toString()));
        assertTrue(artifact.contains("\"sourceFile\": \"" + want + "\""));
        assertTrue(artifact.contains("\"file\":\"" + want + "\""));
    }

    @Test
    void artifactCarriesNoAbsoluteSourcePath() throws Exception {
        Path root = Path.of("").toAbsolutePath();
        while (!Files.exists(root.resolve("pnpm-workspace.yaml"))) root = root.getParent();
        Path outside = tmp.resolve("Counter.runar.ts");
        Files.copy(root.resolve(REL), outside);
        assertPaths(outside, "Counter.runar.ts");
        assertPaths(root.resolve(REL), REL);
    }
}
