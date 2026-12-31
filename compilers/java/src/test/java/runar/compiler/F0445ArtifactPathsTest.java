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
 * <p>Proves: the source's directory appears nowhere in the artifact or in the
 * IR, printed or answered by the daemon, and the source is named relative to the
 * nearest pnpm-workspace.yaml, else the nearest package.json or .git, else by
 * its file name.
 * <p>Does not prove: how a relative path without any marker is named. That
 * depends on the working directory, which a JVM cannot change; the tests of the
 * other tiers cover it.
 */
class F0445ArtifactPathsTest {
    private static final String REL = "examples/ts/stateful-counter/Counter.runar.ts";

    @TempDir
    Path tmp;

    private static final String IN_DIR = "contracts/Counter.runar.ts";

    private static String run(String... args) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = new Cli(new PrintStream(out), new PrintStream(err)).run(args);
        assertEquals(0, code, err::toString);
        return out.toString();
    }

    private void assertPaths(Path source, String want) throws Exception {
        String directory = source.toAbsolutePath().normalize().getParent().toString();
        Path out = tmp.resolve("artifact.json");
        run("--source", source.toString(), "--emit-artifact", out.toString());
        String artifact = Files.readString(out);
        assertFalse(artifact.contains(directory));
        assertTrue(artifact.contains("\"sourceFile\": \"" + want + "\""), "no sourceFile " + want);
        assertTrue(artifact.contains("\"file\":\"" + want + "\""), "no file " + want);

        String ir = run("--source", source.toString(), "--emit-ir");
        assertFalse(ir.contains(directory), "--emit-ir names the directory");
        assertTrue(ir.contains("\"file\":\"" + want + "\""), "--emit-ir: no file " + want);

        Cli.DaemonRequest request = Cli.DaemonRequest.parseLine(
            "{\"id\": 1, \"source\": \"" + source + "\", \"emitIr\": true}");
        String answer = new Cli(System.out, System.err).serveRequest(request);
        assertFalse(answer.contains(directory), "the daemon names the directory");
        assertTrue(answer.contains("\\\"file\\\":\\\"" + want + "\\\""), "daemon: no file " + want);
    }

    private Path project(String name, String marker) throws Exception {
        Path source = tmp.resolve(name).resolve(IN_DIR);
        Files.createDirectories(source.getParent());
        Files.copy(root().resolve(REL), source);
        if (marker != null) Files.createFile(tmp.resolve(name).resolve(marker));
        return source;
    }

    private static Path root() {
        Path root = Path.of("").toAbsolutePath();
        while (!Files.exists(root.resolve("pnpm-workspace.yaml"))) root = root.getParent();
        return root;
    }

    @Test
    void outputCarriesNoAbsoluteSourcePath() throws Exception {
        Path cwd = Path.of("").toAbsolutePath();
        assertPaths(root().resolve(REL), REL);
        assertPaths(cwd.relativize(root().resolve(REL)), REL);
        assertPaths(project("npm", "package.json"), IN_DIR);
        assertPaths(project("git", ".git"), IN_DIR);
        Path bare = project("bare", null);
        assertPaths(bare, "Counter.runar.ts");
        assertPaths(cwd.relativize(bare), "Counter.runar.ts");
    }
}
