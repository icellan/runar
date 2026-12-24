package runar.lang.sdk;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * F-0670: the canonicalJson CLI shims wrote their response through
 * {@code System.out}, whose charset is platform-dependent. canonicalJson emits
 * non-ASCII characters as literal UTF-8, so a Latin-1 or ASCII default charset
 * turned every one of them into different bytes (or '?') while the shim still
 * exited 0.
 *
 * <p>Each test runs the real {@code main} in a child JVM whose default and
 * stdout charsets are forced to ISO-8859-1 and compares the raw stdout bytes
 * with the UTF-8 bytes of the expected canonical output.
 *
 * <p>Proves: stdout bytes of both shims are UTF-8 regardless of the JVM's
 * default / stdout charset. Does not prove: behaviour on a real terminal
 * (the console charset is only consulted when stdout is a TTY, and the shims
 * are always piped).
 */
class F0670CanonicaliseShimCharsetTest {

    // U+00E9 (2 bytes in UTF-8, 1 in Latin-1) and U+2666 (3 bytes in UTF-8,
    // unmappable in Latin-1).
    private static final String VALUE = "café ♦";
    private static final String REQUEST =
        "{\"mode\":\"json\",\"value\":{\"k\":\"" + VALUE + "\"}}";
    private static final String EXPECTED = "{\"k\":\"" + VALUE + "\"}";

    private static byte[] runChild(String mainClass, String stdin, String charset) throws Exception {
        List<String> cmd = new ArrayList<>();
        cmd.add(Path.of(System.getProperty("java.home"), "bin", "java").toString());
        cmd.add("-Dfile.encoding=" + charset);
        cmd.add("-Dstdout.encoding=" + charset);      // JDK 19+
        cmd.add("-Dsun.stdout.encoding=" + charset);  // JDK 17
        cmd.add("-cp");
        cmd.add(System.getProperty("java.class.path"));
        cmd.add(mainClass);
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.environment().put("LC_ALL", "C");
        pb.redirectError(ProcessBuilder.Redirect.DISCARD);
        Process p = pb.start();
        try (OutputStream os = p.getOutputStream()) {
            os.write(stdin.getBytes(StandardCharsets.UTF_8));
        }
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        try (InputStream is = p.getInputStream()) {
            is.transferTo(buf);
        }
        assertEquals(0, p.waitFor(), "child JVM must exit 0");
        return buf.toByteArray();
    }

    @Test
    void batchShimEmitsUtf8UnderLatin1DefaultCharset() throws Exception {
        byte[] latin1 = runChild("runar.lang.sdk.CanonicaliseBatchShim", REQUEST + "\n", "ISO-8859-1");
        byte[] utf8 = runChild("runar.lang.sdk.CanonicaliseBatchShim", REQUEST + "\n", "UTF-8");
        assertArrayEquals((EXPECTED + "\n").getBytes(StandardCharsets.UTF_8), latin1);
        assertArrayEquals(utf8, latin1);
        assertTrue(latin1.length > EXPECTED.length(), "multi-byte characters must survive");
    }

    @Test
    void singleShotShimEmitsUtf8UnderLatin1DefaultCharset() throws Exception {
        byte[] latin1 = runChild("runar.lang.sdk.CanonicaliseShim", REQUEST, "ISO-8859-1");
        assertArrayEquals(EXPECTED.getBytes(StandardCharsets.UTF_8), latin1);
    }
}
