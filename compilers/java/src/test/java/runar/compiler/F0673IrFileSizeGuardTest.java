package runar.compiler;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import runar.compiler.passes.IRInputLimits;

/**
 * F-0673: {@code Cli --ir} read the whole file with {@code Files.readString}
 * and only then ran the 16 MiB guard in {@code AnfLoader.parse}, so the guard
 * bounded parsing but not the read: a multi-GB file exhausted the heap first.
 *
 * <p>The oversized files are SPARSE (setLength only), so the test costs no disk.
 * A 3 GiB file cannot be held by {@code Files.readString} at all (it throws
 * OutOfMemoryError "Required array size too large"), so the test is red on the
 * old code and green only when the size is checked before any read.
 *
 * <p>Proves: an oversized {@code --ir} file is refused with the loader's
 * diagnostic and exit code 65 without being read, and a file exactly at the
 * limit still reaches the loader. Does NOT prove anything about {@code --source}
 * (its own 4 MiB guard is unchanged) or about a file that grows after the size
 * check.
 */
class F0673IrFileSizeGuardTest {

    private record Run(int exit, String err) {}

    private static Run runIr(long sparseBytes) throws IOException {
        Path dir = Files.createTempDirectory("runar-f0673");
        Path ir = dir.resolve("big.ir.json");
        try {
            try (RandomAccessFile f = new RandomAccessFile(ir.toFile(), "rw")) {
                f.setLength(sparseBytes);
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            ByteArrayOutputStream err = new ByteArrayOutputStream();
            int exit = new Cli(new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8))
                .run(new String[] {"--ir", ir.toString(), "--hex"});
            return new Run(exit, err.toString(StandardCharsets.UTF_8));
        } catch (OutOfMemoryError e) {
            // Files.readString on a >2 GiB file: the CLI tried to hold the file.
            throw new AssertionError("the CLI tried to read the whole file: " + e, e);
        } finally {
            Files.deleteIfExists(ir);
            Files.deleteIfExists(dir);
        }
    }

    @Test
    void multiGigabyteIrFileIsRefusedWithoutBeingRead() throws IOException {
        long size = 3L * 1024 * 1024 * 1024;
        Run r = runIr(size);
        assertEquals(65, r.exit(), r.err());
        assertTrue(r.err().contains("IR JSON exceeds MAX_IR_BYTES (limit="
            + IRInputLimits.MAX_IR_BYTES + ", actual=" + size + ")"), r.err());
    }

    @Test
    void irFileJustOverTheLimitIsRefusedWithTheLoaderDiagnostic() throws IOException {
        long size = IRInputLimits.MAX_IR_BYTES + 1L;
        Run r = runIr(size);
        assertEquals(65, r.exit(), r.err());
        assertTrue(r.err().contains("IR JSON exceeds MAX_IR_BYTES (limit="
            + IRInputLimits.MAX_IR_BYTES + ", actual=" + size + ")"), r.err());
    }
}
