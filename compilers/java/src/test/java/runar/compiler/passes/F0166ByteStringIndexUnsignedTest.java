package runar.compiler.passes;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * F-0166 / F-1420: ByteString indexing {@code data[i]} (a READ) is the unsigned
 * value of the byte at {@code i}, typed {@code bigint}. This tier used to refuse
 * it, having no {@code __array_access} codegen.
 *
 * <p>Proves: the fold-ON and fold-OFF bytes are the ones the TS, Go, Rust,
 * Python, Ruby and Zig tests pin, and a byte is not a ByteString. Does not prove
 * execution; conformance/negatives/f1420-bytestring-index-parity.test.ts runs
 * the same bytes on the Spend engine.
 */
class F0166ByteStringIndexUnsignedTest {

    private static String source(String type) {
        return "import { SmartContract, assert, ByteString } from 'runar-lang';\n\n"
            + "export class ByteIdx extends SmartContract {\n"
            + "  readonly k: bigint;\n"
            + "  constructor(k: bigint) { super(k); this.k = k; }\n"
            + "  public check(data: ByteString): void {\n"
            + "    const v: " + type + " = data[0n];\n"
            + "    assert(v < 100n);\n"
            + "  }\n"
            + "}\n";
    }

    @Test
    void byteStringIndexReadsOneUnsignedByte() throws Exception {
        for (boolean foldOff : new boolean[] {true, false}) {
            assertEquals("007f77517f7501007e8101649f",
                PipelineTestSupport.hex(source("bigint"), "ByteIdx.runar.ts", foldOff));
        }
    }

    @Test
    void aByteIsNotAByteString() {
        Exception e = assertThrows(Exception.class,
            () -> PipelineTestSupport.hex(source("ByteString"), "ByteIdx.runar.ts"));
        assertTrue(String.valueOf(e.getMessage()).contains("bigint"), "unexpected refusal: " + e.getMessage());
    }
}
