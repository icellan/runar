package runar.compiler.passes;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * F-0166: ByteString indexing {@code data[i]} (a READ) used to decode the byte
 * with a bare signed OP_BIN2NUM in TS/Go/Rust/Python, so 0x80..0xff read as
 * -0..-127 on chain. Those four tiers now read it unsigned. The Java tier has
 * no {@code __array_access} codegen, so it must keep REFUSING the construct
 * rather than emit a script: this pins that fail-closed refusal.
 *
 * <p>Proves: the full fold-OFF pipeline throws and the message names
 * {@code __array_access}. Does not prove anything about a future Java codegen
 * for the read.
 */
class F0166ByteStringIndexReadRefusedTest {

    private static final String SOURCE =
        "import { SmartContract, assert, ByteString } from 'runar-lang';\n\n"
            + "export class ByteIdx extends SmartContract {\n"
            + "  readonly k: bigint;\n"
            + "  constructor(k: bigint) { super(k); this.k = k; }\n"
            + "  public check(data: ByteString): void {\n"
            + "    const v: bigint = data[0n];\n"
            + "    assert(v < 100n);\n"
            + "  }\n"
            + "}\n";

    @Test
    void byteStringIndexReadIsRefused() {
        Exception e = assertThrows(Exception.class,
            () -> PipelineTestSupport.hex(SOURCE, "ByteIdx.runar.ts"));
        String msg = String.valueOf(e.getMessage());
        assertTrue(msg.contains("__array_access"), "unexpected refusal: " + msg);
    }
}
