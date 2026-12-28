package runar.compiler.passes;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

// F-1770: a stack lowerer keeps several hand-written copies of the fixed-width
// table: the state reader, the pinned state-section length, the two state
// writers, and the constructor-slot growth. If one drifts, a contract deploys and
// its funds lock. This compiles one contract per fixed-width type and reads the
// width each copy put in the script, so a drift in any copy fails here.
//
// Byte patterns, where <n> is the minimal push of n, and rest is the state after `v`:
//   reader        OP_SIZE <w+rest> OP_SUB OP_SPLIT OP_NIP <w> OP_SPLIT
//   state length  OP_SIZE <1+w+rest> OP_NUMEQUALVERIFY
//   writer        <w> OP_NUM2BIN (numeric), or OP_SIZE <w> OP_NUMEQUALVERIFY
//   slot growth   OP_DUP <4-byte code-part length> OP_BIN2NUM OP_NUMEQUAL
//                 OP_VERIFY; the length exceeds the template by the push header
//                 plus w minus the one-byte placeholder
//
// Does not prove: that the script runs on chain, that other tiers agree (the
// conformance suite does that), or anything about the push-data framed types
// (ByteString, Sig, SigHashPreimage), which have no fixed width.
class F1770StateWidthTablesAgreeTest {

    private static final String STATE =
        "import { StatefulSmartContract } from 'runar-lang';\n" +
        "class WidthTie extends StatefulSmartContract {\n" +
        "  v: @T;\n" +
        "  tail: bigint;\n" +
        "  constructor(v: @T, tail: bigint) { super(v, tail); this.v = v; this.tail = tail; }\n" +
        "  public update(next: @T) { this.v = next;@O }\n" +
        "}\n";
    private static final String SLOT =
        "import { StatefulSmartContract, assert } from 'runar-lang';\n" +
        "class WidthTieSlot extends StatefulSmartContract {\n" +
        "  readonly k: @T;\n" +
        "  note: ByteString;\n" +
        "  constructor(k: @T, note: ByteString) { super(k, note); this.k = k; this.note = note; }\n" +
        "  public update(next: @T, note: ByteString) { assert(this.k === next); this.note = note; }\n" +
        "}\n";
    private static final String ADD_OUTPUT = " this.addOutput(1000n, next, this.tail);";
    private static final Pattern PIN = Pattern.compile("7604(.{8})819c69");

    private static String hex(String source, String type, String extra) throws Exception {
        return PipelineTestSupport.hex(source.replace("@T", type).replace("@O", extra), "WidthTie.runar.ts");
    }

    private static String push(int n) {
        if (n <= 16) return String.format("%02x", 0x50 + n);
        return String.format(n <= 127 ? "01%02x" : "02%02x00", n);
    }

    private static int count(String hex, String needle) {
        int n = 0;
        for (int i = hex.indexOf(needle); i >= 0; i = hex.indexOf(needle, i + needle.length())) n++;
        return n;
    }

    /** Type, declared width, whether it is a raw byte type (else a script number). */
    @ParameterizedTest
    @CsvSource({
        "bigint, 8, false",
        "RabinSig, 8, false",
        "RabinPubKey, 8, false",
        "boolean, 1, false",
        "PubKey, 33, true",
        "Addr, 20, true",
        "Ripemd160, 20, true",
        "Sha256, 32, true",
        "Point, 64, true",
        "P256Point, 64, true",
        "P384Point, 96, true"
    })
    void everyCopyUsesTheDeclaredWidth(String type, int width, boolean raw) throws Exception {
        String w = push(width);
        for (String extra : new String[] {"", ADD_OUTPUT}) {
            // The state after `v` is `tail` and, in the mutate-only contract, the 32-byte _spentOutpointHash.
            int rest = extra.isEmpty() ? 8 + 32 : 8;
            String script = hex(STATE, type, extra);
            // The control has every other occurrence of these patterns and none for `v`.
            // (OP_SIZE 40 .. 32 OP_SPLIT also slices hashOutputs out of the preimage, so a
            // plain `at least one` would miss a drifted Sha256 reader.)
            String control = hex(STATE, type.equals("PubKey") ? "Addr" : "PubKey", extra);
            String reader = "82" + push(width + rest) + "947f77" + w + "7f";
            assertEquals(count(control, reader) + 1, count(script, reader), extra + " reader");
            assertEquals(1, count(script, "82" + push(1 + width + rest) + "9d"), extra + " state length");
            if (raw) {
                // One check at method entry, one in the writer.
                assertEquals(count(control, "82" + w + "9d") + 2, count(script, "82" + w + "9d"), extra + " writer");
            } else {
                assertEquals(count(control, w + "80") + 1, count(script, w + "80"), extra + " writer");
            }
        }

        String script = hex(SLOT, type, "");
        Matcher pin = PIN.matcher(script);
        assertTrue(pin.find(), "no code-part length pin");
        int pinned = Integer.reverseBytes(Integer.parseUnsignedInt(pin.group(1), 16));
        int growth = raw ? (width <= 75 ? 1 : 2) + width - 1 : 0;
        assertEquals(growth, pinned - script.length() / 2, "constructor slot growth");
    }
}
