package runar.compiler;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import runar.compiler.passes.IrRefScope;

/**
 * F-0164 (part A): S1 (unique property names) and S2 (def-before-use;
 * parameters are always in scope; the method_call object is not checked;
 * F-0164 R2 is KNOWN OPEN and not asserted here) on the Java tier's only from-IR entry
 * point, {@code Cli --ir} ({@code AnfLoader.parse} is a parser, and its unit
 * tests parse semantically incomplete fragments, so the rule runs in
 * {@code Cli.compileIr}). The --hex and --emit-ir modes are both covered.
 *
 * <p>Proves: each hostile shape is refused with the shared diagnostic, and the
 * controls compile. Does NOT prove anything about F-0164 R1 / R3 / R4;
 * conformance/negatives/ir-def-before-use.test.ts covers the cross-tier corpus.
 */
class F0164RefScopeCliTest {

    private static final String PROPS = "{\"name\":\"k\",\"type\":\"bigint\",\"readonly\":true}";

    private static String program(String props, String params, String body, String extraMethods) {
        return "{\"contractName\":\"F0164\",\"parentClass\":\"SmartContract\",\"properties\":[" + props + "],"
            + "\"methods\":[{\"name\":\"unlock\",\"isPublic\":true,\"params\":[" + params + "],\"body\":[" + body + "]}"
            + extraMethods + "]}";
    }

    private static String b(String name, String value) {
        return "{\"name\":\"" + name + "\",\"value\":" + value + "}";
    }

    private static final String X = "{\"name\":\"x\",\"type\":\"bigint\"}";
    private static final String K = b("t0", "{\"kind\":\"load_prop\",\"name\":\"k\"}");
    private static final String TAIL = b("t3", "{\"kind\":\"assert\",\"value\":\"t2\"}");

    private record Run(int exit, String out, String err) {}

    private static Run run(String json, String... modes) throws IOException {
        Path dir = Files.createTempDirectory("runar-f0164");
        Path ir = dir.resolve("p.ir.json");
        Files.writeString(ir, json);
        String[] args = new String[modes.length + 2];
        args[0] = "--ir";
        args[1] = ir.toString();
        for (int i = 0; i < modes.length; i++) {
            // "{dir}" stands for an output path in the temp dir.
            args[i + 2] = modes[i].replace("{dir}", dir.toString());
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int exit = new Cli(new PrintStream(out, true, StandardCharsets.UTF_8), new PrintStream(err, true, StandardCharsets.UTF_8))
            .run(args);
        return new Run(exit, out.toString(StandardCharsets.UTF_8), err.toString(StandardCharsets.UTF_8));
    }

    private static void refused(String json, String message) throws IOException {
        for (String mode : new String[] {"--hex", "--emit-ir"}) {
            Run r = run(json, mode);
            assertNotEquals(0, r.exit(), mode + " accepted: " + r.out());
            assertTrue(r.err().contains(message), mode + ": " + r.err());
        }
    }

    @Test
    void forwardReferenceIsRefused() throws IOException {
        String body = String.join(",", K,
            b("t2", "{\"kind\":\"bin_op\",\"op\":\"===\",\"left\":\"t1\",\"right\":\"t0\"}"),
            b("t1", "{\"kind\":\"load_param\",\"name\":\"x\"}"), TAIL);
        refused(program(PROPS, X, body, ""), IrRefScope.undefinedRefMessage("unlock", "t2", "t1"));
    }

    @Test
    void duplicatePropertyIsRefused() throws IOException {
        String body = String.join(",", K, b("t1", "{\"kind\":\"load_param\",\"name\":\"x\"}"),
            b("t2", "{\"kind\":\"bin_op\",\"op\":\"===\",\"left\":\"t1\",\"right\":\"t0\"}"), TAIL);
        refused(program(PROPS + "," + PROPS, X, body, ""), IrRefScope.duplicatePropertyMessage("k"));
    }

    /**
     * Every CLI flag combination that echoes or lowers an IR runs S1 and S2.
     * The review found {@code --emit-ir --hex} (either order) echoing a
     * duplicate-property program at rc 0: the echo branch wins over --hex, and
     * the S1 guard only covered the no---hex case.
     */
    @Test
    void everyFlagCombinationRunsBothRules() throws IOException {
        String dupBody = String.join(",", K, b("t1", "{\"kind\":\"load_param\",\"name\":\"x\"}"),
            b("t2", "{\"kind\":\"bin_op\",\"op\":\"===\",\"left\":\"t1\",\"right\":\"t0\"}"), TAIL);
        String dup = program(PROPS + "," + PROPS, X, dupBody, "");
        String fwdBody = String.join(",", K,
            b("t2", "{\"kind\":\"bin_op\",\"op\":\"===\",\"left\":\"t1\",\"right\":\"t0\"}"),
            b("t1", "{\"kind\":\"load_param\",\"name\":\"x\"}"), TAIL);
        String fwd = program(PROPS, X, fwdBody, "");
        String[][] combos = {
            {}, {"--hex"}, {"--emit-ir"}, {"--emit-ir", "--hex"}, {"--hex", "--emit-ir"},
            {"--emit-artifact", "{dir}/a.json"}, {"--emit-artifact", "{dir}/a.json", "--hex"},
            {"--emit-artifact", "{dir}/a.json", "--emit-ir"}, {"--emit-source-map", "{dir}/m.json"},
            {"--emit-source-map", "{dir}/m.json", "--hex"}, {"--emit-source-map", "{dir}/m.json", "--emit-ir"},
            {"--hex", "--disable-constant-folding"}, {"--emit-ir", "--hex", "--disable-constant-folding"},
        };
        for (String[] combo : combos) {
            Run d = run(dup, combo);
            assertNotEquals(0, d.exit(), String.join(" ", combo) + " accepted duplicate properties: " + d.out());
            assertTrue(d.err().contains(IrRefScope.duplicatePropertyMessage("k")), String.join(" ", combo) + ": " + d.err());
            Run f = run(fwd, combo);
            assertNotEquals(0, f.exit(), String.join(" ", combo) + " accepted a forward ref: " + f.out());
            assertTrue(f.err().contains(IrRefScope.undefinedRefMessage("unlock", "t2", "t1")), String.join(" ", combo) + ": " + f.err());
        }
    }

    @Test
    void controlsStillCompile() throws IOException {
        String honest = String.join(",", K, b("t1", "{\"kind\":\"load_param\",\"name\":\"x\"}"),
            b("t2", "{\"kind\":\"bin_op\",\"op\":\"===\",\"left\":\"t1\",\"right\":\"t0\"}"), TAIL);
        String bareParam = String.join(",", K,
            b("t2", "{\"kind\":\"bin_op\",\"op\":\"===\",\"left\":\"x\",\"right\":\"t0\"}"), TAIL);
        String unboundObject = String.join(",", K, b("t1", "{\"kind\":\"load_param\",\"name\":\"x\"}"),
            b("t2", "{\"kind\":\"method_call\",\"object\":\"c\",\"method\":\"h\",\"args\":[\"t1\",\"t0\"]}"), TAIL);
        String helper = ",{\"name\":\"h\",\"isPublic\":false,\"params\":[{\"name\":\"a\",\"type\":\"bigint\"},"
            + "{\"name\":\"c2\",\"type\":\"bigint\"}],\"body\":[" + b("s0", "{\"kind\":\"load_param\",\"name\":\"a\"}") + ","
            + b("s1", "{\"kind\":\"load_param\",\"name\":\"c2\"}") + ","
            + b("s2", "{\"kind\":\"bin_op\",\"op\":\"===\",\"left\":\"s0\",\"right\":\"s1\"}") + "]}";
        for (String json : new String[] {
            program(PROPS, X, honest, ""), program(PROPS, X, bareParam, ""), program(PROPS, X, unboundObject, helper)}) {
            Run r = run(json, "--hex");
            assertEquals(0, r.exit(), r.err());
        }
    }
}
