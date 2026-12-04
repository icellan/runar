package runar.compiler.passes;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import runar.compiler.canonical.Jcs;

/**
 * F-0128 — {@link AnfLoader} enforces the {@code @sighash} field-usage rules
 * (#123) that the source validator applies, with the diagnostics shared by all
 * seven tiers (conformance/runner/__tests__/f0128-ir-sighash-usage-cases.json,
 * also driven through every tier's CLI by f0128-ir-sighash-usage.test.ts there).
 *
 * <p>Before: IR declaring sigHashType 0x42 (NONE|FORKID) with extractOutputHash
 * or a state continuation, 0xc1 with extractHashPrevouts, 0x43 with two
 * add_outputs, ... loaded and compiled, because --ir never runs the validator.
 *
 * <p>Proves: every refuse case is refused with its exact diagnostic, and the
 * sound modes still load. Does not prove: anything about an IR that rebuilds
 * extractPrevOutputScript / requireOutputP2PKH under other parameter names, or
 * a relaxed check_preimage flag hidden in a private helper of a method that
 * declares no sigHashType.
 */
class F0128IrSighashUsageTest {

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> group(String key) throws Exception {
        Path p = Path.of("..", "..", "conformance", "runner", "__tests__", "f0128-ir-sighash-usage-cases.json");
        return (List<Map<String, Object>>) ((Map<String, Object>) AnfLoader.parseJsonTree(Files.readString(p))).get(key);
    }

    @Test
    void soundModesLoad() throws Exception {
        List<Map<String, Object>> accept = group("accept");
        assertTrue(accept.size() >= 4);
        for (Map<String, Object> a : accept) {
            AnfLoader.parse(Jcs.stringify(a.get("ir")));
        }
    }

    @Test
    void everyViolationRefusedWithSharedDiagnostic() throws Exception {
        List<Map<String, Object>> cases = group("refuse");
        assertTrue(cases.size() >= 9);
        List<String> failures = new ArrayList<>();
        for (Map<String, Object> c : cases) {
            String want = (String) c.get("error");
            try {
                AnfLoader.parse(Jcs.stringify(c.get("ir")));
                failures.add(c.get("name") + ": accepted; want " + want);
            } catch (RuntimeException e) {
                if (!want.equals(e.getMessage())) {
                    failures.add(c.get("name") + ": got " + e.getMessage() + "; want " + want);
                }
            }
        }
        if (!failures.isEmpty()) fail(failures.size() + " case(s) wrong:\n" + String.join("\n", failures));
    }
}
