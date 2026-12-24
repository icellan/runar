package runar.lang.sdk;

import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * F-0141 (AG-BUG-044): the Java SDK is the reference the other six tiers were
 * fixed to match. An artifact whose ONLY template slots are
 * {@code codePartLenSlots} (no constructorSlots, no codeSepIndexSlots) still
 * gets its {@code SIZE(_codePart)} length pin patched. The fixture is a 9-byte
 * script that is only the pin, so the patched value is the script length, 9.
 * The TS, Go, Rust, Python, Zig, Ruby and runar-testing F-0141 tests assert
 * the same literal, so this test pins the shared cross-tier expectation.
 */
class F0141CodePartLenOnlyTest {

    private static final String ARTIFACT_JSON =
        "{\"version\":\"runar-v1.0.0-rc.1\",\"compilerVersion\":\"1.0.0-rc.1\","
            + "\"contractName\":\"CodePartLenOnly\",\"abi\":{\"constructor\":{\"params\":[]},\"methods\":[]},"
            + "\"script\":\"760400000000819c69\",\"asm\":\"\",\"buildTimestamp\":\"2026-12-05T00:00:00.000Z\","
            + "\"codePartLenSlots\":[{\"byteOffset\":2}]}";

    @Test
    void codePartLenOnlyArtifactIsPatched() {
        RunarArtifact artifact = RunarArtifact.fromJson(ARTIFACT_JSON);
        RunarContract contract = new RunarContract(artifact, List.of());
        assertEquals("760409000000819c69", contract.lockingScript());
    }
}
