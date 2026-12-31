package runar.lang.sdk;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import runar.lang.sdk.RunarArtifact.StateField;

import static org.junit.jupiter.api.Assertions.*;

/**
 * F-1714: inputs of the Java SDK that no test built.
 *
 * <p>Proves: a negative-zero state word reads as 0, as OP_BIN2NUM reads it;
 * the interpreter's extractHashSequence answers the witness value; an inscribed
 * slotted deployment is accepted by the restore check, not by
 * {@code matchesArtifact}, and one with other trailing bytes by neither.
 * Does not prove, because the behaviour is an open question for all seven SDKs:
 * a bool byte other than 00 and 01 and a non-hex ByteString state value
 * (F-0449), a broadcast answer with another txid (F-0439), a NIST public key
 * with x &gt;= p (F-0395).
 */
class F1714MalformedInputTest {

    @Test
    void negativeZeroStateWordReadsAsZero() {
        List<StateField> fields = List.of(new StateField("n", "bigint", 0, null, null));
        Map<String, Object> state = StateSerializer.deserialize(fields, "0000000000000080");
        assertEquals(BigInteger.ZERO, state.get("n"));
        assertEquals("0000000000000000", StateSerializer.serialize(fields, state));
    }

    @Test
    void extractHashSequenceAnswersTheWitnessValue() {
        byte[] value = new byte[32];
        Arrays.fill(value, (byte) 0x5a);
        AnfInterpreter.WitnessContext w =
            new AnfInterpreter.WitnessContext().setMockPreimageBytes("hashSequence", value);
        assertEquals("5a".repeat(32), AnfInterpreter.evalCall("extractHashSequence", List.of("00"), null, w));
        assertEquals("00".repeat(32), AnfInterpreter.evalCall("extractHashSequence", List.of("00"), null, null));
    }

    @Test
    void inscribedSlottedDeployment() throws Exception {
        RunarArtifact artifact;
        try (var in = getClass().getClassLoader().getResourceAsStream("artifacts/or-checksig.runar.json")) {
            artifact = RunarArtifact.fromJson(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        }
        assertFalse(artifact.constructorSlots().isEmpty(), "the artifact must have a slot");
        String bare = new RunarContract(artifact, List.of("02" + "11".repeat(32), "03" + "22".repeat(32))).lockingScript();
        String envelope = new Inscription("text/plain", "68656c6c6f").toEnvelopeHex();

        assertTrue(ScriptUtils.matchesArtifact(artifact, bare));
        assertFalse(ScriptUtils.matchesArtifact(artifact, bare + envelope));
        assertTrue(ScriptUtils.isDeployedFromArtifact(artifact, bare + envelope));
        for (String tail : List.of(envelope + "51", envelope + envelope, "51" + envelope)) {
            assertFalse(ScriptUtils.isDeployedFromArtifact(artifact, bare + tail), tail);
            assertThrows(IllegalArgumentException.class, () -> RunarContract.fromUtxo(
                artifact, new UTXO("ab".repeat(32), 0, 1L, bare + tail)), tail);
        }
    }
}
