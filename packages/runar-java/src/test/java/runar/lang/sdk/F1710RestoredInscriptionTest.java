package runar.lang.sdk;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * F-1710: a contract restored with {@link RunarContract#fromUtxo} did not know
 * the inscription in its own script, unlike in the other six SDKs.
 *
 * <p>Proves: for a stateless contract, a stateful one, and one that pins its
 * code-part length (N-051), {@code inscription()} is the deployed one and
 * {@code lockingScript()} is the UTXO's script byte for byte; envelope bytes in
 * the state are not taken for an inscription.
 * Does not prove: that a spend of an inscribed output is accepted by a node.
 */
class F1710RestoredInscriptionTest {

    private static final Inscription INSC = new Inscription("text/plain", "68656c6c6f");

    private static String resource(String name) throws Exception {
        try (var in = F1710RestoredInscriptionTest.class.getClassLoader().getResourceAsStream("artifacts/" + name)) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static void roundTrip(String artifactFile, List<Object> args) throws Exception {
        RunarArtifact artifact = RunarArtifact.fromJson(resource(artifactFile));
        RunarContract deployed = new RunarContract(artifact, args);
        RunarContract plain = RunarContract.fromUtxo(artifact,
            new UTXO("ab".repeat(32), 0, 1L, deployed.lockingScript()));
        assertNull(plain.inscription(), artifactFile);

        String script = deployed.withInscription(INSC).lockingScript();
        RunarContract restored = RunarContract.fromUtxo(artifact, new UTXO("ab".repeat(32), 0, 1L, script));
        assertEquals(INSC, restored.inscription(), artifactFile);
        assertEquals(script, restored.lockingScript(), artifactFile);
    }

    @Test
    void stateless() throws Exception {
        roundTrip("basic-p2pkh.runar.json", List.of("11".repeat(20)));
    }

    @Test
    void stateful() throws Exception {
        roundTrip("stateful-counter.runar.json", List.of(BigInteger.valueOf(7)));
    }

    @Test
    void pinnedCodePartLength() throws Exception {
        Map<String, Object> exp = Json.asObject(Json.parse(resource("taffytail-vault-expected.json")));
        roundTrip("taffytail-vault.runar.json", List.copyOf(Json.asArray(exp.get("constructorArgs"))));
    }

    @Test
    void envelopeBytesInTheStateAreNotAnInscription() throws Exception {
        RunarArtifact artifact = RunarArtifact.fromJson(resource("stateful-counter.runar.json"));
        RunarContract c = new RunarContract(artifact, List.of(BigInteger.ZERO));
        String env = INSC.toEnvelopeHex();
        String hash = env + "00".repeat(32 - env.length() / 2);
        String script = ContractScript.extractCodePart(c.lockingScript()) + "6a"
            + StateSerializer.serialize(artifact.stateFields(),
                Map.of("count", BigInteger.ZERO, "_spentOutpointHash", hash));
        assertNull(RunarContract.fromUtxo(artifact, new UTXO("ab".repeat(32), 0, 1L, script)).inscription());
    }
}
