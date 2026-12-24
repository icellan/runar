package runar.lang.sdk;

import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class LeanCertificateVerifierTest {

    @Test
    void matchesSharedCrossSdkCertificateVectors() throws Exception {
        Path vecPath = Path.of("..", "..", "conformance", "lean-certificate-vectors.json").toAbsolutePath().normalize();
        String raw = Files.readString(vecPath);
        Map<String, Object> root = Json.asObject(Json.parse(raw));
        List<?> vectors = (List<?>) root.get("vectors");
        assertNotNull(vectors);
        assertFalse(vectors.isEmpty());

        for (Object item : vectors) {
            Map<String, Object> vec = Json.asObject(item);
            String name = Json.asString(vec.get("name"));
            Map<String, Object> artMap = Json.asObject(vec.get("artifact"));
            String script = Json.asString(artMap.get("script"));
            RunarArtifact.LeanCertificate cert = null;
            if (artMap.get("leanCertificate") instanceof Map<?, ?> cm) {
                cert = RunarArtifact.LeanCertificate.fromMap(Json.asObject(cm));
            }
            RunarArtifact art = new RunarArtifact(
                "runar-v0.4.4", "1.0.0", "Test", null,
                new RunarArtifact.ABI(new RunarArtifact.ABIConstructor(List.of()), List.of()),
                script, "", "", List.of(), List.of(), List.of(),
                null, List.of(), null, List.of(), List.of(), null, cert
            );
            Map<String, Object> o = vec.get("options") instanceof Map<?, ?> om ? Json.asObject(om) : Map.of();
            boolean reqSha = !o.containsKey("requireScriptSha256") || Json.asBool(o.get("requireScriptSha256"));
            String expFold = o.get("expectedFold") instanceof String s ? s : null;
            boolean reqDirect = o.containsKey("requireDirect") && Json.asBool(o.get("requireDirect"));

            LeanCertificateVerifier.Options opts = new LeanCertificateVerifier.Options(
                reqSha, expFold, "RunarVerification.", reqDirect, false, false
            );
            LeanCertificateVerifier.VerificationResult res = LeanCertificateVerifier.verify(art, opts);
            boolean expValid = Json.asBool(vec.get("expectValid"));
            assertEquals(expValid, res.valid(), "vector " + name + ": reasons=" + res.reasons());
            if (vec.get("expectScope") instanceof String expScope) {
                assertEquals(expScope, res.scope(), "vector " + name + " scope");
            }
        }
    }

    @Test
    void classifiesDeployedExactAndStatefulPrefix() {
        String sha = LeanCertificateVerifier.computeArtifactScriptSha256("51");
        RunarArtifact.LeanCertificate cert = new RunarArtifact.LeanCertificate(
            "RunarVerification.Stack.CompSim.compileSafe_compSim_cf_acceptAgrees",
            "direct", "fold-off", 0, false, sha
        );
        RunarArtifact exactArt = new RunarArtifact(
            "runar-v0.4.4", "1.0.0", "AlwaysTrue", null,
            new RunarArtifact.ABI(new RunarArtifact.ABIConstructor(List.of()), List.of()),
            "51", "OP_1", "", List.of(), List.of(), List.of(),
            null, List.of(), null, List.of(), List.of(), null, cert
        );
        LeanCertificateVerifier.Options exactOpts = new LeanCertificateVerifier.Options(
            true, null, "RunarVerification.", false, true, false
        );
        LeanCertificateVerifier.DeployedVerificationResult dep =
            LeanCertificateVerifier.verifyDeployedLockingScript(exactArt, List.of(), exactOpts);
        assertTrue(dep.valid());
        assertTrue(dep.exactLockingScriptCovered());
        assertEquals(LeanCertificateVerifier.DeployedCoverageLevel.DEPLOYED_EXACT, dep.coverageLevel());

        String stSha = LeanCertificateVerifier.computeArtifactScriptSha256("517551");
        RunarArtifact stArt = new RunarArtifact(
            "runar-v0.4.4", "1.0.0", "StatefulCounter", "StatefulSmartContract",
            new RunarArtifact.ABI(
                new RunarArtifact.ABIConstructor(List.of(new RunarArtifact.ABIParam("count", "bigint", null))),
                List.of()
            ),
            "517551", "OP_1 OP_DROP OP_1", "",
            List.of(new RunarArtifact.StateField("count", "bigint", 0, 0, null, null)),
            List.of(), List.of(), null, List.of(), null, List.of(), List.of(), null,
            new RunarArtifact.LeanCertificate(cert.theorem(), "direct", "fold-off", 0, false, stSha)
        );
        LeanCertificateVerifier.DeployedVerificationResult strict =
            LeanCertificateVerifier.verifyDeployedLockingScript(stArt, List.of(BigInteger.ONE), exactOpts);
        assertFalse(strict.valid());
        assertEquals(LeanCertificateVerifier.DeployedCoverageLevel.DIRECT_STATEFUL_PREFIX, strict.coverageLevel());

        LeanCertificateVerifier.Options allowSuffix = new LeanCertificateVerifier.Options(
            true, null, "RunarVerification.", false, true, true
        );
        LeanCertificateVerifier.DeployedVerificationResult allowed =
            LeanCertificateVerifier.verifyDeployedLockingScript(stArt, List.of(BigInteger.ONE), allowSuffix);
        assertTrue(allowed.valid());
        assertEquals(LeanCertificateVerifier.DeployedCoverageLevel.DIRECT_STATEFUL_PREFIX, allowed.coverageLevel());
    }
}
