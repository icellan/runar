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

    @Test
    void buildsLeanDeployedVerifySpecWithFixedArrayState() throws Exception {
        String tplHex = "00ab000400000000819c6951";
        RunarArtifact.FixedArrayMeta fa = new RunarArtifact.FixedArrayMeta(
            "FixedArray<bigint, 2>", 2, List.of("grid__0", "grid__1", "grid__2", "grid__3")
        );
        RunarArtifact art = new RunarArtifact(
            "runar-v0.4.4", "1.0.0", "SampleGrid", "StatefulSmartContract",
            new RunarArtifact.ABI(
                new RunarArtifact.ABIConstructor(List.of(new RunarArtifact.ABIParam("tag", "ByteString", null))),
                List.of()
            ),
            tplHex, "", "",
            List.of(new RunarArtifact.StateField(
                "grid", "FixedArray<FixedArray<bigint, 2>, 2>", 1, null,
                List.of(List.of(BigInteger.ONE, BigInteger.TWO), List.of(BigInteger.valueOf(3), BigInteger.valueOf(4))),
                fa
            )),
            List.of(new RunarArtifact.ConstructorSlot(0, 0)),
            List.of(new RunarArtifact.CodeSepIndexSlot(2, 1)),
            null, List.of(), null, List.of(),
            List.of(new RunarArtifact.CodePartLenSlot(4)),
            null, null
        );
        List<Object> args = List.of("aabbcc");
        RunarContract contract = new RunarContract(art, args);
        Map<String, Object> spec = LeanCertificateVerifier.buildLeanDeployedVerifySpec(contract, args, null, null);
        assertEquals(tplHex, spec.get("templateHex"));
        assertEquals(contract.lockingScript().toLowerCase(), spec.get("deployedHex"));
        assertEquals(List.of("03aabbcc"), spec.get("encodedConstructorArgs"));
        assertEquals(
            "0100000000000000020000000000000003000000000000000400000000000000",
            spec.get("stateHex")
        );
        @SuppressWarnings("unchecked")
        Map<String, Object> sv = (Map<String, Object>) spec.get("stateValues");
        assertEquals(List.of(List.of("1", "2"), List.of("3", "4")), sv.get("grid"));

        // Wave 91: Live end-to-end check against Lean `runarVerify --verify-deployed` when RUNAR_VERIFY_BIN is set.
        String verifyBin = System.getenv("RUNAR_VERIFY_BIN");
        if (verifyBin != null && !verifyBin.isEmpty()) {
            Path tmpDir = Files.createTempDirectory("runar-java-w91");
            try {
                Path specPath = tmpDir.resolve("sample-grid.json");
                Files.writeString(specPath, toJson(spec));
                Process p = new ProcessBuilder(verifyBin, "--allow-assembly-only", "--json", "--verify-deployed", specPath.toString())
                    .redirectErrorStream(true).start();
                String out = new String(p.getInputStream().readAllBytes());
                int rc = p.waitFor();
                assertEquals(0, rc, out);
                assertTrue(out.contains("\"ok\":true") && out.contains("\"deployedByteMatch\":true"), out);

                Map<String, Object> tampered = new java.util.LinkedHashMap<>(spec);
                tampered.put("deployedHex", spec.get("deployedHex") + "51");
                Path tPath = tmpDir.resolve("sample-grid-tampered.json");
                Files.writeString(tPath, toJson(tampered));
                Process tp = new ProcessBuilder(verifyBin, "--allow-assembly-only", "--json", "--verify-deployed", tPath.toString())
                    .redirectErrorStream(true).start();
                assertNotEquals(0, tp.waitFor(), "tampered deployedHex must fail");

                Path p2pkhDir = Path.of("..", "..", "conformance", "tests", "basic-p2pkh").toAbsolutePath().normalize();
                if (Files.exists(p2pkhDir.resolve("expected-ir.json"))) {
                    String tpl = Files.readString(p2pkhDir.resolve("expected-script.hex")).trim();
                    String pkhArg = "11".repeat(20);
                    RunarArtifact pArt = new RunarArtifact(
                        "runar-v0.4.4", "1.0.0", "P2PKH", "SmartContract",
                        new RunarArtifact.ABI(
                            new RunarArtifact.ABIConstructor(List.of(new RunarArtifact.ABIParam("pubKeyHash", "Addr", null))),
                            List.of()
                        ),
                        tpl, "", "", List.of(),
                        List.of(new RunarArtifact.ConstructorSlot(0, 2)),
                        List.of(), null, List.of(), null, List.of(), List.of(), null, null
                    );
                    List<Object> pArgs = List.of(pkhArg);
                    RunarContract pContract = new RunarContract(pArt, pArgs);
                    Map<String, Object> pSpec = new java.util.LinkedHashMap<>(
                        LeanCertificateVerifier.buildLeanDeployedVerifySpec(pContract, pArgs, null, null)
                    );
                    pSpec.put("ir", Json.parse(Files.readString(p2pkhDir.resolve("expected-ir.json"))));
                    Path pPath = tmpDir.resolve("p2pkh.json");
                    Files.writeString(pPath, toJson(pSpec));
                    Process pp = new ProcessBuilder(verifyBin, "--json", "--verify-deployed", pPath.toString())
                        .redirectErrorStream(true).start();
                    String pOut = new String(pp.getInputStream().readAllBytes());
                    assertEquals(0, pp.waitFor(), pOut);
                    assertTrue(
                        pOut.contains("\"ok\":true") && pOut.contains("\"templateVerified\":true")
                            && pOut.contains("\"verificationScope\":\"bound-program-and-assembly\"")
                            && pOut.contains("compileHexSafe_complete_cf_acceptAgreesClean"),
                        pOut
                    );
                }
            } finally {
                try (var walk = Files.walk(tmpDir)) {
                    walk.sorted(java.util.Comparator.reverseOrder()).forEach(f -> {
                        try { Files.deleteIfExists(f); } catch (Exception ignored) {}
                    });
                }
            }
        }
    }

    private static String toJson(Object val) {
        if (val == null) return "null";
        if (val instanceof Boolean || val instanceof Number) return val.toString();
        if (val instanceof String s) {
            StringBuilder sb = new StringBuilder("\"");
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                if (c == '\\') sb.append("\\\\");
                else if (c == '"') sb.append("\\\"");
                else if (c == '\n') sb.append("\\n");
                else if (c == '\r') sb.append("\\r");
                else if (c == '\t') sb.append("\\t");
                else sb.append(c);
            }
            return sb.append("\"").toString();
        }
        if (val instanceof List<?> list) {
            StringBuilder sb = new StringBuilder("[");
            for (int i = 0; i < list.size(); i++) {
                if (i > 0) sb.append(",");
                sb.append(toJson(list.get(i)));
            }
            return sb.append("]").toString();
        }
        if (val instanceof Map<?, ?> map) {
            StringBuilder sb = new StringBuilder("{");
            boolean first = true;
            for (Map.Entry<?, ?> e : map.entrySet()) {
                if (!first) sb.append(",");
                first = false;
                sb.append(toJson(String.valueOf(e.getKey()))).append(":").append(toJson(e.getValue()));
            }
            return sb.append("}").toString();
        }
        return toJson(String.valueOf(val));
    }
}
