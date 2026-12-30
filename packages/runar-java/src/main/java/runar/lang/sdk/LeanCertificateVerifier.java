package runar.lang.sdk;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Runtime guard for Lean 4 proof certificates (Wave 62 & Wave 89 cross-SDK parity).
 */
public final class LeanCertificateVerifier {

    private static final Set<String> VALID_DEPLOYMENTS = Set.of("direct", "parametric-ctor", "canonical-ctor");
    private static final Set<String> VALID_FOLDS = Set.of("fold-off", "fold-on");
    private static final Pattern SHA256_HEX_RE = Pattern.compile("^[0-9a-f]{64}$");
    private static final Pattern EVEN_HEX_RE = Pattern.compile("^(?:[0-9a-fA-F]{2})*$");

    private LeanCertificateVerifier() {}

    public enum DeployedCoverageLevel {
        DEPLOYED_EXACT("deployed-exact"),
        DIRECT_STATEFUL_PREFIX("direct-stateful-prefix"),
        DIRECT_STATELESS("direct-stateless"),
        TEMPLATE("template");

        private final String wire;

        DeployedCoverageLevel(String wire) {
            this.wire = wire;
        }

        public String wireValue() {
            return wire;
        }
    }

    public record Options(
        boolean requireScriptSha256,
        String expectedFold,
        String expectedTheoremPrefix,
        boolean requireDirect,
        boolean requireExactLockingScript,
        boolean allowStatefulOpReturnSuffix
    ) {
        public static Options defaults() {
            return new Options(true, null, "RunarVerification.", false, false, false);
        }
    }

    public record VerificationResult(
        boolean valid,
        List<String> reasons,
        RunarArtifact.LeanCertificate certificate,
        String computedScriptSha256,
        String scope
    ) {}

    public record DeployedVerificationResult(
        boolean valid,
        List<String> reasons,
        RunarArtifact.LeanCertificate certificate,
        String computedScriptSha256,
        String scope,
        boolean templateMatched,
        boolean exactLockingScriptCovered,
        DeployedCoverageLevel coverageLevel,
        String finalLockingScript,
        String finalLockingScriptSha256
    ) {}

    public static String computeArtifactScriptSha256(String scriptHex) {
        if (scriptHex == null || !EVEN_HEX_RE.matcher(scriptHex).matches()) {
            throw new IllegalArgumentException(
                "computeArtifactScriptSha256: artifact.script must be an even-length hex string"
            );
        }
        int len = scriptHex.length() / 2;
        byte[] bytes = new byte[len];
        for (int i = 0; i < len; i++) {
            int hi = Character.digit(scriptHex.charAt(2 * i), 16);
            int lo = Character.digit(scriptHex.charAt(2 * i + 1), 16);
            bytes[i] = (byte) ((hi << 4) | lo);
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(bytes);
            StringBuilder sb = new StringBuilder(64);
            for (byte b : digest) {
                sb.append(String.format("%02x", b & 0xff));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public static VerificationResult verify(RunarArtifact artifact, Options options) {
        Options opts = options != null ? options : Options.defaults();
        RunarArtifact.LeanCertificate cert = artifact != null ? artifact.leanCertificate() : null;
        if (cert == null) {
            return new VerificationResult(false, List.of("artifact.leanCertificate is missing"), null, null, null);
        }

        List<String> reasons = new ArrayList<>();

        if (cert.theorem() == null || cert.theorem().trim().isEmpty()) {
            reasons.add("leanCertificate.theorem must be a non-empty string");
        } else if (opts.expectedTheoremPrefix() != null && !opts.expectedTheoremPrefix().isEmpty()
            && !cert.theorem().startsWith(opts.expectedTheoremPrefix())) {
            reasons.add("leanCertificate.theorem must start with \"" + opts.expectedTheoremPrefix()
                + "\", got \"" + cert.theorem() + "\"");
        }

        if (cert.deployment() == null || !VALID_DEPLOYMENTS.contains(cert.deployment())) {
            reasons.add("leanCertificate.deployment must be \"direct\", \"parametric-ctor\", or \"canonical-ctor\", got \"" + cert.deployment() + "\"");
        } else if (opts.requireDirect() && !"direct".equals(cert.deployment())) {
            reasons.add("leanCertificate.deployment must be \"direct\" when requireDirect=true, got \"" + cert.deployment() + "\"");
        }

        if (cert.fold() == null || !VALID_FOLDS.contains(cert.fold())) {
            reasons.add("leanCertificate.fold must be \"fold-off\" or \"fold-on\", got \"" + cert.fold() + "\"");
        } else if (opts.expectedFold() != null && !opts.expectedFold().isEmpty()
            && !opts.expectedFold().equals(cert.fold())) {
            reasons.add("leanCertificate.fold expected \"" + opts.expectedFold() + "\", got \"" + cert.fold() + "\"");
        }

        if (cert.compilerAxioms() == null || cert.compilerAxioms() != 0) {
            reasons.add("leanCertificate.compilerAxioms must be 0, got " + cert.compilerAxioms());
        }

        if (!Boolean.FALSE.equals(cert.nativeDecideInTCB())) {
            reasons.add("leanCertificate.nativeDecideInTCB must be false, got " + cert.nativeDecideInTCB());
        }

        String computedSha = null;
        if (artifact.scriptHex() == null || !EVEN_HEX_RE.matcher(artifact.scriptHex()).matches()) {
            reasons.add("artifact.script must be an even-length hex string");
        } else {
            computedSha = computeArtifactScriptSha256(artifact.scriptHex());
        }

        if (cert.scriptSha256() == null) {
            if (opts.requireScriptSha256()) {
                reasons.add("leanCertificate.scriptSha256 is required but missing");
            }
        } else if (!SHA256_HEX_RE.matcher(cert.scriptSha256()).matches()) {
            reasons.add("leanCertificate.scriptSha256 must be a 64-character lowercase hex digest, got \"" + cert.scriptSha256() + "\"");
        } else if (computedSha != null && !cert.scriptSha256().equals(computedSha)) {
            reasons.add("leanCertificate.scriptSha256 mismatch: certificate has " + cert.scriptSha256()
                + ", artifact.script hashes to " + computedSha);
        }

        String scope = "direct".equals(cert.deployment()) ? "direct" : "template";
        return new VerificationResult(
            reasons.isEmpty(),
            Collections.unmodifiableList(reasons),
            cert,
            computedSha,
            scope
        );
    }

    private static DeployedCoverageLevel classifyCoverageLevel(
        RunarArtifact artifact,
        String deployment,
        String finalLockingScript
    ) {
        if (!"direct".equals(deployment)) {
            return DeployedCoverageLevel.TEMPLATE;
        }
        String certifiedHex = artifact.scriptHex().toLowerCase(Locale.ROOT);
        if (finalLockingScript.equals(certifiedHex)) {
            return DeployedCoverageLevel.DEPLOYED_EXACT;
        }
        if (artifact.isStateful() && finalLockingScript.startsWith(certifiedHex + "6a")) {
            return DeployedCoverageLevel.DIRECT_STATEFUL_PREFIX;
        }
        return DeployedCoverageLevel.DIRECT_STATELESS;
    }

    public static DeployedVerificationResult verifyContractInstance(RunarContract contract, Options options) {
        Options opts = options != null ? options : Options.defaults();
        Options baseOpts = new Options(
            opts.requireScriptSha256(),
            opts.expectedFold(),
            opts.expectedTheoremPrefix(),
            opts.requireDirect() || opts.requireExactLockingScript(),
            opts.requireExactLockingScript(),
            opts.allowStatefulOpReturnSuffix()
        );
        RunarArtifact artifact = contract.artifact();
        VerificationResult base = verify(artifact, baseOpts);
        List<String> reasons = new ArrayList<>(base.reasons());
        String finalHex = null;
        String finalSha = null;
        boolean exactCovered = false;
        DeployedCoverageLevel level = null;

        if (base.valid() && base.certificate() != null) {
            finalHex = contract.lockingScript().toLowerCase(Locale.ROOT);
            finalSha = computeArtifactScriptSha256(finalHex);
            level = classifyCoverageLevel(artifact, base.certificate().deployment(), finalHex);
            exactCovered = level == DeployedCoverageLevel.DEPLOYED_EXACT;
            boolean statefulAllowed = opts.allowStatefulOpReturnSuffix()
                && level == DeployedCoverageLevel.DIRECT_STATEFUL_PREFIX;
            if (opts.requireExactLockingScript() && !exactCovered && !statefulAllowed) {
                reasons.add("deployed locking script SHA-256 (" + finalSha + ", coverageLevel=" + level.wireValue()
                    + ") differs from certified template artifact.script SHA-256 (" + base.computedScriptSha256() + ")");
            }
        }

        return new DeployedVerificationResult(
            reasons.isEmpty(),
            Collections.unmodifiableList(reasons),
            base.certificate(),
            base.computedScriptSha256(),
            base.scope(),
            base.valid(),
            exactCovered,
            level,
            finalHex,
            finalSha
        );
    }

    public static DeployedVerificationResult verifyDeployedLockingScript(
        RunarArtifact artifact,
        List<Object> constructorArgs,
        Options options
    ) {
        Options opts = options != null ? options : Options.defaults();
        Options baseOpts = new Options(
            opts.requireScriptSha256(),
            opts.expectedFold(),
            opts.expectedTheoremPrefix(),
            opts.requireDirect() || opts.requireExactLockingScript(),
            opts.requireExactLockingScript(),
            opts.allowStatefulOpReturnSuffix()
        );
        VerificationResult base = verify(artifact, baseOpts);
        if (!base.valid() || base.certificate() == null) {
            return new DeployedVerificationResult(
                false,
                base.reasons(),
                base.certificate(),
                base.computedScriptSha256(),
                base.scope(),
                false,
                false,
                null,
                null,
                null
            );
        }
        RunarContract contract = new RunarContract(artifact, constructorArgs);
        return verifyContractInstance(contract, opts);
    }

    public static RunarArtifact.LeanCertificate assertValid(RunarArtifact artifact, Options options) {
        VerificationResult res = verify(artifact, options);
        if (!res.valid() || res.certificate() == null) {
            throw new IllegalArgumentException("Invalid Lean 4 certificate: " + String.join("; ", res.reasons()));
        }
        return res.certificate();
    }

    private static String unwrapFixedArrayLeaf(String ty) {
        String cur = ty == null ? "" : ty.trim();
        while (cur.startsWith("FixedArray<") && cur.endsWith(">")) {
            String inner = cur.substring("FixedArray<".length(), cur.length() - 1);
            int depth = 0;
            int splitAt = -1;
            for (int i = inner.length() - 1; i >= 0; i--) {
                char ch = inner.charAt(i);
                if (ch == '>') depth++;
                else if (ch == '<') depth--;
                else if (ch == ',' && depth == 0) {
                    splitAt = i;
                    break;
                }
            }
            if (splitAt < 0) break;
            cur = inner.substring(0, splitAt).trim();
        }
        return cur;
    }

    private static Object serializeStateValForSpec(Object val, String leafTy) {
        if (val == null) return null;
        if (val instanceof List<?> list) {
            List<Object> out = new ArrayList<>(list.size());
            for (Object el : list) {
                Object sv = serializeStateValForSpec(el, leafTy);
                if (sv == null) return null;
                out.add(sv);
            }
            return out;
        }
        if ("bigint".equals(leafTy)) {
            if (val instanceof BigInteger bi) return bi.toString(10);
            if (val instanceof Long || val instanceof Integer || val instanceof Short || val instanceof Byte) {
                return Long.toString(((Number) val).longValue());
            }
            return null;
        }
        if ("boolean".equals(leafTy)) {
            return val instanceof Boolean ? val : null;
        }
        if (val instanceof String s) {
            return s.toLowerCase(Locale.ROOT);
        }
        return null;
    }

    /**
     * Wave 89: Build the exact JSON-compatible Map consumed by Lean's
     * {@code runarVerify --verify-deployed <spec.json>} from a live {@link RunarContract}.
     */
    public static Map<String, Object> buildLeanDeployedVerifySpec(
        RunarContract contract,
        List<Object> constructorArgs,
        String nameOverride,
        String deployedHexOverride
    ) {
        RunarArtifact artifact = contract.artifact();
        String computedDeployed = contract.lockingScript().toLowerCase(Locale.ROOT);
        String codePartHex = ContractScript.renderCodePart(artifact, constructorArgs, contract.inscription())
            .toLowerCase(Locale.ROOT);
        String deployedHex = (deployedHexOverride != null ? deployedHexOverride : computedDeployed)
            .toLowerCase(Locale.ROOT);

        String stateHex = null;
        if (computedDeployed.length() > codePartHex.length()
            && computedDeployed.startsWith(codePartHex + "6a")) {
            stateHex = computedDeployed.substring(codePartHex.length() + 2);
        }

        List<Map<String, Object>> ctorSlots = new ArrayList<>();
        int maxParamIdx = (constructorArgs != null ? constructorArgs.size() : 0) - 1;
        for (RunarArtifact.ConstructorSlot s : artifact.constructorSlots()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("paramIndex", s.paramIndex());
            m.put("byteOffset", s.byteOffset());
            ctorSlots.add(m);
            if (s.paramIndex() > maxParamIdx) maxParamIdx = s.paramIndex();
        }
        List<Map<String, Object>> csSlots = new ArrayList<>();
        for (RunarArtifact.CodeSepIndexSlot s : artifact.codeSepIndexSlots()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("byteOffset", s.byteOffset());
            m.put("codeSepIndex", s.codeSepIndex());
            csSlots.add(m);
        }
        List<Map<String, Object>> lenSlots = new ArrayList<>();
        for (RunarArtifact.CodePartLenSlot s : artifact.codePartLenSlots()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("byteOffset", s.byteOffset());
            lenSlots.add(m);
        }

        List<String> encodedArgs = new ArrayList<>();
        List<RunarArtifact.ABIParam> ctorParams = artifact.abi().constructor().params();
        for (int i = 0; i <= maxParamIdx; i++) {
            if (constructorArgs != null && i < constructorArgs.size() && constructorArgs.get(i) != null) {
                String pType = i < ctorParams.size() ? ctorParams.get(i).type() : "";
                encodedArgs.add(ContractScript.encodeConstructorArg(constructorArgs.get(i), pType)
                    .toLowerCase(Locale.ROOT));
            } else {
                encodedArgs.add("00");
            }
        }

        Map<String, Object> spec = new LinkedHashMap<>();
        spec.put("name", nameOverride != null ? nameOverride : artifact.contractName());
        spec.put("templateHex", artifact.scriptHex().toLowerCase(Locale.ROOT));
        spec.put("deployedHex", deployedHex);
        spec.put("constructorSlots", ctorSlots);
        spec.put("codeSepIndexSlots", csSlots);
        spec.put("codePartLenSlots", lenSlots);
        spec.put("encodedConstructorArgs", encodedArgs);

        if (contract.inscription() != null) {
            Map<String, Object> ins = new LinkedHashMap<>();
            ins.put("contentType", contract.inscription().contentType());
            ins.put("dataHex", contract.inscription().data().toLowerCase(Locale.ROOT));
            spec.put("inscription", ins);
        }

        if (stateHex != null && !stateHex.isEmpty()) {
            spec.put("stateHex", stateHex);
            List<RunarArtifact.StateField> rawFields = artifact.stateFields();
            if (!rawFields.isEmpty()) {
                Map<String, Object> stateRecord = contract.state();
                Map<String, Object> stateValues = new LinkedHashMap<>();
                boolean allOk = true;
                for (RunarArtifact.StateField f : rawFields) {
                    RunarArtifact.FixedArrayMeta fa = f.fixedArray();
                    String leafTy = fa != null ? unwrapFixedArrayLeaf(f.type()) : f.type();
                    if (fa != null) {
                        boolean hadGrouped = false;
                        if (stateRecord.containsKey(f.name()) && stateRecord.get(f.name()) != null) {
                            Object sv = serializeStateValForSpec(stateRecord.get(f.name()), leafTy);
                            if (sv == null) { allOk = false; break; }
                            stateValues.put(f.name(), sv);
                            hadGrouped = true;
                        }
                        boolean allSynth = true;
                        for (String sn : fa.syntheticNames()) {
                            if (stateRecord.containsKey(sn) && stateRecord.get(sn) != null) {
                                Object sv = serializeStateValForSpec(stateRecord.get(sn), leafTy);
                                if (sv == null) { allOk = false; break; }
                                stateValues.put(sn, sv);
                            } else {
                                allSynth = false;
                            }
                        }
                        if (!allOk || (!hadGrouped && !allSynth)) { allOk = false; break; }
                    } else {
                        Object sv = serializeStateValForSpec(stateRecord.get(f.name()), leafTy);
                        if (sv == null) { allOk = false; break; }
                        stateValues.put(f.name(), sv);
                    }
                }
                if (allOk) {
                    List<Map<String, Object>> sfs = new ArrayList<>();
                    for (RunarArtifact.StateField f : rawFields) {
                        Map<String, Object> fm = new LinkedHashMap<>();
                        fm.put("name", f.name());
                        fm.put("type", f.type());
                        fm.put("index", f.index());
                        if (f.fixedArray() != null) {
                            Map<String, Object> fam = new LinkedHashMap<>();
                            fam.put("elementType", f.fixedArray().elementType());
                            fam.put("length", f.fixedArray().length());
                            fam.put("syntheticNames", new ArrayList<>(f.fixedArray().syntheticNames()));
                            fm.put("fixedArray", fam);
                        }
                        sfs.add(fm);
                    }
                    spec.put("stateFields", sfs);
                    spec.put("stateValues", stateValues);
                }
            }
        }
        return spec;
    }
}
