package runar.lang.sdk;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * Compiled Rúnar contract artifact. Java mirror of the TS
 * {@code RunarArtifact} interface and Go {@code RunarArtifact} struct.
 *
 * <p>Only the fields the deployment SDK consumes are modelled. The
 * optional {@code sourceMap}, IR snapshots, and Groth16-WA metadata
 * are ignored on load.
 */
public record RunarArtifact(
    String version,
    String compilerVersion,
    String contractName,
    /**
     * Base class the source contract extends ("SmartContract" |
     * "StatefulSmartContract" | "UnsafeSmartContract"). Authoritative stateful
     * signal for the issue-#42/#44 terminal sighash subscript trim: a
     * StatefulSmartContract with zero mutable fields still needs the trim even
     * though {@code stateFields} is empty. Older artifacts omit it (empty/null).
     */
    String parentClass,
    ABI abi,
    String scriptHex,
    String asm,
    String buildTimestamp,
    List<StateField> stateFields,
    List<ConstructorSlot> constructorSlots,
    List<CodeSepIndexSlot> codeSepIndexSlots,
    Integer codeSeparatorIndex,
    List<Integer> codeSeparatorIndices,
    Map<String, Object> anf,
    /**
     * Builtins this script reaches that the compiler does not claim are sound
     * (R-062). Empty for every ordinary contract; see
     * {@link UnsoundPrimitives}.
     */
    List<String> unsoundPrimitives,
    /**
     * N-051 — {@code verify_code_part_len} length fields whose value is only
     * known at deploy time (a variable-width readonly constructor arg is baked
     * into the code part). {@link ContractScript} overwrites the 4 bytes at each
     * with the deployed code-part length, little-endian. Empty when every pin is
     * exact at compile time.
     */
    List<CodePartLenSlot> codePartLenSlots,
    /**
     * PQ-F1: constructor params passed directly as a post-quantum verifier's
     * public key, with the exact byte length each needs. {@code null} when the
     * artifact predates the field ({@link RunarContract} then walks
     * {@code anf}); never empty otherwise.
     */
    List<PqPubKeyParam> pqPubKeyParams,
    /**
     * F-0204: which part of the locking script each Sig and SigHashPreimage
     * param is checked against. {@code null} when the artifact predates the
     * field ({@code call} and {@code prepareCall} then infer it as before).
     */
    List<ScriptCodeParam> scriptCodeParams,
    /**
     * F-0204: for a method whose Sig params cover different parts, the Sig
     * params that one path checks together. {@code null} when absent.
     */
    List<ScriptCodePath> scriptCodePaths,
    /**
     * Lean 4 proof certificate attached by {@code runarVerify} / {@code --verify-lean}.
     */
    LeanCertificate leanCertificate
) {

    /** Lean 4 proof certificate attached to a compiled artifact. */
    public record LeanCertificate(
        String theorem,
        String deployment,
        String fold,
        Integer compilerAxioms,
        Boolean nativeDecideInTCB,
        String scriptSha256
    ) {
        static LeanCertificate fromMap(Map<String, Object> m) {
            String theorem = m.get("theorem") instanceof String s ? s : null;
            String deployment = m.get("deployment") instanceof String s ? s : null;
            String fold = m.get("fold") instanceof String s ? s : null;
            Integer compilerAxioms = m.get("compilerAxioms") instanceof Number n ? n.intValue() : null;
            Boolean nativeDecide = m.get("nativeDecideInTCB") instanceof Boolean b ? b : null;
            String scriptSha256 = m.get("scriptSha256") instanceof String s ? s : null;
            return new LeanCertificate(theorem, deployment, fold, compilerAxioms, nativeDecide, scriptSha256);
        }
    }

    /** One {@code pqPubKeyParams} entry: {@code index} is the param's position in abi.constructor.params. */
    public record PqPubKeyParam(int index, String name, String scheme, int length) {}

    /**
     * One {@code scriptCodeParams} entry: {@code separator} is the position in
     * {@link #codeSeparatorIndices()} of the last OP_CODESEPARATOR executed
     * before the check, -1 = none (the whole script), -2 = more than one part
     * (no single digest covers the param).
     */
    public record ScriptCodeParam(String method, String param, int separator) {}

    /** One {@code scriptCodePaths} entry; no {@code params}: which Sigs are checked together is not known. */
    public record ScriptCodePath(String method, List<String> params) {}

    /** Backwards-compatible constructor without {@code scriptCodeParams} (F-0204); defaults to absent. */
    public RunarArtifact(
        String version,
        String compilerVersion,
        String contractName,
        String parentClass,
        ABI abi,
        String scriptHex,
        String asm,
        String buildTimestamp,
        List<StateField> stateFields,
        List<ConstructorSlot> constructorSlots,
        List<CodeSepIndexSlot> codeSepIndexSlots,
        Integer codeSeparatorIndex,
        List<Integer> codeSeparatorIndices,
        Map<String, Object> anf,
        List<String> unsoundPrimitives,
        List<CodePartLenSlot> codePartLenSlots,
        List<PqPubKeyParam> pqPubKeyParams,
        LeanCertificate leanCertificate
    ) {
        this(
            version, compilerVersion, contractName, parentClass, abi, scriptHex, asm,
            buildTimestamp, stateFields, constructorSlots, codeSepIndexSlots,
            codeSeparatorIndex, codeSeparatorIndices, anf, unsoundPrimitives, codePartLenSlots,
            pqPubKeyParams, null, null, leanCertificate
        );
    }

    /** Backwards-compatible constructor without {@code leanCertificate}; defaults to absent. */
    public RunarArtifact(
        String version,
        String compilerVersion,
        String contractName,
        String parentClass,
        ABI abi,
        String scriptHex,
        String asm,
        String buildTimestamp,
        List<StateField> stateFields,
        List<ConstructorSlot> constructorSlots,
        List<CodeSepIndexSlot> codeSepIndexSlots,
        Integer codeSeparatorIndex,
        List<Integer> codeSeparatorIndices,
        Map<String, Object> anf,
        List<String> unsoundPrimitives,
        List<CodePartLenSlot> codePartLenSlots,
        List<PqPubKeyParam> pqPubKeyParams
    ) {
        this(
            version, compilerVersion, contractName, parentClass, abi, scriptHex, asm,
            buildTimestamp, stateFields, constructorSlots, codeSepIndexSlots,
            codeSeparatorIndex, codeSeparatorIndices, anf, unsoundPrimitives, codePartLenSlots,
            pqPubKeyParams, null
        );
    }

    /** Backwards-compatible constructor without {@code pqPubKeyParams} (PQ-F1); defaults to absent. */
    public RunarArtifact(
        String version,
        String compilerVersion,
        String contractName,
        String parentClass,
        ABI abi,
        String scriptHex,
        String asm,
        String buildTimestamp,
        List<StateField> stateFields,
        List<ConstructorSlot> constructorSlots,
        List<CodeSepIndexSlot> codeSepIndexSlots,
        Integer codeSeparatorIndex,
        List<Integer> codeSeparatorIndices,
        Map<String, Object> anf,
        List<String> unsoundPrimitives,
        List<CodePartLenSlot> codePartLenSlots
    ) {
        this(
            version, compilerVersion, contractName, parentClass, abi, scriptHex, asm,
            buildTimestamp, stateFields, constructorSlots, codeSepIndexSlots,
            codeSeparatorIndex, codeSeparatorIndices, anf, unsoundPrimitives, codePartLenSlots, null
        );
    }

    public RunarArtifact {
        pqPubKeyParams = pqPubKeyParams == null ? null : Collections.unmodifiableList(pqPubKeyParams);
        scriptCodeParams = scriptCodeParams == null ? null : Collections.unmodifiableList(scriptCodeParams);
        scriptCodePaths = scriptCodePaths == null ? null : Collections.unmodifiableList(scriptCodePaths);
        unsoundPrimitives = unsoundPrimitives == null
            ? List.of() : Collections.unmodifiableList(unsoundPrimitives);
        codePartLenSlots = codePartLenSlots == null
            ? List.of() : Collections.unmodifiableList(codePartLenSlots);
        stateFields = stateFields == null ? List.of() : Collections.unmodifiableList(stateFields);
        constructorSlots = constructorSlots == null ? List.of() : Collections.unmodifiableList(constructorSlots);
        codeSepIndexSlots = codeSepIndexSlots == null ? List.of() : Collections.unmodifiableList(codeSepIndexSlots);
        codeSeparatorIndices = codeSeparatorIndices == null ? List.of() : Collections.unmodifiableList(codeSeparatorIndices);
    }

    /**
     * Backwards-compatible constructor without {@code codePartLenSlots}
     * (N-051); defaults to empty, which is what an artifact whose every pin is
     * exact carries anyway.
     */
    public RunarArtifact(
        String version,
        String compilerVersion,
        String contractName,
        String parentClass,
        ABI abi,
        String scriptHex,
        String asm,
        String buildTimestamp,
        List<StateField> stateFields,
        List<ConstructorSlot> constructorSlots,
        List<CodeSepIndexSlot> codeSepIndexSlots,
        Integer codeSeparatorIndex,
        List<Integer> codeSeparatorIndices,
        Map<String, Object> anf,
        List<String> unsoundPrimitives
    ) {
        this(
            version, compilerVersion, contractName, parentClass, abi, scriptHex, asm,
            buildTimestamp, stateFields, constructorSlots, codeSepIndexSlots,
            codeSeparatorIndex, codeSeparatorIndices, anf, unsoundPrimitives, null
        );
    }

    /**
     * Backwards-compatible constructor without {@code parentClass} / {@code anf}
     * (both default to {@code null}). Pre-parentClass callers keep compiling.
     */
    public RunarArtifact(
        String version,
        String compilerVersion,
        String contractName,
        ABI abi,
        String scriptHex,
        String asm,
        String buildTimestamp,
        List<StateField> stateFields,
        List<ConstructorSlot> constructorSlots,
        List<CodeSepIndexSlot> codeSepIndexSlots,
        Integer codeSeparatorIndex,
        List<Integer> codeSeparatorIndices
    ) {
        this(
            version, compilerVersion, contractName, null, abi, scriptHex, asm, buildTimestamp,
            stateFields, constructorSlots, codeSepIndexSlots,
            codeSeparatorIndex, codeSeparatorIndices, null, null
        );
    }

    /** Backwards-compatible constructor without {@code parentClass} but with {@code anf}. */
    public RunarArtifact(
        String version,
        String compilerVersion,
        String contractName,
        ABI abi,
        String scriptHex,
        String asm,
        String buildTimestamp,
        List<StateField> stateFields,
        List<ConstructorSlot> constructorSlots,
        List<CodeSepIndexSlot> codeSepIndexSlots,
        Integer codeSeparatorIndex,
        List<Integer> codeSeparatorIndices,
        Map<String, Object> anf
    ) {
        this(
            version, compilerVersion, contractName, null, abi, scriptHex, asm, buildTimestamp,
            stateFields, constructorSlots, codeSepIndexSlots,
            codeSeparatorIndex, codeSeparatorIndices, anf, null
        );
    }

    /**
     * Backwards-compatible constructor without {@code unsoundPrimitives}
     * (R-062). Every pre-marker caller keeps compiling; the marker defaults to
     * empty, which is what an ordinary artifact carries anyway.
     */
    public RunarArtifact(
        String version,
        String compilerVersion,
        String contractName,
        String parentClass,
        ABI abi,
        String scriptHex,
        String asm,
        String buildTimestamp,
        List<StateField> stateFields,
        List<ConstructorSlot> constructorSlots,
        List<CodeSepIndexSlot> codeSepIndexSlots,
        Integer codeSeparatorIndex,
        List<Integer> codeSeparatorIndices,
        Map<String, Object> anf
    ) {
        this(
            version, compilerVersion, contractName, parentClass, abi, scriptHex, asm,
            buildTimestamp, stateFields, constructorSlots, codeSepIndexSlots,
            codeSeparatorIndex, codeSeparatorIndices, anf, null
        );
    }

    public boolean isStateful() {
        return stateFields != null && !stateFields.isEmpty();
    }

    /**
     * True when the contract extends {@code StatefulSmartContract} (from
     * {@code parentClass}), independent of whether it has mutable state fields.
     * Gates the issue-#42/#44 terminal sighash subscript trim. Falls back to
     * {@link #isStateful()} for older artifacts that omit {@code parentClass}.
     */
    public boolean parentStateful() {
        if (parentClass == null || parentClass.isEmpty()) {
            return isStateful();
        }
        return "StatefulSmartContract".equals(parentClass);
    }

    // ------------------------------------------------------------------
    // JSON loading
    // ------------------------------------------------------------------

    /**
     * Parses a {@code RunarArtifact} from the JSON produced by any of
     * the six compilers. Accepts either a bare artifact object or a
     * wrapper that has an {@code "artifact"} field (as produced by
     * {@code compiler-ts} test fixtures).
     */
    public static RunarArtifact fromJson(String json) {
        Object tree = Json.parse(json);
        Map<String, Object> root = Json.asObject(tree);
        if (root.containsKey("artifact") && root.get("artifact") instanceof Map) {
            root = Json.asObject(root.get("artifact"));
        }
        return fromMap(root);
    }

    private static RunarArtifact fromMap(Map<String, Object> m) {
        String version = Json.asString(m.get("version"));
        String compilerVersion = Json.asString(m.get("compilerVersion"));
        String contractName = Json.asString(m.get("contractName"));
        // parentClass is optional; absent on older artifacts. Gates the
        // issue-#42/#44 terminal sighash subscript trim (see parentStateful()).
        String parentClass = m.containsKey("parentClass") ? Json.asString(m.get("parentClass")) : null;
        ABI abi = ABI.fromMap(Json.asObject(m.get("abi")));
        String scriptHex = Json.asString(m.get("script"));
        String asm = Json.asString(m.get("asm"));
        String buildTimestamp = Json.asString(m.get("buildTimestamp"));

        List<StateField> stateFields = new ArrayList<>();
        if (m.get("stateFields") instanceof List<?> sfl) {
            for (Object o : sfl) stateFields.add(StateField.fromMap(Json.asObject(o)));
        }
        List<ConstructorSlot> cs = new ArrayList<>();
        if (m.get("constructorSlots") instanceof List<?> csl) {
            for (Object o : csl) cs.add(ConstructorSlot.fromMap(Json.asObject(o)));
        }
        List<CodeSepIndexSlot> cssi = new ArrayList<>();
        if (m.get("codeSepIndexSlots") instanceof List<?> csil) {
            for (Object o : csil) cssi.add(CodeSepIndexSlot.fromMap(Json.asObject(o)));
        }
        // N-051: deploy-time code-part length fields. Absent when every pin is exact.
        List<CodePartLenSlot> cpls = new ArrayList<>();
        if (m.get("codePartLenSlots") instanceof List<?> cpll) {
            for (Object o : cpll) cpls.add(CodePartLenSlot.fromMap(Json.asObject(o)));
        }
        Integer codeSep = null;
        if (m.containsKey("codeSeparatorIndex") && m.get("codeSeparatorIndex") != null) {
            codeSep = Json.asInt(m.get("codeSeparatorIndex"));
        }
        List<Integer> codeSepIndices = new ArrayList<>();
        if (m.get("codeSeparatorIndices") instanceof List<?> cil) {
            for (Object o : cil) codeSepIndices.add(Json.asInt(o));
        }

        Map<String, Object> anfMap = null;
        if (m.get("anf") instanceof Map<?, ?> rawAnf) {
            anfMap = Json.asObject(rawAnf);
        }

        // R-062: the unsound-primitive marker. Absent on every ordinary artifact.
        List<String> unsound = new ArrayList<>();
        if (m.get("unsoundPrimitives") instanceof List<?> upl) {
            for (Object o : upl) unsound.add(Json.asString(o));
        }

        // PQ-F1: post-quantum public-key constructor params. Absent when none.
        List<PqPubKeyParam> pq = null;
        if (m.get("pqPubKeyParams") instanceof List<?> pql) {
            pq = new ArrayList<>();
            for (Object o : pql) {
                Map<String, Object> e = Json.asObject(o);
                pq.add(new PqPubKeyParam(Json.asInt(e.get("index")), Json.asString(e.get("name")),
                    Json.asString(e.get("scheme")), Json.asInt(e.get("length"))));
            }
        }

        // F-0204: the script part each Sig / SigHashPreimage param covers.
        List<ScriptCodeParam> scriptCode = null;
        if (m.get("scriptCodeParams") instanceof List<?> scl) {
            scriptCode = new ArrayList<>();
            for (Object o : scl) {
                Map<String, Object> e = Json.asObject(o);
                scriptCode.add(new ScriptCodeParam(Json.asString(e.get("method")), Json.asString(e.get("param")),
                    Json.asInt(e.get("separator"))));
            }
        }

        // F-0204: which Sig params one path checks together.
        List<ScriptCodePath> scriptCodePaths = null;
        if (m.get("scriptCodePaths") instanceof List<?> spl) {
            scriptCodePaths = new ArrayList<>();
            for (Object o : spl) {
                Map<String, Object> e = Json.asObject(o);
                List<String> params = new ArrayList<>();
                if (e.get("params") instanceof List<?> names) for (Object n : names) params.add(Json.asString(n));
                scriptCodePaths.add(new ScriptCodePath(Json.asString(e.get("method")), params));
            }
        }

        LeanCertificate leanCert = null;
        if (m.get("leanCertificate") instanceof Map<?, ?> rawCert) {
            leanCert = LeanCertificate.fromMap(Json.asObject(rawCert));
        }

        return new RunarArtifact(
            version,
            compilerVersion,
            contractName,
            parentClass,
            abi,
            scriptHex,
            asm,
            buildTimestamp,
            stateFields,
            cs,
            cssi,
            codeSep,
            codeSepIndices,
            anfMap,
            unsound,
            cpls,
            pq,
            scriptCode,
            scriptCodePaths,
            leanCert
        );
    }

    // ------------------------------------------------------------------
    // Nested types
    // ------------------------------------------------------------------

    public record ABI(ABIConstructor constructor, List<ABIMethod> methods) {
        public ABI {
            methods = methods == null ? List.of() : Collections.unmodifiableList(methods);
        }
        static ABI fromMap(Map<String, Object> m) {
            ABIConstructor ctor = ABIConstructor.fromMap(Json.asObject(m.get("constructor")));
            List<ABIMethod> methods = new ArrayList<>();
            if (m.get("methods") instanceof List<?> ml) {
                for (Object o : ml) methods.add(ABIMethod.fromMap(Json.asObject(o)));
            }
            return new ABI(ctor, methods);
        }
    }

    public record ABIConstructor(List<ABIParam> params) {
        public ABIConstructor {
            params = params == null ? List.of() : Collections.unmodifiableList(params);
        }
        static ABIConstructor fromMap(Map<String, Object> m) {
            List<ABIParam> ps = new ArrayList<>();
            if (m.get("params") instanceof List<?> pl) {
                for (Object o : pl) ps.add(ABIParam.fromMap(Json.asObject(o)));
            }
            return new ABIConstructor(ps);
        }
    }

    /**
     * @param bindingVariant {@code "all"} when the method verifies its preimage with the
     *     {@code @bindingVariant all} construction, whose spends need nVersion 2 (F-0901); null otherwise
     */
    public record ABIMethod(String name, List<ABIParam> params, boolean isPublic, Boolean isTerminal,
                            Boolean usesCodePart, Integer sigHashType, String bindingVariant) {
        public ABIMethod {
            params = params == null ? List.of() : Collections.unmodifiableList(params);
        }

        /**
         * Whether a stateful method builds a state continuation. A
         * {@code _changePKH} param implies one; N-038: a SIGHASH_SINGLE method
         * continues the contract WITHOUT change params (BIP-143 SINGLE does not
         * commit the change output), so for it the ABI's {@code isTerminal}
         * decides.
         */
        public boolean hasContinuation() {
            for (ABIParam p : params) if ("_changePKH".equals(p.name())) return true;
            int st = sigHashType == null ? 0x41 : sigHashType;
            return (st & 0x1f) == 0x03 && !Boolean.TRUE.equals(isTerminal);
        }

        /** Backwards-compatible constructor: default sighash (ALL|FORKID, 0x41). */
        public ABIMethod(String name, List<ABIParam> params, boolean isPublic, Boolean isTerminal,
                         Boolean usesCodePart) {
            this(name, params, isPublic, isTerminal, usesCodePart, null, null);
        }

        /** Backwards-compatible constructor: the default binding variant. */
        public ABIMethod(String name, List<ABIParam> params, boolean isPublic, Boolean isTerminal,
                         Boolean usesCodePart, Integer sigHashType) {
            this(name, params, isPublic, isTerminal, usesCodePart, sigHashType, null);
        }

        /**
         * The nVersion a call to this method needs. {@code bindingVariant} "all"
         * derives a signature that nodes accept only above version 1 (F-0901);
         * every other spend stays at version 1.
         */
        int callTxVersion() {
            return "all".equals(bindingVariant) ? 2 : 1;
        }

        static ABIMethod fromMap(Map<String, Object> m) {
            String name = Json.asString(m.get("name"));
            List<ABIParam> ps = new ArrayList<>();
            if (m.get("params") instanceof List<?> pl) {
                for (Object o : pl) ps.add(ABIParam.fromMap(Json.asObject(o)));
            }
            boolean isPublic = m.containsKey("isPublic") && Json.asBool(m.get("isPublic"));
            Boolean isTerminal = null;
            if (m.containsKey("isTerminal") && m.get("isTerminal") != null) {
                isTerminal = Json.asBool(m.get("isTerminal"));
            }
            // Issue #100: authoritative flag for whether the unlocking script
            // is prefixed with _codePart (true for continuation builders AND
            // terminal var-length-state readers). Older artifacts omit it; the
            // SDK then falls back to the legacy rule (codePart iff change).
            Boolean usesCodePart = null;
            if (m.containsKey("usesCodePart") && m.get("usesCodePart") != null) {
                usesCodePart = Json.asBool(m.get("usesCodePart"));
            }
            // Issue #123: the BIP-143 sighash type this method's preimage/covenant
            // is built under (from a @sighash directive), e.g. 0x43 for
            // SINGLE|FORKID. Absent = default ALL|FORKID (0x41); the SDK falls
            // back to 0x41 so existing artifacts are unchanged.
            Integer sigHashType = null;
            if (m.containsKey("sigHashType") && m.get("sigHashType") != null) {
                sigHashType = Json.asInt(m.get("sigHashType"));
            }
            String bindingVariant = m.get("bindingVariant") instanceof String s ? s : null;
            return new ABIMethod(name, ps, isPublic, isTerminal, usesCodePart, sigHashType, bindingVariant);
        }
    }

    public record ABIParam(String name, String type, FixedArrayMeta fixedArray) {
        static ABIParam fromMap(Map<String, Object> m) {
            FixedArrayMeta fa = null;
            if (m.get("fixedArray") instanceof Map) {
                fa = FixedArrayMeta.fromMap(Json.asObject(m.get("fixedArray")));
            }
            return new ABIParam(Json.asString(m.get("name")), Json.asString(m.get("type")), fa);
        }
    }

    public record FixedArrayMeta(String elementType, int length, List<String> syntheticNames) {
        public FixedArrayMeta {
            syntheticNames = syntheticNames == null ? List.of() : Collections.unmodifiableList(syntheticNames);
        }
        static FixedArrayMeta fromMap(Map<String, Object> m) {
            String et = Json.asString(m.get("elementType"));
            int len = Json.asInt(m.get("length"));
            List<String> names = new ArrayList<>();
            if (m.get("syntheticNames") instanceof List<?> nl) {
                for (Object o : nl) names.add(Json.asString(o));
            }
            return new FixedArrayMeta(et, len, names);
        }
    }

    /**
     * A mutable state field. {@code index} is the declaration position among
     * ALL (expanded) properties, initialized ones included: it orders fields
     * and is NOT a constructor-argument position. {@code ctorParamIndex}
     * (F-0182, nullable) is the position in {@code abi.constructor.params} of
     * the argument that seeds the field at deploy; the compiler emits it
     * exactly when {@code initialValue} is absent.
     */
    public record StateField(String name, String type, int index, Integer ctorParamIndex,
                             Object initialValue, FixedArrayMeta fixedArray) {
        /** A field with no {@code ctorParamIndex} (pre-F-0182 shape). */
        public StateField(String name, String type, int index, Object initialValue, FixedArrayMeta fixedArray) {
            this(name, type, index, null, initialValue, fixedArray);
        }

        static StateField fromMap(Map<String, Object> m) {
            FixedArrayMeta fa = null;
            if (m.get("fixedArray") instanceof Map) {
                fa = FixedArrayMeta.fromMap(Json.asObject(m.get("fixedArray")));
            }
            String name = Json.asString(m.get("name"));
            return new StateField(
                name,
                Json.asString(m.get("type")),
                Json.asInt(m.get("index")),
                ctorParamIndexOf(name, m),
                m.get("initialValue"),
                fa
            );
        }

        /**
         * F-0182: {@code ctorParamIndex} must be a JSON integer that fits an
         * int. A fraction ({@code 1.5}, {@code 1.0}), a string ({@code "0"})
         * or any other value is refused here, never coerced: it names the
         * constructor argument that seeds on-chain state. Range is checked
         * at seeding, where the argument count is known.
         */
        private static Integer ctorParamIndexOf(String name, Map<String, Object> m) {
            if (!m.containsKey("ctorParamIndex")) return null;
            Object v = m.get("ctorParamIndex");
            long n;
            if (v instanceof Long l) {
                n = l;
            } else if (v instanceof Integer i) {
                n = i;
            } else {
                throw new IllegalArgumentException(
                    "RunarArtifact: state field '" + name + "' has ctorParamIndex " + v
                        + ", which is not a JSON integer");
            }
            if (n < Integer.MIN_VALUE || n > Integer.MAX_VALUE) {
                throw new IllegalArgumentException(
                    "RunarArtifact: state field '" + name + "' has ctorParamIndex " + v
                        + ", which is out of int range");
            }
            return (int) n;
        }
    }

    /**
     * {@code fixedValueByteLength}, when non-null, is the exact number of bytes
     * every deployment pushes at this slot ({@code matchesArtifact} checks it).
     */
    public record ConstructorSlot(int paramIndex, int byteOffset, Integer fixedValueByteLength) {
        public ConstructorSlot(int paramIndex, int byteOffset) {
            this(paramIndex, byteOffset, null);
        }

        static ConstructorSlot fromMap(Map<String, Object> m) {
            Object fixed = m.get("fixedValueByteLength");
            return new ConstructorSlot(Json.asInt(m.get("paramIndex")), Json.asInt(m.get("byteOffset")),
                fixed == null ? null : Json.asInt(fixed));
        }
    }

    public record CodeSepIndexSlot(int byteOffset, int codeSepIndex) {
        static CodeSepIndexSlot fromMap(Map<String, Object> m) {
            return new CodeSepIndexSlot(Json.asInt(m.get("byteOffset")), Json.asInt(m.get("codeSepIndex")));
        }
    }

    /**
     * N-051 — byte offset, in the TEMPLATE script, of the first of the 4
     * little-endian length bytes of a {@code verify_code_part_len} pin (the
     * byte after its {@code 04} push opcode).
     */
    public record CodePartLenSlot(int byteOffset) {
        static CodePartLenSlot fromMap(Map<String, Object> m) {
            return new CodePartLenSlot(Json.asInt(m.get("byteOffset")));
        }
    }
}
