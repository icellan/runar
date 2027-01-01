package runar.lang.sdk;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import runar.lang.sdk.RunarArtifact.StateField;

/**
 * Wraps a compiled {@link RunarArtifact} plus a set of constructor
 * arguments, tracks contract state and the currently-owned UTXO, and
 * exposes deploy / call / state-read helpers. Parity target:
 * {@code packages/runar-go/sdk_contract.go}.
 *
 * <p>M8 scope delivers the core deploy + stateless-call flow. Stateful
 * multi-output continuations and OP_PUSHTX sighash injection ship in M9.
 */
public final class RunarContract {

    /**
     * D25: the sighash type of every user {@code Sig} argument the SDK signs or
     * publishes a digest for (TS {@code userSigDigest}): ALL|FORKID, the byte
     * every signer appends. When a method's covenant preimage is built under
     * another mode (SIGHASH_SINGLE is the default for a contract whose
     * continuation methods are all mutate-only) the user digest is still the
     * ALL|FORKID one over the same tx, subscript and code separator, so a user
     * signature keeps committing to every input and output. The covenant's own
     * preimage stays under the method's mode.
     */
    private static final int USER_SIG_HASH = RawTx.SIGHASH_ALL_FORKID;

    /**
     * Producer-side marker (issue #106) for the deliberately-empty branch of an
     * OR-CHECKSIG method — {@code checkSig(sigA, pkA) || checkSig(sigB, pkB)},
     * where {@code ||} lowers to the non-lazy {@code OP_BOOLOR} so BOTH
     * {@code OP_CHECKSIG}s run. Only the matching branch supplies a real
     * signature; the failing branch MUST push an empty signature (OP_0) or
     * BIP146 NULLFAIL rejects the whole spend.
     *
     * <p>Pass {@code EMPTY_SIG} as the call arg for the non-matching {@code Sig}
     * slot: the SDK pushes OP_0 for it and never signs it — distinct from
     * {@code null} (auto-sign) and an explicit hex-bytes value. Coexists with
     * {@code null} at the same call: {@code call("execute", List.of(NULL,
     * EMPTY_SIG))} signs only slot 0. ({@code null} entries must be added to the
     * arg list explicitly, e.g. via a mutable list.)
     */
    public static final Object EMPTY_SIG = new Object();

    /** Type guard: is this call arg the {@link #EMPTY_SIG} marker (issue #106)? */
    public static boolean isEmptySig(Object value) {
        return value == EMPTY_SIG;
    }

    private final RunarArtifact artifact;
    private final List<Object> constructorArgs;
    private final Map<String, Object> state;
    private UTXO currentUtxo;
    private Inscription inscription;
    /**
     * Witness values for intent-covenant intrinsic auto-injected params.
     * {@code _prevOutScript_<i>} values are stored per-input-index in
     * {@code prevOutScripts}; {@code _serialisedOutputs} is stored in
     * {@code serialisedOutputs}. Both are lowercase hex strings (normalized
     * in the setters). Read by the call-builder when assembling the
     * unlocking script for methods that use {@code extractPrevOutputScript}
     * / {@code requireOutputP2PKH}.
     */
    private final Map<Integer, String> prevOutScripts = new HashMap<>();
    private String serialisedOutputs;

    public RunarContract(RunarArtifact artifact, List<Object> constructorArgs) {
        this.artifact = artifact;
        int expected = artifact.abi().constructor().params().size();
        if (constructorArgs.size() != expected) {
            throw new IllegalArgumentException(
                "RunarContract: expected " + expected + " constructor args for "
                    + artifact.contractName() + ", got " + constructorArgs.size()
            );
        }
        constructorArgs = checkByteStringCtorArgs(artifact, constructorArgs);
        // F-0162: numeric / boolean params take native values; null is refused for every type.
        for (int i = 0; i < constructorArgs.size(); i++) {
            RunarArtifact.ABIParam p = artifact.abi().constructor().params().get(i);
            String problem = typedArgProblem(p.type(), constructorArgs.get(i), true);
            if (problem != null) {
                throw new InvalidConstructorArgException(
                    "RunarContract: constructor arg '" + p.name() + "' (" + p.type() + ") of "
                        + artifact.contractName() + " " + problem);
            }
        }
        checkPqPubkeyCtorArgs(artifact, constructorArgs);
        this.constructorArgs = List.copyOf(constructorArgs);
        this.state = new HashMap<>();
        // F-0182: a field with initialValue takes its compile-time default; any
        // other field is seeded from constructorArgs[ctorParamIndex], the
        // compiler-declared argument position. Neither index (a declaration
        // position that counts initialized properties) nor a name match (the
        // constructor parameter may be named differently, or cross another
        // property) identifies the argument, so a field carrying neither is
        // refused rather than guessed. The restore path (fromUtxo / fromTxId)
        // uses the private constructor below and never reaches this seeding:
        // it replaces the whole state with what it decodes from the chain.
        if (artifact.isStateful()) {
            for (StateField f : artifact.stateFields()) {
                // "Both" is checked before the FixedArray branch so the rule
                // is the same for every field shape (and in every tier).
                if (f.initialValue() != null && f.ctorParamIndex() != null) {
                    throw new InvalidConstructorArgException(
                        "RunarContract: state field '" + f.name() + "' of " + artifact.contractName()
                            + " carries both initialValue and ctorParamIndex; the artifact is malformed");
                }
                if (f.fixedArray() != null) {
                    if (f.initialValue() == null) {
                        // A constructor parameter can never be a FixedArray,
                        // so no constructor argument can seed one.
                        throw new InvalidConstructorArgException(
                            "RunarContract: FixedArray state field '" + f.name() + "' of "
                                + artifact.contractName() + " has no array initialValue; a constructor "
                                + "parameter cannot be a FixedArray, so no constructor argument can seed it");
                    }
                    state.put(f.name(), f.initialValue());
                    continue;
                }
                int argIdx = stateFieldSeedIndex(artifact, f, constructorArgs.size());
                state.put(f.name(), argIdx < 0 ? f.initialValue() : constructorArgs.get(argIdx));
            }
        }
    }

    /**
     * F-0182: where a scalar state field's deploy-time value comes from: -1
     * for its initialValue, otherwise its ctorParamIndex constructor argument.
     * A field carrying both, neither, or an index that is not an argument
     * position is malformed and refused.
     */
    private static int stateFieldSeedIndex(RunarArtifact artifact, StateField f, int argCount) {
        String prefix = "RunarContract: state field '" + f.name() + "' of " + artifact.contractName() + " ";
        boolean hasInit = f.initialValue() != null;
        Integer cpi = f.ctorParamIndex();
        if (hasInit && cpi != null) {
            throw new InvalidConstructorArgException(
                prefix + "carries both initialValue and ctorParamIndex; the artifact is malformed");
        }
        if (hasInit) return -1;
        if (cpi == null) {
            throw new InvalidConstructorArgException(
                prefix + "has neither initialValue nor ctorParamIndex, so the constructor argument that seeds it "
                    + "is unknown (artifact predates ctorParamIndex: recompile the contract)");
        }
        if (cpi < 0 || cpi >= argCount) {
            throw new InvalidConstructorArgException(
                prefix + "has ctorParamIndex " + cpi + ", which is not a constructor argument position (0.."
                    + (argCount - 1) + ")");
        }
        return cpi;
    }

    /**
     * Constructor param types whose arg is spliced into the locking script as
     * a push of hex-decoded bytes.
     */
    private static final java.util.Set<String> BYTE_STRING_CTOR_TYPES = java.util.Set.of(
        "ByteString", "PubKey", "Sig", "Addr", "Ripemd160", "Sha256",
        "Point", "P256Point", "P384Point", "SigHashPreimage");

    /**
     * N-329 / N-330: a ByteString-family constructor arg must be an
     * even-length hex {@link String} or raw {@code byte[]}. {@code
     * encodeConstructorArg} treats every String as hex, so raw text (e.g. 20
     * raw Addr bytes) was emitted as a push header followed by non-hex text,
     * and its {@code String.valueOf} fallback turned a {@code byte[]} into
     * {@code "[B@..."}: corrupt locking scripts with no error. A {@code
     * byte[]} is converted to its hex string (so the script and any state
     * built from the arg agree); every other kind, including null, is
     * refused. Returns the (possibly rewritten) args; the input is not
     * mutated. Same diagnostic in the TS/Go/Python/Ruby/Java/Rust tiers; Zig
     * returns an error tag.
     */
    private static List<Object> checkByteStringCtorArgs(RunarArtifact artifact, List<Object> args) {
        List<RunarArtifact.ABIParam> params = artifact.abi().constructor().params();
        List<Object> out = new java.util.ArrayList<>(args);
        for (int i = 0; i < params.size() && i < args.size(); i++) {
            RunarArtifact.ABIParam param = params.get(i);
            String leaf = param.type().trim();
            boolean fixedArray = leaf.startsWith("FixedArray<");
            while (leaf.startsWith("FixedArray<") && leaf.endsWith(">")) {
                String inner = leaf.substring("FixedArray<".length(), leaf.length() - 1);
                int comma = inner.lastIndexOf(',');
                if (comma < 0) break;
                leaf = inner.substring(0, comma).trim();
            }
            if (!BYTE_STRING_CTOR_TYPES.contains(leaf)) continue;
            Object norm = normalizeByteStringArg(args.get(i), fixedArray);
            if (norm == REFUSED) {
                throw new InvalidConstructorArgException(
                    "RunarContract: constructor arg '" + param.name() + "' (" + param.type()
                        + ") of " + artifact.contractName() + " must be an even-length hex string");
            }
            // N-073: a fixed-width type must have its declared width (N-045).
            checkCtorArgWidth(norm, leaf, "RunarContract: constructor arg '" + param.name() + "'");
            out.set(i, norm);
        }
        return out;
    }

    /** F-0162: param types whose arg is encoded as a Script number / as OP_0 or OP_1. */
    private static final java.util.Set<String> NUMERIC_ARG_TYPES =
        java.util.Set.of("bigint", "int", "RabinSig", "RabinPubKey");
    private static final java.util.Set<String> BOOLEAN_ARG_TYPES = java.util.Set.of("boolean", "bool");

    /**
     * F-0162: checks a constructor / method arg against its numeric or
     * boolean ABI type. {@link ContractScript#encodeConstructorArg} dispatches
     * on the value: a String is hex push data, except a decimal String for an
     * {@code int}/{@code bigint} slot, so "800001" meant 800001 for a bigint
     * but the bytes 80 00 01 for a RabinPubKey modulus, and null became the
     * text "null". A numeric param takes a Long / Integer / Short / Byte /
     * BigInteger, a boolean param a Boolean (bool/int cross-typing is
     * byte-identical and left alone); String, null, Double, byte[] and
     * everything else is refused, never parsed. With {@code refuseNullAll},
     * null is refused for every type (callers that auto-resolve null slots
     * run this after resolving them). FixedArray leaves are checked one by
     * one. Returns the problem, or null. Same rule in all seven SDKs.
     */
    static String typedArgProblem(String type, Object value, boolean refuseNullAll) {
        String leaf = type.trim();
        boolean fixedArray = leaf.startsWith("FixedArray<");
        while (leaf.startsWith("FixedArray<") && leaf.endsWith(">")) {
            String inner = leaf.substring("FixedArray<".length(), leaf.length() - 1);
            int comma = inner.lastIndexOf(',');
            if (comma < 0) break;
            leaf = inner.substring(0, comma).trim();
        }
        return typedLeafProblem(leaf, fixedArray, value, refuseNullAll);
    }

    private static String typedLeafProblem(String leaf, boolean fixedArray, Object v, boolean refuseNullAll) {
        if (fixedArray && v instanceof List<?> list) {
            for (Object x : list) {
                String p = typedLeafProblem(leaf, true, x, refuseNullAll);
                if (p != null) return p;
            }
            return null;
        }
        boolean nativeValue = v instanceof java.math.BigInteger || v instanceof Long || v instanceof Integer
            || v instanceof Short || v instanceof Byte || v instanceof Boolean;
        if (NUMERIC_ARG_TYPES.contains(leaf)) {
            return nativeValue ? null
                : "must be an integer (Long, Integer or BigInteger), not a string or other value";
        }
        if (BOOLEAN_ARG_TYPES.contains(leaf)) {
            return nativeValue ? null : "must be a boolean, not a string or other value";
        }
        return refuseNullAll && v == null ? "must not be null" : null;
    }

    /** D12 PQ-F1: pk bytes each post-quantum verifier splits its pk operand at. */
    private static final Map<String, Integer> PQ_PUBKEY_BYTES = Map.of(
        "verifyWOTS", 64,
        "verifyWOTSPlus", 104,
        "verifySLHDSA_SHA2_128s", 32, "verifySLHDSA_SHA2_128f", 32,
        "verifySLHDSA_SHA2_192s", 48, "verifySLHDSA_SHA2_192f", 48,
        "verifySLHDSA_SHA2_256s", 64, "verifySLHDSA_SHA2_256f", 64
    );

    /**
     * PQ-F1: refuse a constructor arg that feeds a WOTS+ / SLH-DSA verifier's
     * public key directly when it has the wrong length. The compiled verifier
     * splits the key at fixed offsets, so the deployed output would refuse the
     * owner's valid signature forever. The params come from the artifact's
     * {@code pqPubKeyParams} (stateless artifacts included); an artifact that
     * predates the field falls back to the same walk over its ANF (stateful
     * only). A hash-committed key cannot be checked. Same message in all seven
     * SDKs.
     */
    private static void checkPqPubkeyCtorArgs(RunarArtifact artifact, List<Object> args) {
        List<RunarArtifact.PqPubKeyParam> params = artifact.pqPubKeyParams();
        if (params == null) {
            if (artifact.anf() == null) return;
            List<String> names = new java.util.ArrayList<>();
            for (RunarArtifact.ABIParam p : artifact.abi().constructor().params()) names.add(p.name());
            params = pqPubKeyParamsFromAnf(artifact.anf(), names);
        }
        for (RunarArtifact.PqPubKeyParam p : params) {
            if (p.index() < 0 || p.index() >= args.size()) continue;
            if (!(args.get(p.index()) instanceof String hex) || hex.length() % 2 != 0) continue;
            int got = hex.length() / 2;
            if (got != p.length()) {
                throw new InvalidConstructorArgException(
                    "RunarContract: constructor arg '" + p.name() + "' is the " + p.scheme()
                        + " public key and must be exactly " + p.length() + " bytes, got " + got
                        + ". A locking script built from it would refuse every valid signature, so the output"
                        + " could never be spent (PQ-F1)");
            }
        }
    }

    /**
     * {@code pqPubKeyParams} derived from an artifact's ANF exactly as the
     * compilers do ({@code packages/runar-ir-schema/src/pq-pubkey.ts}): every
     * method, nested if / loop bodies, {@code @ref:} aliases, pk = the verifier
     * call's third arg, kept to constructor params, deduplicated, sorted by
     * (index, scheme).
     */
    static List<RunarArtifact.PqPubKeyParam> pqPubKeyParamsFromAnf(Map<String, Object> anf, List<String> ctorNames) {
        List<RunarArtifact.PqPubKeyParam> out = new java.util.ArrayList<>();
        if (anf.get("methods") instanceof List<?> methods) {
            for (Object m : methods) {
                if (m instanceof Map<?, ?> mm && mm.get("body") instanceof List<?> body) {
                    collectPqPubkeyParams(body, new HashMap<>(), ctorNames, out);
                }
            }
        }
        out.sort(java.util.Comparator.comparingInt(RunarArtifact.PqPubKeyParam::index)
            .thenComparing(RunarArtifact.PqPubKeyParam::scheme));
        return out;
    }

    private static void collectPqPubkeyParams(List<?> bindings, Map<String, String> propOf,
                                              List<String> ctorNames, List<RunarArtifact.PqPubKeyParam> out) {
        for (Object o : bindings) {
            if (!(o instanceof Map<?, ?> b) || !(b.get("value") instanceof Map<?, ?> v)) continue;
            String name = String.valueOf(b.get("name"));
            Object kind = v.get("kind");
            if ("load_prop".equals(kind) && v.get("name") instanceof String pn) {
                propOf.put(name, pn);
            } else if ("load_const".equals(kind) && v.get("value") instanceof String c
                && c.startsWith("@ref:") && propOf.containsKey(c.substring(5))) {
                propOf.put(name, propOf.get(c.substring(5)));
            } else if ("call".equals(kind) && v.get("func") instanceof String func
                && PQ_PUBKEY_BYTES.containsKey(func) && v.get("args") instanceof List<?> a && a.size() > 2) {
                String prop = propOf.get(String.valueOf(a.get(2)));
                int index = prop == null ? -1 : ctorNames.indexOf(prop);
                boolean dup = false;
                for (RunarArtifact.PqPubKeyParam e : out) {
                    if (e.name().equals(prop) && e.scheme().equals(func)) dup = true;
                }
                if (index >= 0 && !dup) {
                    out.add(new RunarArtifact.PqPubKeyParam(index, prop, func, PQ_PUBKEY_BYTES.get(func)));
                }
            }
            for (String nested : new String[] {"then", "else", "body"}) {
                if (v.get(nested) instanceof List<?> l) collectPqPubkeyParams(l, propOf, ctorNames, out);
            }
        }
    }

    private static void checkCtorArgWidth(Object norm, String leafType, String what) {
        if (norm instanceof List<?> l) {
            for (Object o : l) checkCtorArgWidth(o, leafType, what);
            return;
        }
        try {
            StateSerializer.checkFixedWidthValue(norm, leafType, what);
        } catch (IllegalArgumentException e) {
            throw new InvalidConstructorArgException(e.getMessage());
        }
    }

    private static final Object REFUSED = new Object();

    /** Hex string for an acceptable leaf, a rebuilt list for a FixedArray, else {@link #REFUSED}. */
    private static Object normalizeByteStringArg(Object v, boolean fixedArray) {
        if (v instanceof String s) return ScriptUtils.isHexBytes(s) ? s : REFUSED;
        if (v instanceof byte[] b) return ScriptUtils.bytesToHex(b);
        if (fixedArray && v instanceof List<?> l) {
            List<Object> rebuilt = new java.util.ArrayList<>(l.size());
            for (Object o : l) {
                Object n = normalizeByteStringArg(o, true);
                if (n == REFUSED) return REFUSED;
                rebuilt.add(n);
            }
            return rebuilt;
        }
        return REFUSED;
    }

    /**
     * Internal constructor used by {@link #fromUtxo} / {@link #fromTxId}
     * to re-attach to an existing on-chain UTXO.
     *
     * <p>Issue #119: the constructor args are recovered from the deployed
     * locking script via {@link ContractScript#extractConstructorArgs} rather
     * than left empty. Restored stateful spends feed readonly ctor params into
     * the ANF interpreter's state-continuation formula, so a placeholder
     * (empty / zero) arg list computed the wrong new state and left the spend
     * unspendable. Params without a constructor slot (mutable state fields)
     * fall back to 0 and are overwritten by {@link StateSerializer} below.
     */
    private RunarContract(RunarArtifact artifact, UTXO utxo) {
        this.artifact = artifact;
        this.constructorArgs = List.copyOf(
            ContractScript.extractConstructorArgs(artifact, utxo.scriptHex()));
        this.state = new HashMap<>();
        this.currentUtxo = utxo;
        if (artifact.isStateful()) {
            // Re-extract state from the on-chain locking script so subsequent
            // call() invocations see the same state the chain has.
            Map<String, Object> extracted =
                StateSerializer.extractFromScript(artifact, utxo.scriptHex());
            // N-320 (C10, as in TS): no state section at all is a refusal, not
            // constructor-initial values presented as live on-chain state.
            if (extracted == null) {
                throw new IllegalArgumentException(
                    "RunarContract.fromUtxo: no state section (OP_RETURN) in the script, but "
                        + artifact.contractName() + " declares " + artifact.stateFields().size()
                        + " state field(s)");
            }
            state.putAll(extracted);
        }
    }

    /**
     * Re-attaches a {@link RunarContract} to an existing on-chain UTXO.
     * Mirrors the Ruby/Go/TS/Rust/Python {@code from_utxo} factories.
     *
     * <p>For stateful contracts, state is reconstructed from the UTXO's
     * locking script via {@link StateSerializer#extractFromScript}.
     * Constructor args are not re-run — they were already baked into
     * the locking script at deploy time.
     */
    public static RunarContract fromUtxo(RunarArtifact artifact, UTXO utxo) {
        if (artifact == null) throw new IllegalArgumentException("artifact is null");
        if (utxo == null) throw new IllegalArgumentException("utxo is null");
        // N-320: the script is untrusted. Refuse anything that is not whole
        // bytes of hex before any reader sees it — the N-317 rule.
        if (utxo.scriptHex() == null || !ScriptUtils.isHexBytes(utxo.scriptHex())) {
            throw new IllegalArgumentException("RunarContract.fromUtxo: script is not an even-length hex string");
        }
        RunarContract contract = new RunarContract(artifact, utxo);
        // F-0308: a script of another contract would put foreign code into the
        // next continuation.
        if (!ScriptUtils.isDeployedFromArtifact(artifact, utxo.scriptHex())) {
            throw new IllegalArgumentException(
                "RunarContract.fromUtxo: the script was not produced from the artifact " + artifact.contractName());
        }
        // F-1710: the code part only; state bytes are data, not script.
        String codePart = artifact.isStateful()
            ? ContractScript.extractCodePart(utxo.scriptHex()) : utxo.scriptHex();
        contract.inscription = Inscription.parseEnvelope(codePart.toLowerCase(java.util.Locale.ROOT));
        return contract;
    }

    /**
     * Re-attaches a {@link RunarContract} by fetching the UTXO via
     * {@code provider}. Throws {@link IllegalArgumentException} if the
     * provider does not know the outpoint. Mirrors Ruby/Go/TS/Rust/Python
     * {@code from_txid} / {@code fromTxId}.
     */
    public static RunarContract fromTxId(
        RunarArtifact artifact,
        String txid,
        int outputIndex,
        Provider provider
    ) {
        if (provider == null) throw new IllegalArgumentException("provider is null");
        UTXO utxo = provider.getUtxo(txid, outputIndex);
        if (utxo == null) {
            throw new IllegalArgumentException(
                "RunarContract.fromTxId: UTXO not found at " + txid + ":" + outputIndex
            );
        }
        return fromUtxo(artifact, utxo);
    }

    public RunarArtifact artifact() { return artifact; }

    public Map<String, Object> state() {
        return Collections.unmodifiableMap(state);
    }

    public Object state(String fieldName) {
        return state.get(fieldName);
    }

    public UTXO currentUtxo() {
        return currentUtxo;
    }

    public void setCurrentUtxo(UTXO utxo) {
        this.currentUtxo = utxo;
    }

    /** Renders the current locking script: template + constructor args + state. */
    public String lockingScript() {
        return ContractScript.renderLockingScript(artifact, constructorArgs, state, inscription);
    }

    /**
     * Attaches a 1sat ordinals inscription to this contract. The envelope
     * is spliced between the code part and the state section of the
     * locking script. Parity with Go {@code WithInscription}, Rust
     * {@code with_inscription}, and TS {@code withInscription}.
     */
    public RunarContract withInscription(Inscription insc) {
        Inscription previous = this.inscription;
        this.inscription = insc;
        try {
            assertCodePartLengthPinHonoured();
        } catch (IllegalArgumentException e) {
            this.inscription = previous;
            throw e;
        }
        return this;
    }

    /**
     * Decodes the value of every EQUALITY {@code verify_code_part_len} pin in a
     * compiled script.
     *
     * <p>The compiler emits the pin as a fixed-width, unambiguous nine-byte run:
     *
     * <pre>
     *   76 | 04 LL LL LL LL | 81 | 9c | 69
     *   OP_DUP  &lt;len LE32&gt;    OP_BIN2NUM  OP_NUMEQUAL  OP_VERIFY
     * </pre>
     *
     * <p>Only {@code 9c} (OP_NUMEQUAL) is decoded. Artifacts from compilers
     * older than N-051 may still carry {@code a2} (OP_GREATERTHANOREQUAL), a
     * lower bound that extra bytes satisfy; it is deliberately not returned.
     *
     * <p>N-051: the caller passes the BUILT code script, so a deploy-time pin
     * ({@code codePartLenSlots}) is read with the value the SDK patched in.
     */
    static List<Integer> decodeExactCodePartLenPins(String scriptHex) {
        List<Integer> values = new ArrayList<>();
        for (int i = 0; i + 18 <= scriptHex.length(); i += 2) {
            String seq = scriptHex.substring(i, i + 18);
            if (!seq.startsWith("7604")) continue;
            if (!seq.regionMatches(12, "81", 0, 2)) continue;
            if (!seq.regionMatches(14, "9c", 0, 2)) continue;
            if (!seq.regionMatches(16, "69", 0, 2)) continue;
            int value = 0;
            boolean ok = true;
            for (int b = 3; b >= 0; b--) { // little-endian
                try {
                    value = (value << 8) | Integer.parseInt(seq.substring(4 + 2 * b, 6 + 2 * b), 16);
                } catch (NumberFormatException e) {
                    ok = false;
                    break;
                }
            }
            if (ok) values.add(value);
        }
        return values;
    }

    /**
     * Verifies that every equality {@code verify_code_part_len} pin the compiler
     * baked into this artifact still describes the code part this contract
     * produces.
     *
     * <p>The check is the invariant itself, not a restatement of the compiler's
     * derivation: it decodes the pinned number straight out of the built code
     * script and compares it to the rendered code part. So it permits every
     * combination that actually works — a stateless contract or a fixed-size
     * state layout carries no pin at all, and a deploy-time pin (N-051
     * {@code codePartLenSlots}) is patched to the inscribed length — and
     * rejects only the shape that would lock funds: an exact compile-time pin
     * an envelope makes wrong.
     */
    private void assertCodePartLengthPinHonoured() {
        // Decode from the code this contract really deploys: a deploy-time pin
        // (N-051 codePartLenSlots) is patched to the inscribed length there.
        List<Integer> pinned = decodeExactCodePartLenPins(
            ContractScript.buildCodeScript(artifact, constructorArgs, inscription));
        if (pinned.isEmpty()) return;
        int actual = ContractScript.renderCodePart(artifact, constructorArgs, inscription).length() / 2;
        for (int value : pinned) {
            if (value == actual) continue;
            throw new IllegalArgumentException(
                "RunarContract.withInscription: " + artifact.contractName() + " pins "
                    + "SIZE(_codePart) == " + value + ", but with this inscription attached the "
                    + "code part is " + actual + " bytes. Deploying it would make every spend "
                    + "fail OP_VERIFY and lock the contract's funds permanently. An "
                    + "inscription cannot be attached to a stateful contract with a "
                    + "variable-length state section: the envelope is part of the code "
                    + "part, and its length is not known when the pin is compiled"
            );
        }
    }

    public Inscription inscription() {
        return inscription;
    }

    // ------------------------------------------------------------------
    // Intent-intrinsic witness values
    // ------------------------------------------------------------------

    /**
     * Supply the prev-output locking-script witness for input
     * {@code inputIndex}. Required for methods that call
     * {@code extractPrevOutputScript(inputIndex)}, which the compiler lowers
     * into an auto-injected {@code _prevOutScript_<inputIndex>} ABI param.
     *
     * @param inputIndex literal input index passed to {@code extractPrevOutputScript}
     * @param bytesHex   hex string (with or without {@code 0x} prefix, any casing)
     */
    public void setPrevOutScript(int inputIndex, String bytesHex) {
        prevOutScripts.put(inputIndex, normalizeWitnessHex(bytesHex));
    }

    /** {@code byte[]}-input convenience overload of {@link #setPrevOutScript}. */
    public void setPrevOutScript(int inputIndex, byte[] bytes) {
        prevOutScripts.put(inputIndex, ScriptUtils.bytesToHex(bytes));
    }

    /**
     * Supply the serialised-outputs witness for the current call. Required
     * for methods that call {@code requireOutputP2PKH(...)}, which the
     * compiler lowers into an auto-injected {@code _serialisedOutputs} ABI
     * param.
     */
    public void setSerialisedOutputs(String bytesHex) {
        this.serialisedOutputs = normalizeWitnessHex(bytesHex);
    }

    /** {@code byte[]}-input convenience overload of {@link #setSerialisedOutputs}. */
    public void setSerialisedOutputs(byte[] bytes) {
        this.serialisedOutputs = ScriptUtils.bytesToHex(bytes);
    }

    /**
     * Build the trailing intent-intrinsic witness hex for {@code method},
     * in ABI order ({@code _prevOutScript_*} first, then
     * {@code _serialisedOutputs}). Each value is pushed via PUSHDATA so that
     * the on-chain method body's {@code load_param} lifts the exact bytes
     * the caller set.
     *
     * @throws WitnessValueMissingError for any auto-injected param the caller
     *     hasn't supplied via {@link #setPrevOutScript} /
     *     {@link #setSerialisedOutputs}.
     */
    private String buildIntentWitnessHex(RunarArtifact.ABIMethod method) {
        StringBuilder sb = new StringBuilder();
        for (RunarArtifact.ABIParam p : method.params()) {
            String n = p.name();
            if (n.startsWith("_prevOutScript_")) {
                String idxStr = n.substring("_prevOutScript_".length());
                int idx;
                try {
                    idx = Integer.parseInt(idxStr);
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException("malformed auto-injected param name '" + n + "'", e);
                }
                String val = prevOutScripts.get(idx);
                if (val == null) {
                    throw new WitnessValueMissingError(n, method.name(), artifact.contractName());
                }
                sb.append(ScriptUtils.encodePushData(val));
            } else if ("_serialisedOutputs".equals(n)) {
                if (serialisedOutputs == null) {
                    throw new WitnessValueMissingError(n, method.name(), artifact.contractName());
                }
                sb.append(ScriptUtils.encodePushData(serialisedOutputs));
            }
        }
        return sb.toString();
    }

    /**
     * Normalize a witness-value hex string (optional {@code 0x} prefix,
     * any casing) into a lowercase hex string suitable for PUSHDATA.
     * Throws {@link IllegalArgumentException} on odd-length / non-hex inputs.
     */
    private static String normalizeWitnessHex(String s) {
        if (s == null) throw new IllegalArgumentException("witness value: null");
        String h = s;
        if (h.startsWith("0x") || h.startsWith("0X")) h = h.substring(2);
        if ((h.length() & 1) != 0) {
            throw new IllegalArgumentException(
                "witness value: hex string must have even length (got " + h.length() + ")");
        }
        for (int i = 0; i < h.length(); i++) {
            char c = h.charAt(i);
            boolean ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!ok) throw new IllegalArgumentException("witness value: invalid hex characters");
        }
        return h.toLowerCase(java.util.Locale.ROOT);
    }

    // ------------------------------------------------------------------
    // Deploy / Call
    // ------------------------------------------------------------------

    /**
     * Deploys the contract by signing a funding tx with the signer's
     * keys and broadcasting via {@code provider}. Tracks the resulting
     * contract UTXO on this instance.
     */
    public DeployOutcome deploy(Provider provider, Signer signer, long satoshis, String changeAddress) {
        String lockingScript = lockingScript();
        // DoS-bound: reject pathological scripts BEFORE any signing / broadcast.
        ScriptSizeExceededError.assertScriptHexUnderLimit(
            lockingScript, InputLimits.MAX_SCRIPT_BYTES,
            artifact.contractName() + ".deploy"
        );
        // R-062: this overload carries no options, so it can acknowledge
        // nothing — an unsound artifact must go through
        // deploy(provider, signer, DeployOptions).
        UnsoundPrimitives.assertAcknowledged(artifact, null, artifact.contractName() + ".deploy");
        TransactionBuilder.DeployResult r = TransactionBuilder.buildDeployWithLockingScript(
            lockingScript, provider, signer, satoshis, changeAddress
        );
        String txid = provider.broadcastRaw(r.txHex());
        this.currentUtxo = new UTXO(txid, 0, satoshis, lockingScript);
        return new DeployOutcome(txid, r.txHex(), currentUtxo);
    }

    public DeployOutcome deploy(Provider provider, Signer signer, long satoshis) {
        return deploy(provider, signer, satoshis, null);
    }

    /**
     * Rich-options deploy overload. Mirrors the TS SDK's
     * {@code deploy(provider, signer, options)}: {@link DeployOptions#satoshis}
     * (default 1) and {@link DeployOptions#changeAddress} (default the deploy
     * signer's address) configure the contract output + change, while
     * {@link DeployOptions#fundingSigner} (issue #134) names another key whose
     * coins pay for the deploy; {@code changeAddress} is then required (F-0072).
     * When {@code fundingSigner} is unset the deploy signer funds it.
     */
    public DeployOutcome deploy(Provider provider, Signer signer, DeployOptions options) {
        long satoshis = (options != null && options.satoshis != null) ? options.satoshis : 1L;
        String changeAddress = options != null ? options.changeAddress : null;
        Signer fundingSigner = options != null ? options.fundingSigner : null;

        String lockingScript = lockingScript();
        // DoS-bound: reject pathological scripts BEFORE any signing / broadcast.
        ScriptSizeExceededError.assertScriptHexUnderLimit(
            lockingScript, InputLimits.MAX_SCRIPT_BYTES,
            artifact.contractName() + ".deploy"
        );
        // R-062: and refuse to fund a script reaching a builtin the compiler
        // does not claim is sound unless the caller says so here, in the same
        // breath as the money.
        UnsoundPrimitives.assertAcknowledged(
            artifact,
            options == null ? null : options.acknowledgeUnsound,
            artifact.contractName() + ".deploy"
        );
        TransactionBuilder.DeployResult r = TransactionBuilder.buildDeployWithLockingScript(
            lockingScript, provider, signer, satoshis, changeAddress, fundingSigner
        );
        String txid = provider.broadcastRaw(r.txHex());
        this.currentUtxo = new UTXO(txid, 0, satoshis, lockingScript);
        return new DeployOutcome(txid, r.txHex(), currentUtxo);
    }

    public record DeployOutcome(String txid, String rawTxHex, UTXO deployedUtxo) {}

    /** Result of {@link #deployWithWallet}: the wallet's txid and raw tx (may be {@code null}). */
    public record DeployWithWalletResult(String txid, String rawTx) {}

    /**
     * Deploys the contract by asking the wallet behind {@code provider} to
     * create a BRC-100 action whose single output is this contract's locking
     * script; the wallet funds, signs and broadcasts it. Parity with Go
     * {@code RunarContract.DeployWithWallet}.
     *
     * <p>Like {@link #deploy}, refuses an oversized script and an artifact with
     * unacknowledged unsound primitives (R-062) BEFORE the wallet is asked for
     * any coins. On success the deployed UTXO is tracked as output 0 of the
     * wallet's transaction (as in Go).
     *
     * @param options may be {@code null} (1 satoshi, default description,
     *                the provider's basket, no tags)
     */
    public DeployWithWalletResult deployWithWallet(WalletProvider provider, DeployWithWalletOptions options) {
        if (provider == null) {
            throw new IllegalArgumentException(
                "RunarContract.deployWithWallet: a WalletProvider is required");
        }
        DeployWithWalletOptions opts = options == null
            ? new DeployWithWalletOptions(null, null, null, null, null)
            : options;
        String lockingScript = lockingScript();
        if (lockingScript == null || lockingScript.isEmpty()) {
            throw new IllegalStateException("RunarContract.deployWithWallet: empty locking script");
        }
        ScriptSizeExceededError.assertScriptHexUnderLimit(
            lockingScript, InputLimits.MAX_SCRIPT_BYTES,
            artifact.contractName() + ".deployWithWallet"
        );
        UnsoundPrimitives.assertAcknowledged(
            artifact, opts.acknowledgeUnsound(), artifact.contractName() + ".deployWithWallet"
        );

        long satoshis = (opts.satoshis() == null || opts.satoshis() <= 0) ? 1L : opts.satoshis();
        String description = (opts.description() == null || opts.description().isEmpty())
            ? "deploy " + artifact.contractName()
            : opts.description();
        String basket = (opts.basket() == null || opts.basket().isEmpty())
            ? provider.basket()
            : opts.basket();

        WalletActionResult result;
        try {
            result = provider.wallet().createAction(description, List.of(new WalletActionOutput(
                lockingScript, satoshis, "contract output", basket, opts.tags()
            )));
        } catch (UnsupportedOperationException e) {
            throw e;
        } catch (RuntimeException e) {
            throw new ProviderException(
                "RunarContract.deployWithWallet: creating action: " + e.getMessage(), e);
        }
        if (result == null || result.txid() == null || result.txid().isEmpty()) {
            throw new ProviderException("RunarContract.deployWithWallet: wallet returned no txid");
        }
        this.currentUtxo = new UTXO(result.txid(), 0, satoshis, lockingScript);
        return new DeployWithWalletResult(result.txid(), result.rawTx());
    }

    /**
     * Calls {@code method} with {@code args}. Stateless contracts are
     * fully consumed; stateful contracts produce a continuation output
     * with updated state.
     *
     * <p>The method selector and argument pushes are built here; the
     * Sig param (auto-computed) is replaced with a real signature over
     * the BIP-143 sighash of the constructed transaction.
     */
    public CallOutcome call(
        String methodName,
        List<Object> args,
        Map<String, Object> stateUpdates,
        Provider provider,
        Signer signer
    ) {
        return callWithOptions(
            methodName,
            args,
            stateUpdates == null ? null : new CallOptions(stateUpdates, null, null),
            provider,
            signer
        );
    }

    /**
     * Rich-options overload that supports terminal output spending and
     * caller-supplied funding UTXOs in addition to state overrides. See
     * {@link CallOptions} for field semantics. Distinct method name from
     * {@link #call(String, List, Map, Provider, Signer)} so callers
     * passing {@code null} for the third arg don't trigger overload
     * ambiguity.
     */
    public CallOutcome callWithOptions(
        String methodName,
        List<Object> args,
        CallOptions options,
        Provider provider,
        Signer signer
    ) {
        // planCall advances `state` to the post-call state before anything is
        // broadcast. When the call fails (the node refuses it, or it is never
        // sent) the chain is still at the state this call started from, so the
        // local state must be too. Before this, a refused call left the state
        // advanced and the next call was built from a state the chain never
        // reached.
        Map<String, Object> stateBefore = new HashMap<>(state);
        try {
            return callWithOptionsOnce(methodName, args, options, provider, signer);
        } catch (RuntimeException e) {
            restoreState(stateBefore);
            throw e;
        }
    }

    /**
     * Applies {@code update} to the tracked state, FixedArray fields in grouped
     * form only (F-0448). The scalar names of a field ({@code grid__0}) win over
     * its grouped value in StateSerializer.serialize and at the interpreter
     * boundary, so a scalar kept from an earlier call would hide a grouped value
     * written later. Scalars in {@code update} still win: they are folded into
     * the grouped value.
     */
    private void mergeState(Map<String, Object> update) {
        Map<String, Object> merged = new HashMap<>(state);
        merged.putAll(update);
        for (StateField f : artifact.stateFields()) {
            if (f.fixedArray() == null) continue;
            List<String> names = f.fixedArray().syntheticNames();
            if (names.stream().noneMatch(merged::containsKey)) continue;
            List<StateField> one = List.of(f);
            // flattenFixedArrayState refuses a grouped value of the wrong shape.
            Map<String, Object> flat = StateSerializer.flattenFixedArrayState(one, merged);
            merged.put(f.name(), StateSerializer.regroupFixedArrayState(one, flat).get(f.name()));
            names.forEach(merged::remove);
        }
        restoreState(merged);
    }

    private void restoreState(Map<String, Object> snapshot) {
        state.clear();
        state.putAll(snapshot);
    }

    private CallOutcome callWithOptionsOnce(
        String methodName,
        List<Object> args,
        CallOptions options,
        Provider provider,
        Signer signer
    ) {
        CallPlan plan = planCall("call", methodName, args, options, signer);
        List<CallOptions.TerminalOutput> terminalOutputs =
            options == null ? null : options.terminalOutputs;
        List<UTXO> fundingUtxos =
            options == null || options.fundingUtxos == null ? List.of() : options.fundingUtxos;

        // ------------------------------------------------------------
        // Terminal call: contract fully spent into caller-supplied
        // outputs, no continuation, no automatic change. Bypasses both
        // legacy paths and routes to the dedicated terminal builder.
        // ------------------------------------------------------------
        if (terminalOutputs != null) {
            int terminalLocktime = (options != null && options.locktime != null)
                ? options.locktime : 0;
            return callTerminal(
                plan.m(), methodName, plan.resolved(), plan.sigIndices(),
                plan.methodNeedsChange(), plan.methodNeedsNewAmount(),
                plan.needsOpPushTx(), plan.isStateful(), plan.parentStateful(), terminalOutputs, fundingUtxos, provider, signer,
                terminalLocktime, options
            );
        }

        // ------------------------------------------------------------
        // Stateless single-method contract: thin path (legacy P2PKH).
        // ------------------------------------------------------------
        if (!plan.isStateful() && !plan.needsOpPushTx()) {
            return callStateless(plan.m(), plan.resolved(), plan.sigIndices(), provider, signer, options);
        }

        // ------------------------------------------------------------
        // Stateful (or stateless+OP_PUSH_TX) contract: full flow with
        // funding inputs, OP_PUSH_TX prefix, preimage push, method
        // selector.
        // ------------------------------------------------------------
        int pushTxLocktime = (options != null && options.locktime != null)
            ? options.locktime : 0;
        return callWithPushTx(
            plan.m(), methodName, plan.resolved(), plan.sigIndices(),
            plan.methodNeedsChange(), plan.methodNeedsNewAmount(),
            plan.isStateful(), plan.parentStateful(), plan.dataOutputs(), plan.orderedOutputs(),
            provider, signer, pushTxLocktime, options
        );
    }

    /**
     * F-1345: a terminal stateful method has no continuation output. Without
     * {@code terminalOutputs} the contract value goes back to the caller as
     * change; re-creating the contract would report e.g. a burn that never
     * happened. An artifact without the flag keeps the continuation: absent
     * also means "not terminal".
     */
    private static boolean isTerminalMethod(RunarArtifact.ABIMethod m, boolean isStateful) {
        return isStateful && Boolean.TRUE.equals(m.isTerminal());
    }

    /** Refuses the options that describe a continuation output (F-1345). */
    private static void refuseContinuationOptions(String api, String methodName, CallOptions options) {
        if (options == null) return;
        List<String> unusable = new ArrayList<>();
        if (options.outputs != null && !options.outputs.isEmpty()) unusable.add("CallOptions.outputs");
        if (options.newState != null && !options.newState.isEmpty()) unusable.add("CallOptions.newState");
        if (options.satoshis != null) unusable.add("CallOptions.satoshis");
        if (unusable.isEmpty()) return;
        throw new IllegalArgumentException(
            "RunarContract." + api + ": method '" + methodName + "' is terminal and has no continuation "
                + "output, so " + String.join(", ", unusable) + " cannot be used. Pass terminalOutputs to "
                + "choose the outputs, or omit it to return the contract value as change.");
    }

    /**
     * Everything {@link #planCall} settles before a call is laid out: the
     * method, its resolved user args (Sig slots as 72-byte placeholders), the
     * interpreter-derived data / ordered outputs, and the path flags.
     */
    private record CallPlan(
        RunarArtifact.ABIMethod m,
        List<Object> resolved,
        List<Integer> sigIndices,
        List<TransactionBuilder.DataOutput> dataOutputs,
        List<AnfInterpreter.OrderedOutput> orderedOutputs,
        boolean methodNeedsChange,
        boolean methodNeedsNewAmount,
        boolean needsOpPushTx,
        boolean isStateful,
        boolean parentStateful
    ) {}

    /**
     * The call prelude shared by {@link #callWithOptions} and the OP_PUSH_TX
     * {@link #prepareCall} path (N-145): validates the call, runs the ANF
     * interpreter (new state, data outputs, explicit addOutput amounts —
     * honouring {@code options.satoshis}), applies explicit state, and
     * resolves the user args. Mutates {@link #state} exactly as a call does.
     * {@code api} only names the entry point in diagnostics.
     */
    private CallPlan planCall(
        String api,
        String methodName,
        List<Object> args,
        CallOptions options,
        Signer signer
    ) {
        if (currentUtxo == null) {
            throw new IllegalStateException(
                "RunarContract." + api + ": contract has not been deployed. Call deploy() or setCurrentUtxo()."
            );
        }
        // DoS-bound: reject pathological scripts BEFORE any signing / broadcast.
        ScriptSizeExceededError.assertScriptHexUnderLimit(
            currentUtxo.scriptHex(), InputLimits.MAX_SCRIPT_BYTES,
            artifact.contractName() + "." + api + "(" + methodName + ")"
        );
        RunarArtifact.ABIMethod m = findMethod(methodName);
        if (m == null) {
            throw new IllegalArgumentException(
                "RunarContract." + api + ": method '" + methodName + "' not found in " + artifact.contractName()
            );
        }

        boolean isStateful = artifact.isStateful();
        // parentStateful gates ONLY the issue-#42/#44 terminal sighash subscript
        // trim (the OP_PUSH_TX / codesep-aware path). A StatefulSmartContract
        // with zero mutable fields has empty stateFields yet still injects
        // checkPreimage at method entry, so its user checkSig runs after the
        // OP_CODESEPARATOR and must sign the trimmed subscript. parentClass is
        // the authoritative signal; falls back to isStateful for older artifacts.
        boolean parentStateful = artifact.parentStateful();

        if (isTerminalMethod(m, isStateful)) refuseContinuationOptions(api, methodName, options);

        // Identify the "user" params — every formal param except those the
        // compiler injects implicitly for stateful contracts. The args list
        // the caller passes only addresses user params; implicit ones are
        // filled in by the SDK.
        List<RunarArtifact.ABIParam> userParams = userParams(m, isStateful);
        if (userParams.size() != args.size()) {
            throw new IllegalArgumentException(
                "RunarContract." + api + ": method '" + methodName + "' expects "
                    + userParams.size() + " user args, got " + args.size()
            );
        }

        Map<String, Object> stateUpdates = options == null ? null : options.newState;
        List<CallOptions.TerminalOutput> terminalOutputs =
            options == null ? null : options.terminalOutputs;
        // Auto-merge state updates: explicit caller-supplied stateUpdates
        // win; otherwise the ANF interpreter computes the new state and
        // any addDataOutput entries from the contract body. Mirrors the
        // Go/Python SDKs. Skip ANF auto-compute for terminal calls — the
        // contract is fully spent so there's no continuation to update.
        List<TransactionBuilder.DataOutput> resolvedDataOutputs = new ArrayList<>();
        // State-class outputs (state continuation + raw) in source order from
        // the ANF interpreter (finding G1). Empty for methods that emit no
        // this.addRawOutput(...) — the raw-output branch in callWithPushTx is a
        // no-op in that case, so the common path is byte-for-byte unchanged.
        List<AnfInterpreter.OrderedOutput> orderedOutputs = new ArrayList<>();
        if (isStateful && terminalOutputs == null) {
            // Run the interpreter even when the caller supplied explicit state.
            // It produces TWO different things: the new state VALUES, and the
            // output SHAPE (how many outputs, their satoshis, any data outputs).
            // `stateUpdates` overrides only the former. Short-circuiting on it
            // used to discard the latter too, so a method with an explicit
            // `this.addOutput(<sats>, ...)` silently fell back to the spent
            // input's value — the continuation was built at the wrong amount,
            // the covenant's hashOutputs binding rejected the spend, and the
            // funds were stranded. That is exactly how the on-chain merge test
            // failed: state correct, continuation at 5000 instead of 4000.
            if (artifact.anf() != null) {
                // R67: the null-arg resolution loop below (which fills
                // `allPrevouts` with a realistic-length placeholder, see
                // `isAutoPrevoutsParam`) runs AFTER this interpreter call,
                // so without this the interpreter sees the caller's raw
                // `null` for `allPrevouts` -- and a method like
                // FungibleToken.merge that does `substr(allPrevouts, 0,
                // 36)` hit the exact same "empty placeholder feeds a real
                // substr call" shape extractScriptCode did, previously
                // masked by substr's clamp. Build a LOCAL copy with just
                // that one param patched for the interpreter; `resolved`'s
                // own independent computation later (below) is untouched.
                // `estimatedInputs` mirrors that later computation
                // (~line 729) exactly -- keep the two in step.
                List<Object> interpArgsSource = args;
                for (int i = 0; i < userParams.size(); i++) {
                    if (isAutoPrevoutsParam(userParams.get(i), args.get(i))) {
                        if (interpArgsSource == args) interpArgsSource = new ArrayList<>(args);
                        int estimatedInputs = 1 + extraContractInputCount(options) + 1;
                        interpArgsSource.set(i, "00".repeat(36 * estimatedInputs));
                    }
                }
                Map<String, Object> namedArgs = buildNamedArgs(userParams, interpArgsSource);
                try {
                    // The interpreter knows only the EXPANDED scalar property
                    // names, so a grouped FixedArray entry has to be spread
                    // over its synthetic leaves first — see
                    // StateSerializer.flattenFixedArrayState.
                    Map<String, Object> flatState =
                        StateSerializer.flattenFixedArrayState(artifact.stateFields(), state);
                    // F-024 (R14): a default single-output continuation reads
                    // its own satoshis (`continuationAmount()` = `_newAmount`)
                    // and the spent UTXO's (`extractAmount(txPreimage)`); the
                    // state the script re-derives must match. N-144: an
                    // explicit CallOptions.satoshis override (TS parity:
                    // `options?.satoshis`) replaces the input's value here too
                    // — otherwise a contract whose body reads `_newAmount`
                    // would compute its off-chain state against the WRONG
                    // amount while the actual continuation output (below)
                    // carries the override.
                    Map<String, Object> interpArgs = new java.util.LinkedHashMap<>(namedArgs);
                    interpArgs.put("txPreimage", java.math.BigInteger.valueOf(currentUtxo.satoshis()));
                    if (hasParam(m, "_newAmount")) {
                        long newAmountForInterp = (options != null && options.satoshis != null)
                            ? options.satoshis : currentUtxo.satoshis();
                        interpArgs.put("_newAmount", java.math.BigInteger.valueOf(newAmountForInterp));
                    }
                    // R67: extractScriptCode(txPreimage) gets the contract's
                    // OWN real codePart (post-OP_CODESEPARATOR) instead of
                    // the historical empty dummy, so a method like
                    // FungibleToken.merge that inspects its own scriptCode
                    // during off-chain state derivation sees realistic
                    // bytes rather than aborting substr on an empty value.
                    // getCodeSepIndex/findPublicMethodIndex are the SAME
                    // calls every other signing path uses to trim the
                    // codePart to the post-separator subscript.
                    // N-189: trim the SPENT UTXO's locking script (the
                    // subscript the primary input's preimage signs), not
                    // the bare codePart — BIP-143's scriptCode carries the
                    // `OP_RETURN <state>` tail too.
                    String spentScriptHex = currentUtxo.scriptHex();
                    int methodIndexForScriptCode = findPublicMethodIndex(methodName);
                    int codeSepIdxForScriptCode = getCodeSepIndex(methodIndexForScriptCode);
                    String scriptCodeBody = codeSepIdxForScriptCode >= 0
                        ? subscriptAfterCodeSep(spentScriptHex, codeSepIdxForScriptCode)
                        : spentScriptHex;
                    String scriptCodeHex = ScriptUtils.encodeVarInt(scriptCodeBody.length() / 2) + scriptCodeBody;
                    // D12 D2: the real nLockTime / input-0 nSequence / spent
                    // outpoint of the transaction this call builds, instead of
                    // the historical dummies (0 / 0xfffffffe / 36 zero bytes)
                    // that made a state field derived from them diverge from
                    // the script.
                    Integer optLt = options != null ? options.locktime : null;
                    Integer optSeq = options != null ? options.sequence : null;
                    byte[] outpoint = new byte[36];
                    byte[] txidBytes = ScriptUtils.hexToBytes(currentUtxo.txid());
                    for (int i = 0; i < 32 && i < txidBytes.length; i++) outpoint[i] = txidBytes[txidBytes.length - 1 - i];
                    int vout = currentUtxo.outputIndex();
                    for (int i = 0; i < 4; i++) outpoint[32 + i] = (byte) (vout >>> (8 * i));
                    AnfInterpreter.WitnessContext scriptCodeWitness = new AnfInterpreter.WitnessContext()
                        .setMockPreimageBytes("scriptCode", ScriptUtils.hexToBytes(scriptCodeHex))
                        .setMockPreimageBytes("outpoint", outpoint)
                        .setMockPreimage("version", java.math.BigInteger.valueOf(m.callTxVersion()))
                        .setMockPreimage("locktime", java.math.BigInteger.valueOf(optLt != null ? optLt : 0))
                        .setMockPreimage("sequence", java.math.BigInteger.valueOf(resolveInputSequence(optLt, optSeq)));
                    AnfInterpreter.ExecutionResult execResult = AnfInterpreter.computeNewStateAndDataOutputs(
                        artifact.anf(), methodName, flatState, interpArgs, constructorArgs, scriptCodeWitness
                    );
                    // Caller-supplied state wins; the interpreter's is the
                    // fallback. The output shape below is taken either way.
                    // ...and the post-state comes back under those same
                    // synthetic names, so regroup before it reaches `state`.
                    // Without this the grouped entry keeps its pre-call value
                    // and only StateSerializer's synthetic-key preference keeps
                    // the continuation bytes honest.
                    if (stateUpdates == null) {
                        mergeState(StateSerializer.regroupFixedArrayState(
                            artifact.stateFields(), execResult.newState));
                    }
                    for (AnfInterpreter.DataOutput d : execResult.dataOutputs) {
                        resolvedDataOutputs.add(
                            new TransactionBuilder.DataOutput(d.satoshis(), d.script())
                        );
                    }
                    orderedOutputs = new ArrayList<>(execResult.outputs);
                } catch (RuntimeException err) {
                    // FAIL CLOSED (NEW-006). The legacy behaviour was to
                    // swallow this and build the continuation from the CURRENT
                    // (pre-call) state, which the covenant's hashOutputs
                    // binding then rejects — a silent "your call cannot be
                    // broadcast", plus silent loss of the method's data / raw
                    // outputs. The interpreter is the only thing that knows
                    // this method's post-state AND its addDataOutput /
                    // addRawOutput payloads, so there is nothing to fall back
                    // TO: an explicit `newState` covers only the state field
                    // and still leaves the outputs missing.
                    throw new IllegalStateException(
                        "RunarContract." + api + "('" + methodName + "'): the ANF interpreter could not"
                            + " evaluate the method body, so the state continuation and data"
                            + " outputs this call would commit cannot be derived. Refusing to"
                            + " broadcast a transaction built from the pre-call state. Cause: "
                            + err.getMessage(),
                        err
                    );
                }
            }
            // F-0456: without CallOptions.outputs the layout below carries one
            // continuation, but the covenant commits to every addOutput. (A
            // method that also emits raw outputs gets its own refusal there.)
            if ((options == null || options.outputs == null || options.outputs.isEmpty())
                    && orderedOutputs.size() >= 2
                    && orderedOutputs.stream().allMatch(o -> "state".equals(o.kind()))) {
                throw new IllegalStateException(
                    "RunarContract." + api + "('" + methodName + "'): the method emits "
                        + orderedOutputs.size() + " state continuations, but without "
                        + "CallOptions.outputs the SDK builds only one and the covenant would "
                        + "reject the spend. Pass CallOptions.outputs with one entry per "
                        + "addOutput, in source order.");
            }
            // Explicit state always applies, including when there is no ANF to
            // interpret or the interpreter could not run the body.
            if (stateUpdates != null) {
                mergeState(withOutpointBinding(stateUpdates));
            }
        }

        // Resolve user args: replace nulls per ABI type. Track every Sig
        // placeholder so we can sign each one after the tx layout settles.
        List<Object> resolved = new ArrayList<>(args);
        List<Integer> sigIndices = new ArrayList<>();
        for (int i = 0; i < userParams.size(); i++) {
            String type = userParams.get(i).type();
            if ("Sig".equals(type) && resolved.get(i) == null) {
                sigIndices.add(i);
                resolved.set(i, "00".repeat(72));
            } else if ("PubKey".equals(type) && resolved.get(i) == null) {
                resolved.set(i, ScriptUtils.bytesToHex(signer.pubKey()));
            } else if (!isStateful && "SigHashPreimage".equals(type) && resolved.get(i) == null) {
                // F-0147: a caller-visible preimage slot (zero-mutable-field
                // StatefulSmartContract, or a stateless txPreimage method).
                // buildPushTxUnlock overwrites it with the real preimage; the
                // stand-in only keeps the null out of PreparedCall (List.copyOf).
                resolved.set(i, "00".repeat(181));
            } else if (isAutoPrevoutsParam(userParams.get(i), resolved.get(i))) {
                // `allPrevouts` is the documented auto-compute slot: the covenant
                // hashes every input's outpoint, so its value only exists once the
                // tx layout is known. Stand in with the right LENGTH (36 bytes per
                // input) so the fee is sized correctly, then fill it in for real
                // after layout. Gate on the parameter NAME, not just the type —
                // finding G6: a type-blind stub silently spliced outpoint bytes
                // into an ordinary null ByteString param.
                int estimatedInputs = 1 + extraContractInputCount(options) + 1;
                resolved.set(i, "00".repeat(36 * estimatedInputs));
            } else {
                rejectUnresolvableNullArg(
                    "RunarContract." + api, userParams.get(i), i, resolved.get(i));
            }
        }

        // F-0162: numeric / boolean args take native values, and no null
        // survives auto-resolution (it would be encoded as the text "null").
        for (int i = 0; i < userParams.size(); i++) {
            String problem = typedArgProblem(userParams.get(i).type(), resolved.get(i), true);
            if (problem != null) {
                throw new IllegalArgumentException("RunarContract." + api + ": method '" + methodName
                    + "' arg '" + userParams.get(i).name() + "' (" + userParams.get(i).type() + ") " + problem);
            }
        }

        // N-045 (defence in depth): a fixed-width method arg must have its
        // declared width — a covenant may copy it straight into its state.
        for (int i = 0; i < userParams.size(); i++) {
            StateSerializer.checkFixedWidthValue(resolved.get(i), userParams.get(i).type(),
                "RunarContract." + api + ": method '" + methodName + "' arg '" + userParams.get(i).name()
                    + "' (index " + i + ")");
        }

        // Soft heuristic (issue #106): warn only for likely OR-CHECKSIG, not
        // genuine multi-sig. Two or more AUTO-signed Sig slots on an OR-CHECKSIG
        // method means every branch gets a real signature, and the branch that
        // fails then carries a non-empty invalid one -- which BIP146 NULLFAIL
        // rejects, taking the whole spend with it. Pass EMPTY_SIG for the
        // non-matching branch instead.
        if (sigIndices.size() >= 2 && isLikelyOrChecksig(artifact)) {
            System.err.printf(
                "runar-sdk: warning: %s.%s(\"%s\") has %d auto-signed Sig slots. "
                    + "If this is an OR-CHECKSIG method, pass EMPTY_SIG for the "
                    + "non-matching branch(es) to satisfy BIP146 NULLFAIL (issue #106).%n",
                artifact.contractName(), api, methodName, sigIndices.size());
        }

        // Detect injected param shapes: stateful contracts may carry
        // _changePKH / _changeAmount / _newAmount and an OP_PUSH_TX
        // preimage slot. The compiler emits these in a fixed order:
        // [user params...] [_changePKH] [_changeAmount] [_newAmount] [txPreimage].
        boolean methodNeedsChange = hasParam(m, "_changePKH");
        boolean methodNeedsNewAmount = hasParam(m, "_newAmount");
        // parentStateful pulls a zero-mutable-field StatefulSmartContract into
        // the OP_PUSH_TX / codesep-aware path so its user checkSig signs the
        // trimmed subscript (issue #44). stateful+ txPreimage covers the rest.
        boolean needsOpPushTx = parentStateful || isStateful || takesAutoPreimage(m, args);
        refuseUnsignable(m, sigIndices, needsOpPushTx);

        // Only the OP_PUSH_TX path below can bind an extra contract input to its
        // own preimage. The terminal and legacy-stateless builders lay out a
        // single contract input, so accepting the option there would silently
        // drop the extra UTXOs — the tx would spend less than the caller asked
        // and the merge would look like it succeeded. Fail loudly instead.
        if (extraContractInputCount(options) > 0 && (terminalOutputs != null || !needsOpPushTx)) {
            throw new IllegalArgumentException(
                "RunarContract." + api + "(" + methodName + "): additionalContractInputs is only "
                    + "supported on the OP_PUSH_TX call path. "
                    + (terminalOutputs != null
                        ? "Terminal calls spend the contract into a caller-supplied output set "
                          + "and take a single contract input."
                        : "This method has no auto-computed SigHashPreimage parameter, so each extra input has no "
                          + "covenant to bind it."));
        }

        // D25: a SIGHASH_SINGLE continuation (the default for a contract whose
        // continuation methods are all mutate-only) commits ONE output per
        // input, at that input's index. A call that spends extra contract
        // inputs into the one continuation (a many-to-one merge) is exactly the
        // twin-input shape SINGLE refuses: every extra input would need its own
        // continuation at its own index, so the tx cannot verify. Fail closed
        // before building it.
        int planSigHash = m.sigHashType() != null ? m.sigHashType() : RawTx.SIGHASH_ALL_FORKID;
        if (extraContractInputCount(options) > 0 && (planSigHash & 0x1f) == 0x03) {
            throw new IllegalArgumentException(
                "RunarContract.call(" + methodName + "): additionalContractInputs cannot be spent into one "
                    + "continuation by a SIGHASH_SINGLE method (the default for a contract whose continuation "
                    + "methods are all mutate-only, D25): SINGLE commits each input to its own output at its own "
                    + "index. Merge with an addOutput method instead (see FungibleToken.merge), or build each "
                    + "input's continuation with assembleMultiContractCall");
        }

        return new CallPlan(
            m, resolved, sigIndices, resolvedDataOutputs, orderedOutputs,
            methodNeedsChange, methodNeedsNewAmount, needsOpPushTx, isStateful, parentStateful
        );
    }

    /**
     * N-417: lays out a stateless (non-OP_PUSH_TX) call exactly as the other six
     * SDKs do: input 0 is the contract UTXO, followed by the largest-first P2PKH
     * funding inputs from the signer's address (never the contract outpoint
     * itself), one P2PKH change output to the signer, and the fee paid from the
     * funding inputs rather than out of the contract input. The funding inputs
     * are signed here; their BIP-143 digests commit to no scriptSig, so they
     * stay valid when input 0's unlock is rebuilt with its real signatures.
     */
    private RawTx layoutStateless(
        RunarArtifact.ABIMethod m, String unlockHex, Provider provider, Signer signer, CallOptions options
    ) {
        // N-418: the stateless path honours the same CallOptions as TS's shared
        // non-terminal build: change goes to options.changeAddress (default the
        // signer), funding inputs are signed by options.fundingSigner (default the
        // signer), locktime / sequence set nLockTime and every nSequence,
        // maxFundingInputs caps the funding input count.
        // F-0072: the coins that pay are the funding signer's, so look them up at
        // its address and never guess who gets the change.
        if (options != null) {
            ScriptUtils.requireChangeAddress("RunarContract.call", options.fundingSigner, options.changeAddress);
        }
        Signer fundingSigner = (options != null && options.fundingSigner != null)
            ? options.fundingSigner : signer;
        String funderAddress = fundingSigner.address();
        String changeAddress = (options != null && options.changeAddress != null)
            ? options.changeAddress : funderAddress;
        Integer optLocktime = options != null ? options.locktime : null;
        Integer optSequence = options != null ? options.sequence : null;
        Integer maxFundingInputs = options != null ? options.maxFundingInputs : null;
        List<UTXO> candidates = new ArrayList<>();
        for (UTXO u : provider.listUtxos(funderAddress)) {
            if (!(u.txid().equals(currentUtxo.txid()) && u.outputIndex() == currentUtxo.outputIndex())) {
                candidates.add(u);
            }
        }
        TransactionBuilder.CallTxResult laid = TransactionBuilder.buildCallTransactionFull(
            currentUtxo, unlockHex, null, 0, List.of(), candidates, changeAddress,
            provider.getFeeRate(), optLocktime != null ? optLocktime : 0, null
        );
        RawTx tx = laid.tx();
        List<UTXO> funding = laid.fundingUtxos();
        if (maxFundingInputs != null && funding.size() > maxFundingInputs) {
            throw new IllegalStateException(
                "RunarContract.call: funding requires " + funding.size()
                    + " input(s) but maxFundingInputs=" + maxFundingInputs
                    + ". Increase maxFundingInputs, use larger UTXOs, or consolidate.");
        }
        // Before any BIP-143 digest: hashSequence and the signed input's own
        // nSequence both feed it (issue #131).
        tx.setAllSequences(resolveInputSequence(optLocktime, optSequence));
        tx.version = m.callTxVersion();
        for (int i = 0; i < funding.size(); i++) {
            UTXO u = funding.get(i);
            byte[] fundSighash = tx.sighashBIP143(
                1 + i, u.scriptHex(), u.satoshis(), RawTx.SIGHASH_ALL_FORKID);
            tx.setUnlockingScript(1 + i,
                ScriptUtils.encodePushData(ScriptUtils.bytesToHex(fundingSigner.sign(fundSighash, null))
                    + String.format("%02x", RawTx.SIGHASH_ALL_FORKID))
                + ScriptUtils.encodePushData(ScriptUtils.bytesToHex(fundingSigner.pubKey())));
        }
        return tx;
    }

    /**
     * Stateless single-method legacy path. Builds a tx that fully
     * consumes the contract UTXO, signs every Sig placeholder against
     * the contract's BIP-143 sighash, and broadcasts. Matches the
     * pre-OP_PUSH_TX behavior for simple P2PKH-style contracts.
     */
    private CallOutcome callStateless(
        RunarArtifact.ABIMethod m,
        List<Object> resolved,
        List<Integer> sigIndices,
        Provider provider,
        Signer signer,
        CallOptions options
    ) {
        // Pre-resolve intent-intrinsic witness hex (throws
        // WitnessValueMissingError if any auto-injected param wasn't set).
        String intentWitnessHex = buildIntentWitnessHex(m);
        String unlockHex = buildUnlockingScript(m, resolved, intentWitnessHex);

        // N-417: P2PKH funding input + change, as every other tier (see layoutStateless).
        RawTx tx = layoutStateless(m, unlockHex, provider, signer, options);

        if (!sigIndices.isEmpty()) {
            // D25: user Sigs sign the ALL|FORKID digest (USER_SIG_HASH).
            List<byte[]> sighashes = userSighashes(
                tx, 0, m, sigIndices, currentUtxo.scriptHex(), currentUtxo.scriptHex(), currentUtxo.satoshis());
            for (int i = 0; i < sigIndices.size(); i++) {
                byte[] der = signer.sign(sighashes.get(i), null);
                String sigHex = ScriptUtils.bytesToHex(der)
                    + String.format("%02x", USER_SIG_HASH);
                resolved.set(sigIndices.get(i), sigHex);
            }
            unlockHex = buildUnlockingScript(m, resolved, intentWitnessHex);
            // BIP-143 commits to no scriptSig, so the funding signatures stay valid.
            tx.setUnlockingScript(0, unlockHex);
        }
        String txHex = tx.toHex();

        String txid = provider.broadcastRaw(txHex);
        this.currentUtxo = null;
        return new CallOutcome(txid, txHex, null);
    }

    /**
     * Full OP_PUSH_TX call flow: spawns a stateful continuation output
     * (when applicable), borrows P2PKH UTXOs from the signer's address
     * to pay the fee, splices the {@code preimage} into the unlocking
     * script, and broadcasts. (BUG-100 fix: no OP_PUSH_TX signature is
     * pushed — it is derived on-chain from the preimage.)
     *
     * <p>N-145: this is {@link #layoutPushTx} (shared with {@link #prepareCall})
     * followed by signing the method's own Sig slots with {@code signer} and
     * {@link #finishPushTx}. {@code prepareCall} + {@code finalizeCall} run the
     * same two halves with an external signer in between, so both emit the
     * same bytes.
     */
    private CallOutcome callWithPushTx(
        RunarArtifact.ABIMethod m,
        String methodName,
        List<Object> resolved,
        List<Integer> sigIndices,
        boolean methodNeedsChange,
        boolean methodNeedsNewAmount,
        boolean isStateful,
        boolean parentStateful,
        List<TransactionBuilder.DataOutput> dataOutputs,
        List<AnfInterpreter.OrderedOutput> orderedOutputs,
        Provider provider,
        Signer signer,
        int locktime,
        CallOptions options
    ) {
        PushTxLayout lay = layoutPushTx(
            m, methodName, resolved, sigIndices,
            methodNeedsChange, methodNeedsNewAmount,
            isStateful, parentStateful, dataOutputs, orderedOutputs, provider, signer, locktime,
            options
        );
        // Sign Sig placeholders against the same code-separator-aware
        // sighash the contract input enforces (D25: user Sigs are ALL|FORKID, USER_SIG_HASH).
        List<Object> signedArgs = new ArrayList<>(lay.resolved());
        for (int i = 0; i < sigIndices.size(); i++) {
            byte[] der = signer.sign(lay.userSighashes().get(i), null);
            signedArgs.set(sigIndices.get(i), ScriptUtils.bytesToHex(der)
                + String.format("%02x", USER_SIG_HASH));
        }
        return finishPushTx(m, methodName, lay.tx(), lay, signedArgs, provider, true);
    }

    /**
     * A fully laid-out OP_PUSH_TX call tx whose every input is final except
     * the primary contract input's user Sig slots, which still hold 72-byte
     * zero placeholders (input 0 carries that placeholder unlock). BIP-143
     * commits to no scriptSig, so the preimage, the OP_PUSH_TX signature, the
     * extra-input unlocks and the funding signatures all stay valid when
     * input 0's unlock is rebuilt with the real signatures.
     */
    record PushTxLayout(
        RawTx tx,
        List<Object> resolved,
        List<byte[]> userSighashes,
        int methodSigHash,
        String preimageHex,
        String changePkhHex,
        long changeAmount,
        boolean methodNeedsNewAmount,
        long newSats,
        String newLockingScript,
        int continuationIndex,
        long continuationSats,
        String intentWitnessHex,
        boolean isStateful
    ) {}

    /**
     * Splice the primary unlock (built from {@code lay} with {@code signedArgs})
     * into {@code tx} — the layout's tx, or its re-parsed hex on the
     * finalizeCall path — broadcast, and track the continuation.
     */
    private CallOutcome finishPushTx(
        RunarArtifact.ABIMethod m,
        String methodName,
        RawTx tx,
        PushTxLayout lay,
        List<Object> signedArgs,
        Provider provider,
        boolean ownsTracking
    ) {
        tx.setUnlockingScript(0, buildPushTxUnlock(
            m, methodName, signedArgs,
            /*opPushTxSigHex*/ "",
            lay.changePkhHex(),
            lay.changeAmount(), lay.methodNeedsNewAmount(), lay.newSats(),
            lay.preimageHex(),
            lay.intentWitnessHex()
        ));
        String txHex = tx.toHex();
        String txid = provider.broadcastRaw(txHex);

        UTXO nextUtxo = null;
        if (lay.isStateful() && lay.newLockingScript() != null) {
            nextUtxo = new UTXO(txid, lay.continuationIndex(), lay.continuationSats(), lay.newLockingScript());
        }
        // F-0677: a repeat of an already-committed PreparedCall must not move the
        // tracked UTXO back to the output it spent.
        if (ownsTracking) this.currentUtxo = nextUtxo;
        return new CallOutcome(txid, txHex, nextUtxo);
    }

    /**
     * Lays out the OP_PUSH_TX call tx (see {@link PushTxLayout}). Signs the
     * extra contract inputs' Sig slots with {@code signer} and the funding
     * inputs with the funding signer, as {@code call()} always has; leaves the
     * primary input's Sig slots to the caller.
     */
    private PushTxLayout layoutPushTx(
        RunarArtifact.ABIMethod m,
        String methodName,
        List<Object> resolved,
        List<Integer> sigIndices,
        boolean methodNeedsChange,
        boolean methodNeedsNewAmount,
        boolean isStateful,
        boolean parentStateful,
        List<TransactionBuilder.DataOutput> dataOutputs,
        List<AnfInterpreter.OrderedOutput> orderedOutputs,
        Provider provider,
        Signer signer,
        int locktime,
        CallOptions options
    ) {
        // Funding inputs are signed by fundingSigner when set (issue #134): the
        // method signer may not own the funding coins. Defaults to the connected
        // signer. The method's own Sig args keep the connected signer.
        // F-0072: the coins that pay are the funding signer's, so look them up at
        // its address and never guess who gets the change.
        if (options != null) {
            ScriptUtils.requireChangeAddress("RunarContract.call", options.fundingSigner, options.changeAddress);
        }
        Signer fundingSigner = (options != null && options.fundingSigner != null)
            ? options.fundingSigner : signer;
        Integer optSequence = options != null ? options.sequence : null;
        Integer optLocktime = options != null ? options.locktime : null;
        Integer maxFundingInputs = options != null ? options.maxFundingInputs : null;

        // Pre-resolve intent-intrinsic witness hex. Throws
        // WitnessValueMissingError if a `_prevOutScript_<i>` or
        // `_serialisedOutputs` param wasn't set on the contract — raised
        // BEFORE any signing / broadcast work, mirroring other entry guards.
        String intentWitnessHex = buildIntentWitnessHex(m);

        // Continuation output (stateful contracts).
        String newLockingScript = null;
        long newSats = 0;
        boolean terminalMethod = isTerminalMethod(m, isStateful);
        if (isStateful && !terminalMethod) {
            String codePart = ContractScript.extractCodePart(currentUtxo.scriptHex());
            String stateHex = StateSerializer.serialize(artifact.stateFields(), state);
            newLockingScript = codePart + "6a" + stateHex;
            // Honor an explicit this.addOutput(<sats>, ...) state continuation: the
            // ANF interpreter records that amount in orderedOutputs (one "state"
            // entry per addOutput). A method with a single explicit addOutput and no
            // raw output must build its continuation at that amount, not default to
            // the spent input's value — otherwise the covenant's hashOutputs binding
            // rejects the spend and funds are stranded. Finding G1 (raw-output branch
            // below) reads the same satoshis; this generalizes it to the no-raw
            // single-continuation path. With no explicit addOutput (the auto-injected
            // continuation) orderedOutputs is empty and the input-value default holds.
            long stateEntryCount = orderedOutputs.stream()
                .filter(o -> "state".equals(o.kind())).count();
            // N-144: an explicit CallOptions.satoshis override (TS parity:
            // `options?.satoshis ?? singleExplicitStateSats ?? currentUtxo.satoshis`)
            // wins over both the auto-computed addOutput amount and the
            // spent UTXO's value. The generated typed wrapper's
            // {Contract}StatefulCallOptions.satoshis flows in through here.
            newSats = (options != null && options.satoshis != null)
                ? options.satoshis
                : (orderedOutputs.size() == 1 && stateEntryCount == 1)
                    ? orderedOutputs.get(0).satoshis()
                    : currentUtxo.satoshis();
        }

        // Finding G1: a method that calls this.addRawOutput(...) folds the raw
        // output(s) into the covenant's continuation hashOutputs IN SOURCE
        // ORDER, interleaved with the state continuation this.addOutput(...).
        // The single-continuation path below only builds the state continuation
        // at output 0, so the built tx's outputs would mismatch hashOutputs and
        // input 0's OP_VERIFY would reject. Rebuild an ORDERED contract-outputs
        // list from the interpreter's source-ordered output list. Purely
        // additive: absent raw outputs this is a no-op and existing behaviour
        // is byte-for-byte untouched.
        List<TransactionBuilder.ContractOutput> orderedContractOutputs = null;
        int continuationIndex = 0;
        long continuationSats = newSats;
        boolean hasRawOutput = false;
        for (AnfInterpreter.OrderedOutput o : orderedOutputs) {
            if ("raw".equals(o.kind())) { hasRawOutput = true; break; }
        }
        if (isStateful && hasRawOutput) {
            long stateCount = orderedOutputs.stream()
                .filter(o -> "state".equals(o.kind())).count();
            // Fail closed. The OP_PUSH_TX machinery below threads exactly one
            // newLockingScript / newSats, so multiple continuations interleaved
            // with raw outputs — or a missing continuation script — are not
            // representable. Throw rather than silently drop outputs and strand
            // the funds.
            if (stateCount >= 2 || (stateCount == 1 && newLockingScript == null)) {
                throw new IllegalStateException(
                    "RunarContract.call('" + methodName + "'): cannot build a transaction "
                        + "that interleaves raw outputs with " + stateCount + " state "
                        + "continuations; the SDK currently supports raw outputs alongside "
                        + "a single state continuation only (finding G1)."
                );
            }
            orderedContractOutputs = new ArrayList<>(orderedOutputs.size());
            int idx = 0;
            for (AnfInterpreter.OrderedOutput o : orderedOutputs) {
                if ("raw".equals(o.kind())) {
                    orderedContractOutputs.add(
                        new TransactionBuilder.ContractOutput(o.satoshis(), o.script())
                    );
                } else { // state continuation — use the fresh continuation script
                    orderedContractOutputs.add(
                        new TransactionBuilder.ContractOutput(o.satoshis(), newLockingScript)
                    );
                    continuationIndex = idx;
                    // Sync the preimage's newAmount to the continuation output's
                    // sats — this.addOutput(0L, ...) makes it 0, not the input
                    // value the single-continuation path defaulted to.
                    newSats = o.satoshis();
                    continuationSats = newSats;
                }
                idx++;
            }
        }

        // N-430 (TS parity: options.outputs): caller-specified continuation outputs
        // replace the single automatic continuation. Each is codePart + OP_RETURN +
        // serialize(state) at its own sats; the preimage's _newAmount stays the
        // spent UTXO's value (TS leaves newSatoshis unset on this path) and the
        // first output is the next contract UTXO.
        List<CallOptions.OutputSpec> outputSpecs = options == null ? null : options.outputs;
        if (isStateful && outputSpecs != null && !outputSpecs.isEmpty()) {
            if (hasRawOutput) {
                // TS refuses the same combination (finding G1).
                throw new IllegalStateException(
                    "RunarContract.call('" + methodName + "'): cannot build a transaction that "
                        + "interleaves raw outputs with " + orderedOutputs.stream()
                            .filter(o -> "state".equals(o.kind())).count() + " state "
                        + "continuations; the SDK currently supports raw outputs alongside "
                        + "a single state continuation only (finding G1).");
            }
            String specCodePart = ContractScript.extractCodePart(currentUtxo.scriptHex());
            orderedContractOutputs = new ArrayList<>(outputSpecs.size());
            for (CallOptions.OutputSpec spec : outputSpecs) {
                orderedContractOutputs.add(new TransactionBuilder.ContractOutput(
                    spec.satoshis().longValueExact(),
                    specCodePart + "6a" + StateSerializer.serialize(artifact.stateFields(), withOutpointBinding(spec.state()))));
            }
            // F-0448: outputs[0] is the tracked continuation, so its state is
            // the next state.
            mergeState(withOutpointBinding(outputSpecs.get(0).state()));
            newSats = currentUtxo.satoshis();
            newLockingScript = orderedContractOutputs.get(0).scriptHex();
            continuationIndex = 0;
            continuationSats = orderedContractOutputs.get(0).satoshis();
        }

        // Extra contract inputs (merge / swap / any multi-input covenant),
        // hoisted above funding coin-selection (N-294) so its outpoints can
        // also be excluded from the funding candidates below. Empty in the
        // single-input case, where everything here is a no-op.
        List<UTXO> extraContractUtxos = options == null || options.additionalContractInputs == null
            ? List.of() : options.additionalContractInputs;

        // Funding from the signer's P2PKH UTXOs (largest-first selection).
        // Stateless OP_PUSH_TX contracts also need a fee source because
        // the contract input typically forwards all sats to a continuation
        // or back to a P2PKH output.
        String funderAddress = fundingSigner.address();
        List<UTXO> all = provider.listUtxos(funderAddress);
        List<UTXO> additional = new ArrayList<>();
        // Never fund with an outpoint this tx already spends as a contract
        // input (the primary, or any additionalContractInputs — N-294/F-045:
        // a merge's second token UTXO listed at the same address was picked
        // as a P2PKH funding input too, spending one outpoint twice).
        for (UTXO u : all) {
            boolean isCurrent = u.txid().equals(currentUtxo.txid()) && u.outputIndex() == currentUtxo.outputIndex();
            boolean isExtra = extraContractUtxos.stream()
                .anyMatch(x -> x.txid().equals(u.txid()) && x.outputIndex() == u.outputIndex());
            if (!isCurrent && !isExtra) {
                additional.add(u);
            }
        }

        long feeRate = provider.getFeeRate();
        // N-425 (TS parity): the change OUTPUT pays options.changeAddress (default the
        // signer), and the covenant's _changePKH is hash160(options.changePubKey, default
        // the signer's key). They are independent options, exactly as in TS; the covenant
        // rebuilds the change output from _changePKH, so the spend is valid only when both
        // name the same key.
        String changeAddress = (options != null && options.changeAddress != null)
            ? options.changeAddress : funderAddress;
        String changePkhHex = null;
        if (methodNeedsChange && options != null && options.fundingSigner != null && options.changePubKey == null) {
            // F-0072: the caller named who gets the change, and the covenant pays it to
            // that pubkey hash: 76a914<pkh>88ac.
            changePkhHex = ScriptUtils.buildP2PKHScript(changeAddress).substring(6, 46);
        } else if (methodNeedsChange) {
            byte[] changePubKey = (options != null && options.changePubKey != null)
                ? ScriptUtils.hexToBytes(options.changePubKey) : signer.pubKey();
            byte[] pkhBytes = Hash160.hash160(changePubKey);
            changePkhHex = ScriptUtils.bytesToHex(pkhBytes);
            // N-426: refuse before any signing/broadcast when the explicit change address is
            // not the key the covenant's _changePKH enforces.
            if (options != null && options.changeAddress != null && !options.changeAddress.isEmpty()
                && !ScriptUtils.buildP2PKHScript(options.changeAddress)
                    .equals(ScriptUtils.buildP2PKHScript(changePkhHex))) {
                throw new IllegalArgumentException(
                    ScriptUtils.changeAddressMismatchMessage(options.changeAddress));
            }
        }

        // Code-separator-aware sighash subscript for the contract input
        // (and also the scriptCode used inside the BIP-143 preimage that
        // OP_PUSH_TX hashes). For stateful contracts the compiler emits
        // an OP_CODESEPARATOR; everything before it is excluded from the
        // sighash subscript.
        int methodIndex = findPublicMethodIndex(methodName);
        int codeSepIdx = getCodeSepIndex(methodIndex);
        String fullScriptHex = currentUtxo.scriptHex();
        String sighashSubscript = codeSepIdx >= 0
            ? subscriptAfterCodeSep(fullScriptHex, codeSepIdx)
            : fullScriptHex;

        // The BIP-143 preimage placeholder MUST be the length the real preimage
        // will be, because both layout passes below fix the change output — and
        // therefore the fee — from the size of the unlock they are handed, and
        // the real preimage is spliced in afterwards with no further layout. A
        // fixed 181-byte stand-in encodes a 24-byte scriptCode; a real contract's
        // scriptCode is its own (post-OP_CODESEPARATOR) locking script, so the
        // tx broadcast was hundreds of bytes larger than the one the fee was
        // computed for and under-paid the miner. The length is fully determined
        // by the scriptCode — every other BIP-143 field is fixed-width — so
        // sizing it here makes the layout byte-exact.
        String preimagePlaceholder = "00".repeat(bip143PreimageLen(sighashSubscript));

        // extraContractUtxos is declared above (hoisted for the funding
        // filter, N-294). Each carries its OWN args, its own auto-signed Sig
        // slots and its own BIP-143 preimage bound to its own outpoint; only
        // the SDK-side layout is shared. Empty in the single-input case,
        // where everything below is a no-op and the built tx is byte-for-byte
        // unchanged.
        List<List<Object>> perInputArgs = options == null ? null : options.additionalContractInputArgs;
        if (perInputArgs != null && perInputArgs.size() > extraContractUtxos.size()) {
            throw new IllegalArgumentException(
                "RunarContract.call(" + methodName + "): additionalContractInputArgs has "
                    + perInputArgs.size() + " entr" + (perInputArgs.size() == 1 ? "y" : "ies")
                    + " but additionalContractInputs has " + extraContractUtxos.size()
                    + ". Each arg list overrides the args for the input at the same index; "
                    + "extra lists would be silently dropped.");
        }

        // Per-input resolved args and the Sig slots to sign for each.
        List<List<Object>> extraResolved = new ArrayList<>();
        List<List<Integer>> extraSigIndices = new ArrayList<>();
        List<RunarArtifact.ABIParam> userParamsForExtra = userParams(m, isStateful);
        for (int i = 0; i < extraContractUtxos.size(); i++) {
            boolean inheritsPrimaryArgs = !(perInputArgs != null && i < perInputArgs.size()
                && perInputArgs.get(i) != null);
            List<Object> baseArgs = inheritsPrimaryArgs
                ? userArgsOf(resolved, userParamsForExtra.size())
                : perInputArgs.get(i);
            if (baseArgs.size() != userParamsForExtra.size()) {
                throw new IllegalArgumentException(
                    "RunarContract.call(" + methodName + "): additionalContractInputArgs[" + i
                        + "] has " + baseArgs.size() + " args, method expects "
                        + userParamsForExtra.size());
            }
            List<Object> r = new ArrayList<>(baseArgs);
            // N-292: `resolved` already carries 72-byte zero placeholders in
            // the primary's auto-sign slots (planCall), so the null test below
            // never fired for an inherited arg list and this input was
            // broadcast with an all-zero Sig. Those slots are exactly
            // `sigIndices`; re-null them so they are signed for THIS input.
            if (inheritsPrimaryArgs) {
                for (int idx : sigIndices) r.set(idx, null);
            }
            List<Integer> sigs = new ArrayList<>();
            for (int j = 0; j < userParamsForExtra.size(); j++) {
                RunarArtifact.ABIParam p = userParamsForExtra.get(j);
                // N-296: an auto-sign slot (one of the primary's sigIndices) is
                // signed for THIS input even when the per-input args carry an
                // explicit value there (TS reference overwrites it).
                if ("Sig".equals(p.type()) && (r.get(j) == null || sigIndices.contains(j))) {
                    sigs.add(j);
                    r.set(j, "00".repeat(72));
                } else if ("PubKey".equals(p.type()) && r.get(j) == null) {
                    r.set(j, ScriptUtils.bytesToHex(signer.pubKey()));
                } else if (!isStateful && "SigHashPreimage".equals(p.type()) && r.get(j) == null) {
                    r.set(j, "00".repeat(181)); // buildPushTxUnlock overwrites it
                } else if (isAutoPrevoutsParam(p, r.get(j))) {
                    r.set(j, "00".repeat(36 * (1 + extraContractUtxos.size() + 1)));
                } else {
                    rejectUnresolvableNullArg(
                        "RunarContract.call(additionalContractInputArgs[" + i + "])", p, j, r.get(j));
                }
                // F-0162: numeric / boolean args take native values, and no
                // null survives auto-resolution (it would be encoded as "null").
                String problem = typedArgProblem(p.type(), r.get(j), true);
                if (problem != null) {
                    throw new IllegalArgumentException("RunarContract.call(additionalContractInputArgs[" + i
                        + "]): method '" + methodName + "' arg '" + p.name() + "' (" + p.type() + ") " + problem);
                }
            }
            extraResolved.add(r);
            extraSigIndices.add(sigs);
        }

        // Sighash subscript for each extra input, from ITS OWN locking script.
        List<String> extraSubscripts = new ArrayList<>();
        for (UTXO u : extraContractUtxos) {
            extraSubscripts.add(codeSepIdx >= 0
                ? subscriptAfterCodeSep(u.scriptHex(), codeSepIdx)
                : u.scriptHex());
        }

        // `allPrevouts` is 36 bytes PER INPUT, and its real value is only known
        // after coin selection — but it is spliced in after the layout passes
        // have already fixed the change output. So its stand-in has to be the
        // right LENGTH going in, exactly like the BIP-143 preimage above. A
        // fixed guess of "contract + extras + one funding input" under-sizes
        // every call that needs more than one funding coin: with 5 funding
        // inputs the two unlocks are 288 bytes short and the tx under-pays.
        // Converge on the real count by laying out, reading back how many
        // funding inputs were actually selected, and re-sizing.
        List<Integer> prevoutsIdx = prevoutsIndices(userParamsForExtra);
        int assumedInputs = 1 + extraContractUtxos.size() + 1;
        if (!prevoutsIdx.isEmpty()) {
            boolean converged = false;
            for (int attempt = 0; attempt < 4 && !converged; attempt++) {
                setPrevoutsPlaceholder(resolved, extraResolved, prevoutsIdx, assumedInputs);
                String probeUnlock = buildPushTxUnlock(
                    m, methodName, resolved, "00".repeat(72),
                    methodNeedsChange ? changePkhHex : null,
                    0L, methodNeedsNewAmount, newSats, preimagePlaceholder, intentWitnessHex);
                List<TransactionBuilder.ContractInput> probeExtras = buildExtraInputPlaceholders(
                    m, methodName, extraContractUtxos, extraResolved, extraSubscripts,
                    methodNeedsChange ? changePkhHex : null, 0L, methodNeedsNewAmount, newSats,
                    intentWitnessHex);
                TransactionBuilder.CallTxResult probe = orderedContractOutputs != null
                    ? TransactionBuilder.buildCallTransactionFullOrdered(
                        currentUtxo, probeUnlock, orderedContractOutputs,
                        dataOutputs, additional, changeAddress, feeRate, locktime, probeExtras)
                    : TransactionBuilder.buildCallTransactionFull(
                        currentUtxo, probeUnlock, newLockingScript, newSats,
                        dataOutputs, additional, changeAddress, feeRate, locktime, probeExtras);
                int actualInputs = 1 + extraContractUtxos.size() + probe.fundingUtxos().size();
                if (actualInputs == assumedInputs) converged = true;
                else assumedInputs = actualInputs;
            }
            if (!converged) {
                // Fail closed rather than broadcast a transaction whose fee was
                // computed for a different size than the one it ships.
                throw new IllegalStateException(
                    "RunarContract.call(" + methodName + "): could not settle the input count "
                        + "for the auto-computed 'allPrevouts' argument (last estimate "
                        + assumedInputs + "). Pass an explicit allPrevouts value, or reduce "
                        + "the number of funding UTXOs in play.");
            }
        }

        // First pass: build a placeholder unlock so we can size the tx,
        // estimate the fee, lay out outputs, and compute the change
        // amount that will be embedded in the real unlock.
        String placeholderUnlock = buildPushTxUnlock(
            m, methodName, resolved, /*opPushTxSigHex*/ "00".repeat(72),
            methodNeedsChange ? changePkhHex : null,
            /*changeAmount*/ 0L, methodNeedsNewAmount, newSats,
            /*preimageHex*/ preimagePlaceholder,
            intentWitnessHex
        );

        // Correctly-sized placeholder unlocks for the extra inputs, so the fee
        // covers their bytes too.
        List<TransactionBuilder.ContractInput> extraInputs = buildExtraInputPlaceholders(
            m, methodName, extraContractUtxos, extraResolved, extraSubscripts,
            methodNeedsChange ? changePkhHex : null, 0L, methodNeedsNewAmount, newSats,
            intentWitnessHex);

        // Thread CallOptions.locktime so contracts asserting
        // extractLocktime(preimage) can succeed. 0 → legacy. The rebuild path
        // below must honor the same value or its preimage would mismatch the
        // final on-chain tx.
        TransactionBuilder.CallTxResult firstPass = orderedContractOutputs != null
            ? TransactionBuilder.buildCallTransactionFullOrdered(
                currentUtxo, placeholderUnlock, orderedContractOutputs,
                dataOutputs, additional, changeAddress, feeRate, locktime, extraInputs
            )
            : TransactionBuilder.buildCallTransactionFull(
                currentUtxo, placeholderUnlock, newLockingScript, newSats,
                dataOutputs, additional, changeAddress, feeRate, locktime, extraInputs
            );
        long changeAmount = firstPass.changeAmount();

        // Second pass: rebuild the unlock with the (now-known) change
        // amount, then re-lay out the tx. The unlock size may change a
        // few bytes between passes when the change amount's
        // script-number encoding crosses a length boundary, so we run
        // through the layout once more.
        String secondPassUnlock = buildPushTxUnlock(
            m, methodName, resolved, /*opPushTxSigHex*/ "00".repeat(72),
            methodNeedsChange ? changePkhHex : null,
            changeAmount, methodNeedsNewAmount, newSats,
            /*preimageHex*/ preimagePlaceholder,
            intentWitnessHex
        );
        // Every extra contract input's unlock carries _changeAmount too, so it
        // grows exactly like the primary's. Re-size them with the same change
        // amount, or the fee is computed for a tx smaller than the one shipped.
        List<TransactionBuilder.ContractInput> secondPassExtras = buildExtraInputPlaceholders(
            m, methodName, extraContractUtxos, extraResolved, extraSubscripts,
            methodNeedsChange ? changePkhHex : null, changeAmount, methodNeedsNewAmount, newSats,
            intentWitnessHex);
        TransactionBuilder.CallTxResult secondPass = orderedContractOutputs != null
            ? TransactionBuilder.buildCallTransactionFullOrdered(
                currentUtxo, secondPassUnlock, orderedContractOutputs,
                dataOutputs, additional, changeAddress, feeRate, locktime, secondPassExtras
            )
            : TransactionBuilder.buildCallTransactionFull(
                currentUtxo, secondPassUnlock, newLockingScript, newSats,
                dataOutputs, additional, changeAddress, feeRate, locktime, secondPassExtras
            );
        long finalChangeAmount = secondPass.changeAmount();
        RawTx tx = secondPass.tx();
        if (terminalMethod && finalChangeAmount <= 0 && dataOutputs.isEmpty()) {
            // F-1345: with no change the tx would have no output at all.
            throw new IllegalStateException(
                "RunarContract.call(" + methodName + "): insufficient funds: the inputs of this terminal "
                    + "method do not cover the fee, so nothing would be returned. Fund the signer "
                    + "address (or pass fundingSigner) and call again.");
        }

        // Funding inputs actually placed on the tx (issue #133): the builder
        // coin-selects the smallest largest-first set that covers outputs + fee,
        // so sign THOSE — not the whole swept wallet. Iterating the full sweep
        // both over-signs and (when selected < swept) indexes past the tx's
        // inputs. Cap the funding-input count when maxFundingInputs is set:
        // selection is minimal, so exceeding the cap means outputs + fee cannot
        // be covered within the budget — fail loudly instead of broadcasting an
        // underfunded tx.
        List<UTXO> usedFunding = secondPass.fundingUtxos();
        if (maxFundingInputs != null && usedFunding.size() > maxFundingInputs) {
            throw new IllegalStateException(
                "RunarContract.call(" + methodName + "): funding requires "
                    + usedFunding.size() + " input(s) but maxFundingInputs="
                    + maxFundingInputs + ". Increase maxFundingInputs, use larger UTXOs, "
                    + "or consolidate.");
        }

        // Sequence (issue #131): an all-0xffffffff input set makes nLockTime a
        // consensus no-op. When a non-zero locktime is set, default every input
        // to 0xfffffffe (non-final) so the locktime is actually enforced.
        // Explicit options.sequence always wins. Set BEFORE the OP_PUSH_TX
        // preimage / BIP-143 sighashes are computed so they cover the final
        // sequences.
        tx.setAllSequences(resolveInputSequence(optLocktime, optSequence));
        tx.version = m.callTxVersion();

        // Compute the OP_PUSH_TX (k=1, d=1) signature + the preimage now
        // that the tx layout is settled. The on-chain script re-derives
        // the same sighash from the spliced preimage and verifies the
        // signature against G; if either differs by a single byte the
        // node rejects the spend.
        // Issue #123: build the covenant preimage + derived signature under the
        // method's declared @sighash mode (default 0x41 = ALL|FORKID). The mode
        // drives both which BIP-143 fields are zeroed and the appended flag byte.
        int methodSigHash = m.sigHashType() != null ? m.sigHashType() : OpPushTx.SIGHASH_ALL_FORKID;

        // The input set is now final, so the auto-computed `allPrevouts` value
        // exists. Fill it in every arg list — the primary input's and each
        // extra input's — BEFORE any preimage or signature is derived, since
        // they all commit to these bytes. Same length as the stand-in whenever
        // the funding estimate held; when it did not, the layout below still
        // reflects the real bytes because the unlocks are rebuilt from here.
        if (!prevoutsIdx.isEmpty()) {
            String prevouts = allPrevoutsHex(tx);
            for (int idx : prevoutsIdx) {
                resolved.set(idx, prevouts);
                for (List<Object> r : extraResolved) r.set(idx, prevouts);
            }
        }

        byte[] preimage = OpPushTx.preimage(
            tx, 0, ScriptUtils.hexToBytes(sighashSubscript),
            currentUtxo.satoshis(), methodSigHash
        );
        // N-253: no OP_PUSH_TX signature is computed -- buildPushTxUnlock pushes
        // none (BUG-100), so the preimage is all the covenant input needs.

        // The digests the primary input's Sig slots are signed over (by the
        // caller: call() signs them in-process, prepareCall publishes them).
        List<byte[]> userSighashes = userSighashes(
            tx, 0, m, sigIndices, fullScriptHex, sighashSubscript, currentUtxo.satoshis());

        // Placeholder-Sig unlock; the final one is spliced in by finishPushTx.
        String finalUnlock = buildPushTxUnlock(
            m, methodName, resolved,
            /*opPushTxSigHex*/ "",
            methodNeedsChange ? changePkhHex : null,
            finalChangeAmount, methodNeedsNewAmount, newSats,
            ScriptUtils.bytesToHex(preimage),
            intentWitnessHex
        );
        tx.setUnlockingScript(0, finalUnlock);

        // Each extra contract input gets its own unlock: its own BIP-143
        // preimage (bound to ITS outpoint via inputIndex and to its own
        // scriptCode), its own OP_PUSH_TX signature, and its own Sig args
        // signed against its own sighash. Sharing input 0's unlock would make
        // every covenant after the first verify the wrong outpoint.
        for (int i = 0; i < extraContractUtxos.size(); i++) {
            int inputIdx = 1 + i;
            UTXO u = extraContractUtxos.get(i);
            String subscript = extraSubscripts.get(i);
            byte[] extraPreimage = OpPushTx.preimage(
                tx, inputIdx, ScriptUtils.hexToBytes(subscript), u.satoshis(), methodSigHash);
            List<Object> r = extraResolved.get(i);
            List<Integer> sigs = extraSigIndices.get(i);
            if (!sigs.isEmpty()) {
                List<byte[]> extraSighashes =
                    userSighashes(tx, inputIdx, m, sigs, u.scriptHex(), subscript, u.satoshis());
                for (int k = 0; k < sigs.size(); k++) {
                    byte[] der = signer.sign(extraSighashes.get(k), null);
                    r.set(sigs.get(k), ScriptUtils.bytesToHex(der)
                        + String.format("%02x", USER_SIG_HASH));
                }
            }
            tx.setUnlockingScript(inputIdx, buildPushTxUnlock(
                m, methodName, r, /*opPushTxSigHex*/ "",
                methodNeedsChange ? changePkhHex : null,
                finalChangeAmount, methodNeedsNewAmount, newSats,
                ScriptUtils.bytesToHex(extraPreimage),
                intentWitnessHex));
        }

        // Sign each P2PKH funding input (after the contract inputs). Signed by
        // fundingSigner (issue #134); the method's own Sig args stay with the
        // connected signer. Only the coin-selected funding inputs are on the tx
        // (issue #133), so iterate those.
        for (int i = 0; i < usedFunding.size(); i++) {
            int inputIdx = 1 + extraContractUtxos.size() + i;
            UTXO u = usedFunding.get(i);
            byte[] fundSighash = tx.sighashBIP143(
                inputIdx, u.scriptHex(), u.satoshis(), RawTx.SIGHASH_ALL_FORKID
            );
            byte[] der = fundingSigner.sign(fundSighash, null);
            String fundSigHex = ScriptUtils.bytesToHex(der)
                + String.format("%02x", RawTx.SIGHASH_ALL_FORKID);
            String fundUnlock = ScriptUtils.encodePushData(fundSigHex)
                + ScriptUtils.encodePushData(ScriptUtils.bytesToHex(fundingSigner.pubKey()));
            tx.setUnlockingScript(inputIdx, fundUnlock);
        }

        // The state continuation is normally output 0, but a method that
        // also calls this.addRawOutput(...) (finding G1) can push raw
        // outputs ahead of it — track it at its real source-order index and
        // its real sats (which may legitimately be 0). The no-raw path
        // keeps index 0 / newSats unchanged.
        int contIdx = orderedContractOutputs != null ? continuationIndex : 0;
        return new PushTxLayout(
            tx, resolved, userSighashes, methodSigHash,
            ScriptUtils.bytesToHex(preimage),
            methodNeedsChange ? changePkhHex : null,
            finalChangeAmount, methodNeedsNewAmount, newSats,
            newLockingScript, contIdx, continuationSats, intentWitnessHex, isStateful
        );
    }

    /**
     * F-0071: terminalOutputs leave no change, so the rest of the inputs is
     * miner fee. Refuse a fee far above the estimate before a funding input is
     * signed.
     */
    private static void refuseHighTerminalFee(
        String methodName, RawTx tx, int fundingInputs, long fee, CallOptions options, Provider provider
    ) {
        if (fee <= FeeEstimator.TERMINAL_FEE_FLOOR_SATS || (options != null && options.allowHighFee)) return;
        // The fee and funding inputs are still unsigned: 41 of their 148 bytes are in the tx.
        int sizeBytes = tx.toHex().length() / 2 + fundingInputs * (FeeEstimator.P2PKH_INPUT_SIZE - 41);
        long bound = FeeEstimator.terminalFeeBound(sizeBytes, provider.getFeeRate());
        if (fee <= bound) return;
        throw new IllegalArgumentException(
            "RunarContract.call(" + methodName + "): refusing to pay " + fee + " sats as miner fee; the limit "
                + "for this " + sizeBytes + "-byte transaction is " + bound + " sats. A call with terminalOutputs "
                + "has no change output, so all input value above the outputs is fee. Add an output for the "
                + "surplus, use smaller fee or funding coins, or set allowHighFee to pay it.");
    }

    /**
     * Terminal call path. The contract is fully spent: the tx has the
     * contract UTXO as its first signed input (plus any caller-supplied
     * funding UTXOs as P2PKH inputs), the outputs are exactly the
     * caller-supplied {@link CallOptions#terminalOutputs}, and there is
     * no continuation and no change. Fee comes implicitly from the
     * difference between input value and output value.
     *
     * <p>For stateful contracts this still runs the OP_PUSH_TX two-pass
     * convergence — the on-chain script enforces the BIP-143 preimage
     * regardless of whether a continuation is produced. For stateless
     * contracts (or stateful methods without {@code _changePKH}) this
     * just signs Sig placeholders and broadcasts.
     */
    private CallOutcome callTerminal(
        RunarArtifact.ABIMethod m,
        String methodName,
        List<Object> resolved,
        List<Integer> sigIndices,
        boolean methodNeedsChange,
        boolean methodNeedsNewAmount,
        boolean needsOpPushTx,
        boolean isStateful,
        boolean parentStateful,
        List<CallOptions.TerminalOutput> terminalOutputs,
        List<UTXO> fundingUtxos,
        Provider provider,
        Signer signer,
        int locktime,
        CallOptions options
    ) {
        // Funding (and terminal fee) inputs are signed by fundingSigner when set
        // (issue #134); the method's own Sig args stay with the connected signer.
        Signer fundingSigner = (options != null && options.fundingSigner != null)
            ? options.fundingSigner : signer;
        Integer optSequence = options != null ? options.sequence : null;
        Integer optLocktime = options != null ? options.locktime : null;
        long termSequence = resolveInputSequence(optLocktime, optSequence);

        // Fee input (issue #118): a single plain P2PKH UTXO added to the
        // terminal tx purely to pay the miner fee. A true terminal method pays
        // out the full contract balance, so fee would be 0 and ARC rejects; the
        // covenant asserts its exact output set, so no change output can absorb a
        // fee. The fee input is added BEFORE the OP_PUSH_TX preimage (so
        // hashPrevouts covers it) and consumed entirely as fee — no change
        // output. Reconciled with the existing terminal funding mechanism by
        // prepending it to the funding list so it sits at input index 1 (right
        // after the primary contract input) and is signed like any funding
        // input (with fundingSigner).
        UTXO feeUtxo = options != null ? options.feeUtxo : null;
        List<UTXO> effectiveFunding = new ArrayList<>();
        if (feeUtxo != null) effectiveFunding.add(feeUtxo);
        effectiveFunding.addAll(fundingUtxos);

        // Pre-resolve intent-intrinsic witness hex. Throws
        // WitnessValueMissingError BEFORE any signing / broadcast.
        String intentWitnessHex = buildIntentWitnessHex(m);

        // parentStateful pulls a zero-mutable-field StatefulSmartContract into
        // the OP_PUSH_TX / codesep-aware path so the terminal user checkSig
        // signs the trimmed subscript (issue #44).
        // (needsOpPushTx comes from planCall, which saw the caller's null args.)
        long contractSats = currentUtxo.satoshis();

        // Resolve user-facing outputs into hex-encoded scripts. Throws if
        // any entry has neither address nor scriptHex (validated in
        // TerminalOutput's compact constructor).
        record OutEntry(long sats, String scriptHex) {}
        List<OutEntry> outs = new ArrayList<>();
        long termOutSats = 0;
        for (CallOptions.TerminalOutput t : terminalOutputs) {
            long s = t.satoshis().longValueExact();
            outs.add(new OutEntry(s, t.resolveScriptHex()));
            termOutSats += s;
        }

        // Sanity: contract balance + funding (incl. any feeUtxo) must cover
        // output sum. The surplus over outputs becomes the miner fee.
        long fundingSats = 0;
        for (UTXO fu : effectiveFunding) fundingSats += fu.satoshis();
        if (contractSats + fundingSats < termOutSats) {
            throw new IllegalStateException(
                "RunarContract.call: terminal outputs (" + termOutSats
                    + " sats) exceed contract balance (" + contractSats
                    + ") + funding (" + fundingSats + ")"
            );
        }

        // Build a tx layout: contract input + funding inputs (feeUtxo first, at
        // index 1) + terminal outputs. The unlocking script for the contract
        // input is sized up front (placeholder for stateful, real for
        // stateless+no-Sig) so OP_PUSH_TX preimage / Sig sighashes can be
        // computed against the final tx bytes. Input sequences are set for
        // issue #131 (non-final when a non-zero locktime is enforced).
        java.util.function.Supplier<RawTx> buildTx = () -> {
            RawTx t = new RawTx();
            t.version = m.callTxVersion();
            // Terminal calls (auction close/claim/withdraw) typically assert
            // extractLocktime(preimage) >= deadline. Default 0 preserves legacy
            // behavior for contracts that don't check locktime.
            t.locktime = locktime;
            t.addInput(currentUtxo.txid(), currentUtxo.outputIndex(), "");
            for (UTXO fu : effectiveFunding) {
                t.addInput(fu.txid(), fu.outputIndex(), "");
            }
            for (OutEntry o : outs) {
                t.addOutput(o.sats(), o.scriptHex());
            }
            t.setAllSequences(termSequence);
            return t;
        };

        String contractUnlock;
        String preimageHex = null;

        // Issue #123: the terminal method's declared @sighash mode (default 0x41).
        int methodSigHash = m.sigHashType() != null ? m.sigHashType() : OpPushTx.SIGHASH_ALL_FORKID;

        if (isStateful || needsOpPushTx) {
            // Code-separator-aware sighash subscript for the contract input.
            int methodIndex = findPublicMethodIndex(methodName);
            int codeSepIdx = getCodeSepIndex(methodIndex);
            String fullScriptHex = currentUtxo.scriptHex();
            String sighashSubscript = codeSepIdx >= 0
                ? subscriptAfterCodeSep(fullScriptHex, codeSepIdx)
                : fullScriptHex;

            // Pass 1: placeholder unlock so we can compute the preimage
            // against a tx with the correct output layout.
            String placeholderUnlock = buildPushTxUnlock(
                m, methodName, resolved, "00".repeat(72),
                methodNeedsChange ? "00".repeat(20) : null,
                /*changeAmount*/ 0L, methodNeedsNewAmount, /*newSats*/ 0L,
                "00".repeat(181),
                intentWitnessHex
            );
            RawTx tx = buildTx.get();
            tx.setUnlockingScript(0, placeholderUnlock);
            byte[] preimage = OpPushTx.preimage(
                tx, 0, ScriptUtils.hexToBytes(sighashSubscript),
                contractSats, methodSigHash
            );
            // N-253: no OP_PUSH_TX signature is computed (none is pushed, BUG-100).
            preimageHex = ScriptUtils.bytesToHex(preimage);

            // Sign Sig placeholders against the same code-separator-aware
            // sighash the contract input enforces (D25: user Sigs are ALL|FORKID, USER_SIG_HASH).
            if (!sigIndices.isEmpty()) {
                List<byte[]> userSighashes =
                    userSighashes(tx, 0, m, sigIndices, fullScriptHex, sighashSubscript, contractSats);
                for (int i = 0; i < sigIndices.size(); i++) {
                    byte[] der = signer.sign(userSighashes.get(i), null);
                    String sigHex = ScriptUtils.bytesToHex(der)
                        + String.format("%02x", USER_SIG_HASH);
                    resolved.set(sigIndices.get(i), sigHex);
                }
            }

            contractUnlock = buildPushTxUnlock(
                m, methodName, resolved, /*opPushTxSigHex*/ "",
                /*changePkhHex (terminal: no change)*/ null,
                /*changeAmount*/ 0L, methodNeedsNewAmount, /*newSats*/ 0L,
                preimageHex,
                intentWitnessHex
            );
        } else {
            // Pure stateless terminal — sign each Sig against the
            // contract-input sighash on the final tx layout.
            String placeholderUnlock = buildUnlockingScript(m, resolved, intentWitnessHex);
            RawTx tx = buildTx.get();
            tx.setUnlockingScript(0, placeholderUnlock);
            if (!sigIndices.isEmpty()) {
                List<byte[]> userSighashes = userSighashes(
                    tx, 0, m, sigIndices, currentUtxo.scriptHex(), currentUtxo.scriptHex(), contractSats);
                for (int i = 0; i < sigIndices.size(); i++) {
                    byte[] der = signer.sign(userSighashes.get(i), null);
                    String sigHex = ScriptUtils.bytesToHex(der)
                        + String.format("%02x", USER_SIG_HASH);
                    resolved.set(sigIndices.get(i), sigHex);
                }
            }
            contractUnlock = buildUnlockingScript(m, resolved, intentWitnessHex);
        }

        RawTx finalTx = buildTx.get();
        finalTx.setUnlockingScript(0, contractUnlock);

        refuseHighTerminalFee(methodName, finalTx, effectiveFunding.size(),
            contractSats + fundingSats - termOutSats, options, provider);

        // Sign each funding input (feeUtxo first, at index 1 — issue #118),
        // signed by fundingSigner (issue #134). Each P2PKH BIP-143 sighash
        // covers only hashPrevouts / hashOutputs / its own outpoint — NOT input
        // 0's scriptSig — so it stays valid regardless of the covenant unlock.
        for (int i = 0; i < effectiveFunding.size(); i++) {
            int inputIdx = 1 + i;
            UTXO fu = effectiveFunding.get(i);
            byte[] fundSighash = finalTx.sighashBIP143(
                inputIdx, fu.scriptHex(), fu.satoshis(), RawTx.SIGHASH_ALL_FORKID
            );
            byte[] der = fundingSigner.sign(fundSighash, null);
            String fundSigHex = ScriptUtils.bytesToHex(der)
                + String.format("%02x", RawTx.SIGHASH_ALL_FORKID);
            String fundUnlock = ScriptUtils.encodePushData(fundSigHex)
                + ScriptUtils.encodePushData(ScriptUtils.bytesToHex(fundingSigner.pubKey()));
            finalTx.setUnlockingScript(inputIdx, fundUnlock);
        }

        String txHex = finalTx.toHex();
        String txid = provider.broadcastRaw(txHex);
        this.currentUtxo = null;
        return new CallOutcome(txid, txHex, null);
    }

    /**
     * Builds a full OP_PUSH_TX-style unlocking script:
     *   [_codePart] user_args [_changePKH _changeAmount]
     *   [_newAmount] preimage [methodSelector]
     *
     * <p>BUG-100 fix: no OP_PUSH_TX signature is pushed — it is derived
     * on-chain from the preimage (see codegen emitCheckPreimageBinding).
     *
     * <p>{@code changePkhHex} may be {@code null} when the method does
     * not need a change PKH; same for {@code methodNeedsNewAmount}.
     */
    private String buildPushTxUnlock(
        RunarArtifact.ABIMethod m,
        String methodName,
        List<Object> userArgs,
        String opPushTxSigHex,
        String changePkhHex,
        long changeAmount,
        boolean methodNeedsNewAmount,
        long newSatoshis,
        String preimageHex,
        String intentWitnessHex
    ) {
        StringBuilder sb = new StringBuilder();

        // _codePart push. New artifacts carry the authoritative usesCodePart
        // flag — true for continuation builders AND terminal var-length-state
        // readers (issue #100). Older artifacts omit it; fall back to the
        // legacy rule (codePart iff change, i.e. changePkhHex present).
        boolean usesCodePart = m.usesCodePart() != null ? m.usesCodePart() : (changePkhHex != null);
        if (usesCodePart) {
            sb.append(ScriptUtils.encodePushData(getCodePartHex()));
        }

        // BUG-100 fix: the OP_PUSH_TX signature is now derived on-chain from the
        // preimage (see codegen emitCheckPreimageBinding), so NO signature is
        // pushed here — the unlocking script carries only _codePart (if needed)
        // and the preimage. The opPushTxSigHex parameter is retained for
        // call-site compatibility but ignored.

        // User args (already resolved).
        //
        // F-0147: when the contract is not isStateful (a zero-mutable-field
        // StatefulSmartContract, or a stateless method taking txPreimage),
        // the SigHashPreimage param is a user-visible ABI slot, not one the
        // SDK hides. The preimage goes into THAT slot, once, exactly as the
        // TS SDK does (resolvedArgs[preimageIndex] = preimage). Pushing the
        // slot's caller value and then appending the preimage again put an
        // extra item (a null slot even encoded as the non-hex "02null") on
        // the stack and made the method unspendable.
        boolean preimageInSlot = false;
        for (int i = 0; i < userArgs.size(); i++) {
            Object arg = userArgs.get(i);
            String type = i < m.params().size() ? m.params().get(i).type() : "ByteString";
            if (!artifact.isStateful() && "SigHashPreimage".equals(type)) {
                sb.append(ScriptUtils.encodePushData(preimageHex));
                preimageInSlot = true;
                continue;
            }
            sb.append(ContractScript.encodeConstructorArg(arg, type));
        }

        // _changePKH + _changeAmount
        if (changePkhHex != null) {
            sb.append(StateSerializer.encodeChangePkh(changePkhHex));
            sb.append(ContractScript.encodeConstructorArg(java.math.BigInteger.valueOf(changeAmount), "bigint"));
        }

        // _newAmount
        if (methodNeedsNewAmount) {
            sb.append(ContractScript.encodeConstructorArg(java.math.BigInteger.valueOf(newSatoshis), "bigint"));
        }

        // Preimage push (stateful layout: after the change/newAmount slots).
        if (!preimageInSlot) {
            sb.append(ScriptUtils.encodePushData(preimageHex));
        }

        // Intent-intrinsic witness pushes (`_prevOutScript_*` then
        // `_serialisedOutputs`, ABI order). Empty when the method has no
        // auto-injected intent params.
        if (intentWitnessHex != null && !intentWitnessHex.isEmpty()) {
            sb.append(intentWitnessHex);
        }

        // Method selector (only when the contract has multiple public methods).
        int publicMethodCount = countPublicMethods();
        if (publicMethodCount > 1) {
            int idx = findPublicMethodIndex(methodName);
            sb.append(ContractScript.encodeConstructorArg(
                java.math.BigInteger.valueOf(idx), "bigint"
            ));
        }

        return sb.toString();
    }

    /** Returns the code part of the locking script (everything before the last OP_RETURN). */
    private String getCodePartHex() {
        return ContractScript.extractCodePart(currentUtxo.scriptHex());
    }

    private int countPublicMethods() {
        int n = 0;
        for (RunarArtifact.ABIMethod m : artifact.abi().methods()) {
            if (m.isPublic()) n++;
        }
        return n;
    }

    /**
     * Byte length of the BIP-143 preimage for a given scriptCode. Every field
     * other than the scriptCode is fixed-width:
     *
     * <pre>
     *   4 nVersion + 32 hashPrevouts + 32 hashSequence + 36 outpoint
     * + varint(scriptCodeLen) + scriptCodeLen
     * + 8 amount + 4 nSequence + 32 hashOutputs + 4 nLocktime + 4 sighashType
     * </pre>
     *
     * so the total is exactly {@code 156 + varint + scriptCodeLen}. Used to size
     * the preimage stand-in in the call-layout passes; a stand-in of the wrong
     * length silently mis-sizes the fee (see the comment at its use site).
     *
     * @param scriptCodeHex the sighash subscript, hex-encoded
     */
    static int bip143PreimageLen(String scriptCodeHex) {
        int scriptCodeLen = scriptCodeHex.length() / 2;
        int varintLen = scriptCodeLen < 0xfd ? 1
            : scriptCodeLen <= 0xffff ? 3
            : scriptCodeLen <= 0xffffffffL ? 5 : 9;
        return 156 + varintLen + scriptCodeLen;
    }

    int findPublicMethodIndex(String methodName) {
        int i = 0;
        for (RunarArtifact.ABIMethod m : artifact.abi().methods()) {
            if (!m.isPublic()) continue;
            if (m.name().equals(methodName)) return i;
            i++;
        }
        return -1;
    }

    /**
     * F-0204 / F-0250: the {@code scriptCodeParams} separator that all of the
     * method's params of {@code paramType} share, or {@code null} when the
     * artifact records none. When they do not share one: throws if a single
     * digest cannot cover them, which for Sigs means that every path in {@code
     * scriptCodePaths} checks two parts. Otherwise a spend takes one of the
     * other paths: the result is the part they share, or {@code null} when it
     * depends on the branch, which the SDK cannot see.
     * {@code slots}, when not null, limits this to the params at these arg
     * indices (the params the SDK supplies itself come after the user's, so an
     * arg index is a param index).
     */
    private Integer recordedSeparator(RunarArtifact.ABIMethod m, String paramType, List<Integer> slots) {
        if (artifact.scriptCodeParams() == null) return null;
        java.util.Set<String> names = new java.util.HashSet<>();
        for (int i = 0; i < m.params().size(); i++) {
            RunarArtifact.ABIParam p = m.params().get(i);
            if (paramType.equals(p.type()) && (slots == null || slots.contains(i))) names.add(p.name());
        }
        Map<String, Integer> parts = new java.util.HashMap<>();
        for (RunarArtifact.ScriptCodeParam e : artifact.scriptCodeParams()) {
            if (e.method().equals(m.name()) && names.contains(e.param())) parts.put(e.param(), e.separator());
        }
        java.util.Set<Integer> separators = new java.util.HashSet<>(parts.values());
        if (separators.isEmpty()) return null;
        if (separators.size() > 1 || separators.contains(-2)) {
            if ("Sig".equals(paramType) && !separators.contains(-2) && artifact.scriptCodePaths() != null) {
                List<List<Integer>> single = artifact.scriptCodePaths().stream()
                    .filter(path -> path.method().equals(m.name()))
                    .map(path -> path.params().stream().filter(parts::containsKey).map(parts::get).distinct().toList())
                    .filter(needed -> needed.size() <= 1)
                    .distinct().toList();
                if (!single.isEmpty()) {
                    return single.size() == 1 && !single.get(0).isEmpty() ? single.get(0).get(0) : null;
                }
            }
            throw new IllegalArgumentException(
                "RunarContract: method '" + m.name() + "' checks its " + paramType + " params against more than one "
                    + "part of the locking script (before and after an OP_CODESEPARATOR), so no single digest covers "
                    + "them; refusing to build the call (F-0204)");
        }
        return separators.iterator().next();
    }

    /** Refuses a call no single digest covers, before anything is built (F-0204). */
    private void refuseUnsignable(RunarArtifact.ABIMethod m, List<Integer> sigIndices, boolean needsOpPushTx) {
        if (!sigIndices.isEmpty()) recordedSeparator(m, "Sig", sigIndices);
        if (needsOpPushTx) recordedSeparator(m, "SigHashPreimage", null);
    }

    /**
     * Byte offset, in the live script, of the separator at this position in
     * {@code codeSeparatorIndices}.
     */
    private int separatorOffset(int position) {
        if (currentUtxo != null && currentUtxo.scriptHex() != null) {
            List<Integer> realOffsets = findCodesepOffsets(codeScriptForCodesepScan());
            if (position >= 0 && position < realOffsets.size()) return realOffsets.get(position);
        } else if (artifact.codeSeparatorIndices() != null
            && position >= 0 && position < artifact.codeSeparatorIndices().size()) {
            return adjustCodeSepOffset(artifact.codeSeparatorIndices().get(position));
        }
        throw new IllegalArgumentException(
            "RunarContract: scriptCodeParams names OP_CODESEPARATOR " + position
                + ", which the script does not have (F-0204)");
    }

    /**
     * The digest (ALL|FORKID, D25) of input {@code inputIdx} for each user Sig in
     * {@code sigIndices}, over the part of {@code scriptHex} it covers: the one
     * the compiler recorded for it, else the one recorded for the others, else
     * {@code legacySubscript} (an artifact without {@code scriptCodeParams}).
     */
    private List<byte[]> userSighashes(
        RawTx tx, int inputIdx, RunarArtifact.ABIMethod m, List<Integer> sigIndices,
        String scriptHex, String legacySubscript, long satoshis
    ) {
        List<byte[]> out = new ArrayList<>(sigIndices.size());
        for (int idx : sigIndices) {
            Integer common = recordedSeparator(m, "Sig", sigIndices);
            Integer own = recordedSeparator(m, "Sig", List.of(idx));
            Integer position = own != null ? own : common;
            String part = position == null ? legacySubscript
                : position == -1 ? scriptHex : subscriptAfterCodeSep(scriptHex, separatorOffset(position));
            out.add(tx.sighashBIP143(inputIdx, part, satoshis, USER_SIG_HASH));
        }
        return out;
    }

    /**
     * Returns the byte offset of the {@code OP_CODESEPARATOR} the method's
     * covenant preimage starts after, or -1 if none is present.
     *
     * <p>F-0250: the artifact's {@code scriptCodeParams} names it. The lookup by
     * method index below is for artifacts without that field:
     * {@code codeSeparatorIndices} has one entry per emitted separator, not one
     * per method.
     *
     * <p>When the contract has a live on-chain script ({@code currentUtxo} set),
     * walk the actual script and return the true on-chain byte position. This is
     * required because a contract reconnected from chain (or deployed from real
     * constructor args) carries args already baked into the locking script — so
     * {@link #adjustCodeSepOffset} computes a shift of zero and returns the
     * wrong offset whenever the {@code OP_CODESEPARATOR} sits after constructor
     * slots that expand at deploy time (issue #42: NULLFAIL at OP_CHECKSIG for
     * terminal methods).
     *
     * <p>Falls back to the legacy template-adjusted offset for synthetic /
     * unit-test paths that have no live script available.
     */
    // Package-private (not private) so the #132 regression test can assert the
    // byte-walk behaviour directly. See RunarContractSdkFixesTest.
    int getCodeSepIndex(int methodIndex) {
        int publicIndex = 0;
        for (RunarArtifact.ABIMethod m : artifact.abi().methods()) {
            if (!m.isPublic() || publicIndex++ != methodIndex) continue;
            Integer recorded = recordedSeparator(m, "SigHashPreimage", null);
            if (recorded != null) return separatorOffset(recorded);
            break;
        }
        if (currentUtxo != null && currentUtxo.scriptHex() != null) {
            java.util.List<Integer> realOffsets =
                findCodesepOffsets(codeScriptForCodesepScan());
            if (artifact.codeSeparatorIndices() != null
                && methodIndex >= 0
                && methodIndex < artifact.codeSeparatorIndices().size()
                && methodIndex < realOffsets.size()) {
                return realOffsets.get(methodIndex);
            }
            if (artifact.codeSeparatorIndex() != null && !realOffsets.isEmpty()) {
                return realOffsets.get(0);
            }
        }

        if (artifact.codeSeparatorIndices() != null
            && methodIndex >= 0
            && methodIndex < artifact.codeSeparatorIndices().size()) {
            return adjustCodeSepOffset(artifact.codeSeparatorIndices().get(methodIndex));
        }
        if (artifact.codeSeparatorIndex() != null) {
            return adjustCodeSepOffset(artifact.codeSeparatorIndex());
        }
        return -1;
    }

    /**
     * The script the preimage param {@code param} of {@code methodName} carries
     * for a contract that is not deployed: the code part and {@code tail}, from
     * after the OP_CODESEPARATOR the method checks it at. Throws when the artifact
     * does not say which one that is. The lookup by method index is for artifacts
     * without {@code scriptCodeParams}. It can name the wrong separator when there
     * are more than one per method (stateful) or one in all (stateless).
     */
    String preimageScript(String methodName, String param, String tail) {
        int index = findPublicMethodIndex(methodName);
        if (index < 0) {
            throw new IllegalArgumentException("the artifact has no public method '" + methodName + "'");
        }
        List<RunarArtifact.ABIMethod> methods =
            artifact.abi().methods().stream().filter(RunarArtifact.ABIMethod::isPublic).toList();
        RunarArtifact.ABIMethod method = methods.get(index);
        List<Integer> slots = new ArrayList<>();
        for (int i = 0; i < method.params().size(); i++) {
            if (method.params().get(i).name().equals(param)) slots.add(i);
        }
        Integer recorded = recordedSeparator(method, "SigHashPreimage", slots);
        int limit = artifact.parentStateful() ? methods.size() : 1;
        if (recorded == null
            && ((artifact.scriptCodeParams() != null && !artifact.scriptCodeParams().isEmpty())
                || (artifact.codeSeparatorIndices() != null && artifact.codeSeparatorIndices().size() > limit))) {
            throw new IllegalArgumentException("the artifact does not record which part of the script '"
                + methodName + "' checks '" + param + "' against"
                + "; compile the contract again with a current compiler");
        }
        int separator = recorded != null ? separatorOffset(recorded) : getCodeSepIndex(index);
        return (ContractScript.renderCodePart(artifact, constructorArgs, inscription) + tail)
            .substring((separator + 1) * 2);
    }

    /**
     * The portion of the live locking script that {@link #getCodeSepIndex} is
     * allowed to byte-walk: the CODE part only.
     *
     * <p>Everything after the state {@code OP_RETURN} separator is raw state
     * data, not script — and several state field types are serialised with no
     * push prefix at all ({@link StateSerializer}: {@code int}/{@code bigint}
     * become 8 raw little-endian bytes, {@code PubKey}/{@code Sha256}/
     * {@code Point} the raw value). Walking those bytes as opcodes decodes
     * payload as script: a state byte equal to {@code 0xab} is recorded as a
     * phantom {@code OP_CODESEPARATOR}, and a byte sequence that reads as
     * {@code OP_PUSHDATA4} drives the cursor off the end of the script.
     *
     * <p>Mirrors the TS {@code _codeScript} (contract.ts {@code fromUtxo}) and
     * Go {@code codeScript} (sdk_contract.go {@code FromUtxo}) bound, including
     * the stateless carve-out: a contract with no state fields has no state
     * region, so its whole script is code.
     */
    private String codeScriptForCodesepScan() {
        String scriptHex = currentUtxo.scriptHex();
        if (!artifact.isStateful()) return scriptHex;
        return ContractScript.extractCodePart(scriptHex);
    }

    /**
     * Walks a hex-encoded script and returns the byte offsets of every
     * {@code OP_CODESEPARATOR} (0xab) that sits at a real opcode boundary
     * (i.e. not inside push-data). Correctly skips all BSV push opcodes
     * (0x01..0x4b, OP_PUSHDATA1/2/4).
     *
     * <p>Used by {@link #getCodeSepIndex} to recover the true on-chain byte
     * offsets when the in-memory constructor args don't reflect what was
     * actually baked into the locking script.
     */
    /**
     * Resolve the nSequence for a call tx's inputs (issue #131).
     *
     * <p>An all-{@code 0xffffffff} input set makes nLockTime a consensus no-op,
     * so a locktime-gated method would be script-enforced (via extractLocktime)
     * yet NOT consensus-enforced. When a non-zero locktime is set we therefore
     * default every input to {@code 0xfffffffe} (non-final, enforceable).
     * Explicit {@code sequence} always wins; with no/zero locktime we keep the
     * legacy {@code 0xffffffff}. Shared by the non-terminal and terminal build
     * sites so both stay byte-consistent.
     */
    static long resolveInputSequence(Integer locktime, Integer sequence) {
        if (sequence != null) return sequence & 0xffffffffL;
        if (locktime != null && locktime != 0) return 0xfffffffeL;
        return 0xffffffffL;
    }

    static java.util.List<Integer> findCodesepOffsets(String scriptHex) {
        java.util.List<Integer> out = new java.util.ArrayList<>();
        int off = 0;
        int n = scriptHex.length();
        while (off + 2 <= n) {
            int op = byteAt(scriptHex, off);
            int bytePos = off / 2;
            if (op == 0xab) {
                out.add(bytePos);
                off += 2;
            } else if (op >= 0x01 && op <= 0x4b) {
                off += 2 + op * 2;
            } else if (op == 0x4c) {
                if (off + 4 > n) break;
                int pushLen = byteAt(scriptHex, off + 2);
                off += 4 + pushLen * 2;
            } else if (op == 0x4d) {
                if (off + 6 > n) break;
                int lo = byteAt(scriptHex, off + 2);
                int hi = byteAt(scriptHex, off + 4);
                int pushLen = lo | (hi << 8);
                off += 6 + pushLen * 2;
            } else if (op == 0x4e) {
                if (off + 10 > n) break;
                int b0 = byteAt(scriptHex, off + 2);
                int b1 = byteAt(scriptHex, off + 4);
                int b2 = byteAt(scriptHex, off + 6);
                int b3 = byteAt(scriptHex, off + 8);
                // Widen to long: Java's int is signed, so b3 >= 0x80 makes the
                // OR result negative and walks the cursor backwards, forever or
                // past the start of the string (contract.ts uses `>>> 0` here).
                long pushLen = ((long) (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24))) & 0xffffffffL;
                // A declared push length past the script end means a malformed
                // script; stop scanning rather than skipping into nothing.
                if (pushLen > (n - off - 10) / 2) break;
                off += 10 + (int) (pushLen * 2);
            } else {
                off += 2;
            }
        }
        return out;
    }

    private static int byteAt(String hex, int pos) {
        if (pos + 2 > hex.length()) return 0;
        try {
            return Integer.parseInt(hex.substring(pos, pos + 2), 16);
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    /**
     * Adjusts a template code-separator offset to its post-substitution
     * byte position. Constructor-arg slots and earlier code-sep-index
     * slots replace 1-byte OP_0 placeholders with multi-byte pushes,
     * shifting subsequent offsets. Mirrors Go {@code adjustCodeSepOffset}.
     */
    private int adjustCodeSepOffset(int baseOffset) {
        int shift = 0;
        for (RunarArtifact.ConstructorSlot slot : artifact.constructorSlots()) {
            if (slot.byteOffset() < baseOffset) {
                String paramType = slot.paramIndex() < artifact.abi().constructor().params().size()
                    ? artifact.abi().constructor().params().get(slot.paramIndex()).type()
                    : "bigint";
                String enc = ContractScript.encodeConstructorArg(
                    ContractScript.resolveConstructorArg(artifact, constructorArgs, slot.paramIndex()), paramType
                );
                shift += enc.length() / 2 - 1;
            }
        }
        for (ContractScript.ResolvedCodeSep rs :
            ContractScript.resolvedCodeSepSlots(artifact, constructorArgs)) {
            if (rs.templateByteOffset() < baseOffset) {
                String enc = ContractScript.pushScriptNumber(
                    java.math.BigInteger.valueOf(rs.adjustedValue())
                );
                shift += enc.length() / 2 - 1;
            }
        }
        return baseOffset + shift;
    }

    /** Returns user-facing params (skips compiler-injected implicit params
     * for stateful methods and intent-intrinsic auto-injected witness params
     * for any method). Witness values come from
     * {@link #setPrevOutScript} / {@link #setSerialisedOutputs}, not from
     * the user args list. */
    /**
     * F-0593: the user-arg arity check {@link #planCall} runs, for the prepare
     * paths that do not go through it. Same message as planCall's.
     */
    private void requireUserArgCount(String api, String methodName, RunarArtifact.ABIMethod m, List<Object> args) {
        int expected = userParams(m, artifact.isStateful()).size();
        if (expected != args.size()) {
            throw new IllegalArgumentException(
                "RunarContract." + api + ": method '" + methodName + "' expects "
                    + expected + " user args, got " + args.size()
            );
        }
    }

    private static List<RunarArtifact.ABIParam> userParams(RunarArtifact.ABIMethod m, boolean isStateful) {
        List<RunarArtifact.ABIParam> out = new ArrayList<>();
        for (RunarArtifact.ABIParam p : m.params()) {
            if (isSdkSuppliedParam(p.name(), p.type(), isStateful)) continue;
            out.add(p);
        }
        return out;
    }

    /**
     * True when the SDK supplies this param itself, so it is never part of
     * the caller's args: the intent-intrinsic witnesses
     * ({@code _prevOutScript_<i>}, {@code _serialisedOutputs}) always, plus
     * the stateful continuation params ({@code SigHashPreimage},
     * {@code _changePKH}, {@code _changeAmount}, {@code _newAmount}) on
     * stateful contracts. Single source of truth for {@link #call}'s arity
     * check and the typed-wrapper codegen (F-245).
     */
    public static boolean isSdkSuppliedParam(String name, String type, boolean isStateful) {
        if (isAutoInjectedWitnessParam(name)) return true;
        return isStateful && ("SigHashPreimage".equals(type)
            || "_changePKH".equals(name) || "_changeAmount".equals(name) || "_newAmount".equals(name));
    }

    /** True if {@code paramName} is an auto-injected intent-intrinsic
     * witness param ({@code _prevOutScript_<i>} or {@code _serialisedOutputs}). */
    private static boolean isAutoInjectedWitnessParam(String paramName) {
        return paramName.startsWith("_prevOutScript_") || "_serialisedOutputs".equals(paramName);
    }

    /**
     * The one {@code ByteString} parameter name the SDK auto-computes: the
     * concatenated outpoints of every input, which a multi-input covenant
     * hashes to bind the input set. Matches Go's {@code isAutoPrevoutsParam}
     * and the TS {@code AUTO_PREVOUTS_PARAM_NAME} convention.
     */
    static final String AUTO_PREVOUTS_PARAM_NAME = "allPrevouts";

    /**
     * Does the locking script look like OR-CHECKSIG rather than genuine
     * multi-sig? Scopes the issue #106 soft warning.
     *
     * <p>ASM, not a hex substring test: {@code script.contains("9b")} matches any
     * byte pair anywhere, push data included, and even straddles two adjacent
     * opcodes' nibbles.
     *
     * <p>NEW-014: {@code ||} no longer lowers to OP_BOOLOR — it lowers to real
     * OP_IF / OP_ELSE / OP_ENDIF control flow. The NULLFAIL hazard SURVIVES that
     * change: when the FIRST branch fails, its OP_CHECKSIG has already run with a
     * non-empty signature, which is exactly what BIP146 rejects. Short-circuiting
     * removes the hazard only when the first branch succeeds, so both the legacy
     * and the branch-shaped forms must warn.
     */
    private static boolean isLikelyOrChecksig(RunarArtifact artifact) {
        String asm = artifact.asm() == null ? "" : artifact.asm().toUpperCase(java.util.Locale.ROOT);
        if (asm.isEmpty() || asm.contains("OP_CHECKMULTISIG") || !asm.contains("OP_CHECKSIG")) {
            return false;
        }
        return asm.contains("OP_BOOLOR") || asm.contains("OP_IF");
    }

    private static boolean isAutoPrevoutsParam(RunarArtifact.ABIParam param, Object value) {
        return value == null
            && "ByteString".equals(param.type())
            && AUTO_PREVOUTS_PARAM_NAME.equals(param.name());
    }

    /**
     * The first {@code n} entries of an already-resolved arg list — the user
     * params, before the compiler-injected {@code _changePKH} /
     * {@code _changeAmount} / {@code _newAmount} / {@code txPreimage} slots the
     * unlock builder appends itself. An extra contract input with no explicit
     * override reuses these.
     */
    private static List<Object> userArgsOf(List<Object> resolved, int n) {
        return new ArrayList<>(resolved.subList(0, Math.min(n, resolved.size())));
    }

    private static int extraContractInputCount(CallOptions options) {
        return options == null || options.additionalContractInputs == null
            ? 0 : options.additionalContractInputs.size();
    }

    /** Indices (into the user-arg list) of every auto-computed prevouts slot. */
    private static List<Integer> prevoutsIndices(List<RunarArtifact.ABIParam> userParams) {
        List<Integer> idx = new ArrayList<>();
        for (int i = 0; i < userParams.size(); i++) {
            if (AUTO_PREVOUTS_PARAM_NAME.equals(userParams.get(i).name())
                && "ByteString".equals(userParams.get(i).type())) {
                idx.add(i);
            }
        }
        return idx;
    }

    /**
     * Concatenated outpoints of every input, in input order:
     * {@code txid (little-endian) || vout (LE32)} per input. This is the
     * preimage of BIP-143's {@code hashPrevouts}, which is exactly what a
     * multi-input covenant re-hashes to prove it saw the whole input set.
     */
    /**
     * Re-size every auto-computed {@code allPrevouts} stand-in to
     * {@code inputCount} inputs' worth of outpoints (36 bytes each), across the
     * primary arg list and every extra input's. Length only — the real bytes go
     * in once the layout is settled.
     */
    private static void setPrevoutsPlaceholder(
        List<Object> resolved, List<List<Object>> extraResolved,
        List<Integer> prevoutsIdx, int inputCount
    ) {
        String stub = "00".repeat(36 * inputCount);
        for (int idx : prevoutsIdx) {
            resolved.set(idx, stub);
            for (List<Object> r : extraResolved) r.set(idx, stub);
        }
    }

    /**
     * Placeholder unlocks for the extra contract inputs, each sized against ITS
     * OWN scriptCode so the fee covers the bytes the tx will actually carry.
     */
    private List<TransactionBuilder.ContractInput> buildExtraInputPlaceholders(
        RunarArtifact.ABIMethod m, String methodName, List<UTXO> extraContractUtxos,
        List<List<Object>> extraResolved, List<String> extraSubscripts,
        String changePkhHex, long changeAmount, boolean methodNeedsNewAmount, long newSats,
        String intentWitnessHex
    ) {
        List<TransactionBuilder.ContractInput> out = new ArrayList<>();
        for (int i = 0; i < extraContractUtxos.size(); i++) {
            out.add(new TransactionBuilder.ContractInput(
                extraContractUtxos.get(i),
                buildPushTxUnlock(
                    m, methodName, extraResolved.get(i), "00".repeat(72),
                    changePkhHex, changeAmount, methodNeedsNewAmount, newSats,
                    "00".repeat(bip143PreimageLen(extraSubscripts.get(i))),
                    intentWitnessHex)));
        }
        return out;
    }

    private static String allPrevoutsHex(RawTx tx) {
        StringBuilder sb = new StringBuilder();
        for (RawTx.Input in : tx.inputs) {
            sb.append(ScriptUtils.reverseHex(in.prevTxid));
            sb.append(ScriptUtils.toLittleEndian32(in.prevVout));
        }
        return sb.toString();
    }

    /**
     * Rejects a {@code null} call arg the SDK has no rule for resolving.
     *
     * <p>The Java tier auto-resolves exactly two slots: {@code Sig} (signed once
     * the tx layout settles) and {@code PubKey} (taken from the signer). A
     * {@code null} for a {@code ByteString} param is a caller mistake, and
     * letting it through means {@link ContractScript#encodeConstructorArg}
     * reaches its last resort — {@code encodePushData(String.valueOf(null))},
     * i.e. the literal string {@code "02null"} spliced into the unlocking-script
     * hex — or the call dies later with an opaque NullPointerException. Neither
     * names the parameter the caller got wrong.
     *
     * <p>Auto-injected intent-witness params ({@code _prevOutScript_<i>},
     * {@code _serialisedOutputs}) are exempt: their values come from
     * {@link #setPrevOutScript} / {@link #setSerialisedOutputs}, not the args
     * list, and {@link #buildIntentWitnessHex} already fails loudly when one is
     * unset.
     */
    private static void rejectUnresolvableNullArg(
        String where, RunarArtifact.ABIParam param, int index, Object value
    ) {
        if (value != null) return;
        if (!"ByteString".equals(param.type())) return;
        if (isAutoInjectedWitnessParam(param.name())) return;
        throw new IllegalArgumentException(
            where + ": null arg for " + param.type() + " param '" + param.name()
                + "' (index " + index + "): null is only auto-resolved for Sig "
                + "(auto-signed) and PubKey (taken from the signer). Pass an explicit "
                + "value (hex string, or \"\" for an empty ByteString)"
        );
    }

    /**
     * Whether the SDK computes a stateless method's preimage. A null
     * {@code SigHashPreimage} arg asks for it, whatever the param's name
     * (F-0486), as in the other six SDKs. A param named {@code txPreimage} is
     * always computed, also over an explicit value.
     */
    private static boolean takesAutoPreimage(RunarArtifact.ABIMethod m, List<Object> args) {
        if (hasParam(m, "txPreimage")) return true;
        if (args == null) return false;
        for (int i = 0; i < m.params().size() && i < args.size(); i++) {
            if ("SigHashPreimage".equals(m.params().get(i).type()) && args.get(i) == null) return true;
        }
        return false;
    }

    /**
     * The arg checks {@link #planCall} makes, for the prepare paths that do not
     * go through it. Run after the null slots are resolved.
     */
    private static void checkPreparedArgs(String methodName, RunarArtifact.ABIMethod m, List<Object> resolved) {
        // F-0162: numeric / boolean args take native values, and no null is
        // left (it would be encoded as the text "null").
        for (int i = 0; i < m.params().size() && i < resolved.size(); i++) {
            String problem = typedArgProblem(m.params().get(i).type(), resolved.get(i), true);
            if (problem != null) {
                throw new IllegalArgumentException("RunarContract.prepareCall: method '" + methodName
                    + "' arg '" + m.params().get(i).name() + "' (" + m.params().get(i).type() + ") " + problem);
            }
        }

        // N-045 (defence in depth): a fixed-width method arg must have its
        // declared width — a covenant may copy it straight into its state.
        for (int i = 0; i < m.params().size() && i < resolved.size(); i++) {
            StateSerializer.checkFixedWidthValue(resolved.get(i), m.params().get(i).type(),
                "RunarContract.prepareCall: method '" + methodName + "' arg '" + m.params().get(i).name()
                    + "' (index " + i + ")");
        }
    }

    private static boolean hasParam(RunarArtifact.ABIMethod m, String name) {
        for (RunarArtifact.ABIParam p : m.params()) {
            if (name.equals(p.name())) return true;
        }
        return false;
    }

    private static Map<String, Object> buildNamedArgs(
        List<RunarArtifact.ABIParam> userParams, List<Object> args
    ) {
        Map<String, Object> out = new java.util.LinkedHashMap<>();
        for (int i = 0; i < userParams.size() && i < args.size(); i++) {
            out.put(userParams.get(i).name(), args.get(i));
        }
        return out;
    }

    public record CallOutcome(String txid, String rawTxHex, UTXO nextContractUtxo) {}

    /** D25 hidden state field (mirrors the compiler's TWIN_BINDING_FIELD). */
    private static final String TWIN_BINDING_FIELD = "_spentOutpointHash";

    /**
     * D25: a bind-class contract's every continuation carries the hidden
     * {@code _spentOutpointHash} = sha256(outpoint this input spends), which the
     * covenant writes itself. A caller-supplied state ({@code CallOptions.newState}
     * / {@code outputs}) cannot be expected to know it: left out, serialize has
     * no value; copied from {@link #state()}, it is the PREVIOUS outpoint's hash
     * and the covenant rejects the spend. No other value can ever validate, so
     * it is always overwritten with the hash of {@link #currentUtxo} (the UTXO
     * this call spends).
     */
    private Map<String, Object> withOutpointBinding(Map<String, Object> st) {
        if (currentUtxo == null || artifact.stateFields().stream().noneMatch(f -> TWIN_BINDING_FIELD.equals(f.name()))) {
            return st;
        }
        byte[] txid = ScriptUtils.hexToBytes(currentUtxo.txid());
        byte[] wire = new byte[36];
        for (int i = 0; i < 32 && i < txid.length; i++) wire[i] = txid[txid.length - 1 - i];
        int vout = currentUtxo.outputIndex();
        for (int i = 0; i < 4; i++) wire[32 + i] = (byte) (vout >>> (8 * i));
        String binding;
        try {
            binding = ScriptUtils.bytesToHex(java.security.MessageDigest.getInstance("SHA-256").digest(wire));
        } catch (java.security.NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
        Map<String, Object> out = new java.util.LinkedHashMap<>(st == null ? Map.of() : st);
        out.put(TWIN_BINDING_FIELD, binding);
        return out;
    }

    // ------------------------------------------------------------------
    // Multi-signer API (prepareCall / finalizeCall)
    // ------------------------------------------------------------------

    /**
     * Prepares a call for external signing. Mirrors the Go SDK's
     * {@code PrepareCall} and the TS SDK's {@code prepareCall()}.
     *
     * <p>Unlike {@link #call}, this does <em>not</em> sign and does not
     * broadcast. The caller receives a {@link PreparedCall} containing
     * the tx hex (with 72-byte zero placeholders in every {@code Sig}
     * slot) and one BIP-143 sighash per placeholder. External signer(s)
     * sign each digest out-of-band and hand the DER signatures back to
     * {@link #finalizeCall(PreparedCall, java.util.List, Provider)}.
     *
     * <p>{@code null} entries in {@code args} are treated as auto-compute
     * slots:
     * <ul>
     *   <li>{@code Sig} — replaced with a 72-byte zero placeholder; the
     *       sighash for this slot is added to
     *       {@link PreparedCall#sighashes()}</li>
     *   <li>{@code PubKey} — if a {@code signer} is provided, replaced
     *       with its compressed pubkey; otherwise the caller must
     *       supply the pubkey explicitly</li>
     * </ul>
     *
     * @param signer signer used to fill in auto-compute PubKey slots. For an
     *               OP_PUSH_TX method (stateful, or taking an auto-computed preimage)
     *               it is REQUIRED: it funds the tx, receives the change and
     *               signs the funding inputs exactly as {@link #call} does, so
     *               the prepared tx is the one {@code call()} would build
     *               (N-145). Otherwise optional — pass {@code null} if the
     *               caller supplies every non-{@code Sig} arg up front.
     */
    public PreparedCall prepareCall(
        String methodName,
        List<Object> args,
        Map<String, Object> stateUpdates,
        Provider provider,
        Signer signer
    ) {
        return prepareNonTerminalCall(
            methodName, args,
            stateUpdates == null ? null : new CallOptions(stateUpdates, null, null),
            provider, signer
        );
    }

    /**
     * Non-terminal prepare. An OP_PUSH_TX method (stateful, or a stateless
     * method with an auto-computed preimage) goes through the same
     * {@link #planCall} + {@link #layoutPushTx} {@code call()} uses (N-145),
     * so the ANF interpreter runs and {@code options.satoshis} / explicit
     * {@code addOutput} amounts are honoured; every other method keeps the
     * legacy single-input builder, which is also what {@code call()} uses.
     */
    private PreparedCall prepareNonTerminalCall(
        String methodName,
        List<Object> args,
        CallOptions options,
        Provider provider,
        Signer signer
    ) {
        RunarArtifact.ABIMethod pm = findMethod(methodName);
        if (pm != null && (artifact.parentStateful() || artifact.isStateful() || takesAutoPreimage(pm, args))) {
            return preparePushTxCall(methodName, args, options, provider, signer);
        }
        Map<String, Object> stateUpdates = options == null ? null : options.newState;
        if (currentUtxo == null) {
            throw new IllegalStateException(
                "RunarContract.prepareCall: contract has not been deployed. Call deploy() or setCurrentUtxo()."
            );
        }
        // DoS-bound: reject pathological scripts BEFORE any signing / broadcast.
        ScriptSizeExceededError.assertScriptHexUnderLimit(
            currentUtxo.scriptHex(), InputLimits.MAX_SCRIPT_BYTES,
            artifact.contractName() + ".prepareCall(" + methodName + ")"
        );
        RunarArtifact.ABIMethod m = findMethod(methodName);
        if (m == null) {
            throw new IllegalArgumentException(
                "RunarContract.prepareCall: method '" + methodName + "' not found in " + artifact.contractName()
            );
        }

        // F-0593: call() refuses a wrong user-arg count in planCall; this path
        // does not go through planCall and used to build (and fund-sign) a tx
        // whose contract input could not satisfy the script.
        requireUserArgCount("prepareCall", methodName, m, args);

        // Snapshot state + apply pending updates so the prepared tx
        // reflects the continuation the caller expects.
        if (artifact.isStateful() && stateUpdates != null) {
            mergeState(stateUpdates);
        }

        // Pre-resolve intent-intrinsic witness hex (throws
        // WitnessValueMissingError if any auto-injected param wasn't set).
        String intentWitnessHex = buildIntentWitnessHex(m);

        List<Integer> sigIndices = new ArrayList<>();
        List<Object> resolved = new ArrayList<>(args);
        for (int i = 0; i < m.params().size() && i < resolved.size(); i++) {
            String type = m.params().get(i).type();
            if ("Sig".equals(type) && resolved.get(i) == null) {
                sigIndices.add(i);
                resolved.set(i, "00".repeat(72));
            }
            if ("PubKey".equals(type) && resolved.get(i) == null && signer != null) {
                resolved.set(i, ScriptUtils.bytesToHex(signer.pubKey()));
            }
            rejectUnresolvableNullArg(
                "RunarContract.prepareCall", m.params().get(i), i, resolved.get(i));
        }

        checkPreparedArgs(methodName, m, resolved);
        refuseUnsignable(m, sigIndices, false);

        String unlockHex = buildUnlockingScript(m, resolved, intentWitnessHex);
        Map<String, Object> continuation = artifact.isStateful() ? new java.util.LinkedHashMap<>(state) : null;
        long newSats = artifact.isStateful() ? currentUtxo.satoshis() : 0;

        if (signer == null) {
            throw new IllegalArgumentException(
                "RunarContract.prepareCall('" + methodName + "'): a signer is required — it funds "
                    + "the transaction, receives the change and signs the funding inputs, as in call() "
                    + "(N-417). Only the method's own Sig slots are left for external signers."
            );
        }
        String txHex = layoutStateless(m, unlockHex, provider, signer, options).toHex();

        // BIP-143 is invariant under scriptSig contents (it hashes the
        // subscript — i.e. the locking script — not the unlocking
        // script of the input being signed). The sighashes differ only
        // when the Sigs cover different parts of the script (F-0204).
        List<byte[]> sighashes = userSighashes(
            RawTxParser.parse(txHex), 0, m, sigIndices,
            currentUtxo.scriptHex(), currentUtxo.scriptHex(), currentUtxo.satoshis());

        return new PreparedCall(
            txHex,
            sighashes,
            sigIndices,
            methodName,
            resolved,
            currentUtxo,
            artifact.isStateful(),
            continuation,
            null,
            newSats,
            intentWitnessHex
        );
    }

    private PreparedCall preparePushTxCall(
        String methodName,
        List<Object> args,
        CallOptions options,
        Provider provider,
        Signer signer
    ) {
        if (signer == null) {
            // call() funds the tx from this signer, pays it the change and signs
            // the funding inputs; without it the prepared tx cannot be the one
            // call() would build. Only the method's own Sig slots are external.
            throw new IllegalArgumentException(
                "RunarContract.prepareCall('" + methodName + "'): a signer is required for an "
                    + "OP_PUSH_TX method — it funds the transaction, receives the change and signs "
                    + "the funding inputs, as in call(). Only the method's own Sig slots are left "
                    + "for external signers."
            );
        }
        // The state this call starts from. planCall advances `state` to the
        // post-call state before anything is broadcast; finalizeCall restores
        // this snapshot when the transaction never makes it onto the network.
        Map<String, Object> stateBefore = new HashMap<>(state);
        CallPlan plan;
        PushTxLayout lay;
        try {
            plan = planCall("prepareCall", methodName, args, options, signer);
            int locktime = (options != null && options.locktime != null) ? options.locktime : 0;
            lay = layoutPushTx(
                plan.m(), methodName, plan.resolved(), plan.sigIndices(),
                plan.methodNeedsChange(), plan.methodNeedsNewAmount(),
                plan.isStateful(), plan.parentStateful(), plan.dataOutputs(), plan.orderedOutputs(),
                provider, signer, locktime, options
            );
            // DoS-bound: also reject pathological continuation scripts BEFORE broadcast.
            if (lay.newLockingScript() != null) {
                ScriptSizeExceededError.assertScriptHexUnderLimit(
                    lay.newLockingScript(), InputLimits.MAX_SCRIPT_BYTES,
                    artifact.contractName() + ".prepareCall(" + methodName + ").continuation"
                );
            }
        } catch (RuntimeException e) {
            restoreState(stateBefore);
            throw e;
        }
        List<byte[]> sighashes = lay.userSighashes();
        // D12 SDK-F1/F2: prepareCall never leaves the tracked state changed.
        // The post-call state travels in the PreparedCall (`continuation`) and
        // finalizeCall commits it only after a successful broadcast, so an
        // abandoned or superseded PreparedCall needs no cleanup.
        Map<String, Object> postState = plan.isStateful() ? new java.util.LinkedHashMap<>(state) : null;
        restoreState(stateBefore);
        return new PreparedCall(
            lay.tx().toHex(),
            sighashes,
            plan.sigIndices(),
            methodName,
            lay.resolved(),
            currentUtxo,
            plan.isStateful(),
            postState,
            lay.newLockingScript(),
            lay.newSats(),
            lay.intentWitnessHex(),
            lay,
            plan.isStateful() ? stateBefore : null
        );
    }

    public PreparedCall prepareCall(
        String methodName,
        List<Object> args,
        Provider provider,
        Signer signer
    ) {
        return prepareCall(methodName, args, (Map<String, Object>) null, provider, signer);
    }

    public PreparedCall prepareCall(
        String methodName,
        List<Object> args,
        Provider provider
    ) {
        return prepareCall(methodName, args, (Map<String, Object>) null, provider, null);
    }

    /**
     * Rich-options overload for {@link #prepareCall} that supports
     * terminal output spending. When {@code options.terminalOutputs} is
     * non-null, builds a no-continuation tx with exactly those outputs
     * (mirroring {@link #callWithOptions}) and returns a
     * {@link PreparedCall} with {@code newLockingScriptHex = null} and
     * {@code isStateful = false}-but-terminal-flagged via an empty
     * continuation. Distinct method name from
     * {@link #prepareCall(String, List, Map, Provider, Signer)} to avoid
     * {@code null}-arg overload ambiguity.
     */
    public PreparedCall prepareCallWithOptions(
        String methodName,
        List<Object> args,
        CallOptions options,
        Provider provider,
        Signer signer
    ) {
        if (options == null || options.terminalOutputs == null) {
            return prepareNonTerminalCall(methodName, args, options, provider, signer);
        }
        return prepareTerminalCall(methodName, args, options, provider, signer);
    }

    private PreparedCall prepareTerminalCall(
        String methodName,
        List<Object> args,
        CallOptions options,
        Provider provider,
        Signer signer
    ) {
        if (currentUtxo == null) {
            throw new IllegalStateException(
                "RunarContract.prepareCall: contract has not been deployed."
            );
        }
        // F-0593: the same DoS bound planCall applies, before any signing.
        ScriptSizeExceededError.assertScriptHexUnderLimit(
            currentUtxo.scriptHex(), InputLimits.MAX_SCRIPT_BYTES,
            artifact.contractName() + ".prepareCall(" + methodName + ")"
        );
        RunarArtifact.ABIMethod m = findMethod(methodName);
        if (m == null) {
            throw new IllegalArgumentException(
                "RunarContract.prepareCall: method '" + methodName + "' not found"
            );
        }
        // F-0593: the user-arg arity planCall enforces for call().
        requireUserArgCount("prepareCall", methodName, m, args);
        boolean isStateful = artifact.isStateful();
        if (isTerminalMethod(m, isStateful)) refuseContinuationOptions("prepareCall", methodName, options);
        boolean methodNeedsChange = hasParam(m, "_changePKH");
        boolean methodNeedsNewAmount = hasParam(m, "_newAmount");
        // parentStateful pulls a zero-mutable-field StatefulSmartContract into
        // the OP_PUSH_TX / codesep-aware path so the prepared terminal sighash
        // is computed over the trimmed subscript (issue #44).
        boolean needsOpPushTx = artifact.parentStateful() || isStateful || takesAutoPreimage(m, args);

        // Pre-resolve intent-intrinsic witness hex (throws
        // WitnessValueMissingError if any auto-injected param wasn't set).
        String intentWitnessHex = buildIntentWitnessHex(m);

        // Track Sig placeholders the external signer will fill in.
        List<Object> resolved = new ArrayList<>(args);
        List<Integer> sigIndices = new ArrayList<>();
        for (int i = 0; i < m.params().size() && i < resolved.size(); i++) {
            String type = m.params().get(i).type();
            if ("Sig".equals(type) && resolved.get(i) == null) {
                sigIndices.add(i);
                resolved.set(i, "00".repeat(72));
            }
            if ("PubKey".equals(type) && resolved.get(i) == null && signer != null) {
                resolved.set(i, ScriptUtils.bytesToHex(signer.pubKey()));
            }
            // F-0147: see planCall -- the builder overwrites this slot.
            if (!isStateful && "SigHashPreimage".equals(type) && resolved.get(i) == null) {
                resolved.set(i, "00".repeat(181));
            }
            rejectUnresolvableNullArg(
                "RunarContract.prepareTerminalCall", m.params().get(i), i, resolved.get(i));
        }
        checkPreparedArgs(methodName, m, resolved);
        refuseUnsignable(m, sigIndices, needsOpPushTx);

        // Build the same tx layout as callTerminal: contract input +
        // funding inputs + caller-supplied outputs. No continuation, no
        // change, no automatic funding selection.
        long contractSats = currentUtxo.satoshis();
        // Funding (and terminal fee) inputs are signed by fundingSigner when set
        // (issue #134); the method's own Sig args stay with the connected signer.
        Signer fundingSigner = options.fundingSigner != null ? options.fundingSigner : signer;
        // Fee input (issue #118): a single plain P2PKH UTXO consumed entirely as
        // fee. Prepended to the funding list so it sits at input index 1 (right
        // after the primary contract input) and is signed like any funding input.
        UTXO feeUtxo = options.feeUtxo;
        List<UTXO> callerFunding = options.fundingUtxos == null ? List.of() : options.fundingUtxos;
        List<UTXO> effectiveFunding = new ArrayList<>();
        if (feeUtxo != null) effectiveFunding.add(feeUtxo);
        effectiveFunding.addAll(callerFunding);

        // Sanity: contract balance + funding (incl. any feeUtxo) must cover the
        // output sum; the surplus over outputs becomes the miner fee.
        long termOutSats = 0;
        for (CallOptions.TerminalOutput o : options.terminalOutputs) {
            termOutSats += o.satoshis().longValueExact();
        }
        long fundingSats = 0;
        for (UTXO fu : effectiveFunding) fundingSats += fu.satoshis();
        if (contractSats + fundingSats < termOutSats) {
            throw new IllegalStateException(
                "RunarContract.prepareCall: terminal outputs (" + termOutSats
                    + " sats) exceed contract balance (" + contractSats
                    + ") + funding (" + fundingSats + ")"
            );
        }

        // Sequence (issue #131): all-final inputs make nLockTime a consensus
        // no-op — when a non-zero locktime is set, default to 0xfffffffe so the
        // terminal method's extractLocktime assertion is actually enforced.
        long termSequence = resolveInputSequence(options.locktime, options.sequence);
        // Terminal calls typically assert extractLocktime(preimage) >= deadline.
        // Default 0 preserves legacy behavior for non-locktime contracts.
        int terminalLocktime = options.locktime != null ? options.locktime : 0;
        java.util.function.Supplier<RawTx> buildTx = () -> {
            RawTx t = new RawTx();
            t.version = m.callTxVersion();
            t.locktime = terminalLocktime;
            t.addInput(currentUtxo.txid(), currentUtxo.outputIndex(), "");
            for (UTXO fu : effectiveFunding) {
                t.addInput(fu.txid(), fu.outputIndex(), "");
            }
            for (CallOptions.TerminalOutput o : options.terminalOutputs) {
                t.addOutput(o.satoshis().longValueExact(), o.resolveScriptHex());
            }
            t.setAllSequences(termSequence);
            return t;
        };

        String contractUnlock;
        List<byte[]> sighashes;
        // F-0080: the OP_PUSH_TX layout finalizeCall rebuilds input 0 from
        // (preimage, codePart, selector). Without it finalizeCall falls back to
        // the args-only stateless unlock and drops the preimage and _codePart.
        PushTxLayout pushTxLayout = null;

        // Issue #123: the method's declared @sighash mode (default 0x41). Threaded
        // into the covenant preimage/sig AND the digest external signers produce.
        int methodSigHash = m.sigHashType() != null ? m.sigHashType() : OpPushTx.SIGHASH_ALL_FORKID;

        if (needsOpPushTx) {
            int methodIndex = findPublicMethodIndex(methodName);
            int codeSepIdx = getCodeSepIndex(methodIndex);
            String fullScriptHex = currentUtxo.scriptHex();
            String sighashSubscript = codeSepIdx >= 0
                ? subscriptAfterCodeSep(fullScriptHex, codeSepIdx)
                : fullScriptHex;

            String placeholderUnlock = buildPushTxUnlock(
                m, methodName, resolved, "00".repeat(72),
                methodNeedsChange ? "00".repeat(20) : null,
                0L, methodNeedsNewAmount, 0L, "00".repeat(181),
                intentWitnessHex
            );
            RawTx tx = buildTx.get();
            tx.setUnlockingScript(0, placeholderUnlock);
            byte[] preimage = OpPushTx.preimage(
                tx, 0, ScriptUtils.hexToBytes(sighashSubscript),
                contractSats, methodSigHash
            );
            // N-253: no OP_PUSH_TX signature is computed (none is pushed, BUG-100).
            String preimageHex = ScriptUtils.bytesToHex(preimage);

            // Sighashes the external signer must sign, one per Sig.
            sighashes = userSighashes(tx, 0, m, sigIndices, fullScriptHex, sighashSubscript, contractSats);

            contractUnlock = buildPushTxUnlock(
                m, methodName, resolved, /*opPushTxSigHex*/ "",
                /*changePkhHex (terminal: no change)*/ null,
                0L, methodNeedsNewAmount, 0L, preimageHex,
                intentWitnessHex
            );
            // Same arguments as contractUnlock above, so finishPushTx rebuilds
            // exactly this unlock with the real Sigs spliced in. Terminal: no
            // continuation (newLockingScript null clears the tracked UTXO).
            pushTxLayout = new PushTxLayout(
                tx, resolved, sighashes, methodSigHash, preimageHex,
                /*changePkhHex*/ null, /*changeAmount*/ 0L, methodNeedsNewAmount,
                /*newSats*/ 0L, /*newLockingScript*/ null,
                /*continuationIndex*/ 0, /*continuationSats*/ 0L,
                intentWitnessHex, /*isStateful*/ false
            );
        } else {
            // Pure stateless terminal — finalizeCall splices Sig pushes
            // into the rebuilt unlock.
            String placeholderUnlock = buildUnlockingScript(m, resolved, intentWitnessHex);
            RawTx tx = buildTx.get();
            tx.setUnlockingScript(0, placeholderUnlock);
            sighashes = userSighashes(
                tx, 0, m, sigIndices, currentUtxo.scriptHex(), currentUtxo.scriptHex(), contractSats);
            // placeholderUnlock already includes intent witness suffix; reuse
            // it as the final contract unlock for stateless terminal.
            contractUnlock = placeholderUnlock;
        }

        RawTx finalTx = buildTx.get();
        finalTx.setUnlockingScript(0, contractUnlock);

        refuseHighTerminalFee(methodName, finalTx, effectiveFunding.size(),
            contractSats + fundingSats - termOutSats, options, provider);

        // Sign every funding input now (feeUtxo first, at index 1 — issue #118),
        // with fundingSigner (issue #134) — only the contract-input Sig values
        // remain for the external signer to fill in. Each P2PKH BIP-143 sighash
        // covers only hashPrevouts / hashOutputs / its own outpoint — NOT input
        // 0's scriptSig — so it stays valid after finalizeCall rewrites input 0.
        if (fundingSigner != null) {
            for (int i = 0; i < effectiveFunding.size(); i++) {
                int inputIdx = 1 + i;
                UTXO fu = effectiveFunding.get(i);
                byte[] fundSighash = finalTx.sighashBIP143(
                    inputIdx, fu.scriptHex(), fu.satoshis(), RawTx.SIGHASH_ALL_FORKID
                );
                byte[] der = fundingSigner.sign(fundSighash, null);
                String fundSigHex = ScriptUtils.bytesToHex(der)
                    + String.format("%02x", RawTx.SIGHASH_ALL_FORKID);
                String fundUnlock = ScriptUtils.encodePushData(fundSigHex)
                    + ScriptUtils.encodePushData(ScriptUtils.bytesToHex(fundingSigner.pubKey()));
                finalTx.setUnlockingScript(inputIdx, fundUnlock);
            }
        }

        // newLockingScriptHex = null + isStateful = false telegraphs the
        // terminal flag to finalizeCall (which clears currentUtxo).
        return new PreparedCall(
            finalTx.toHex(), sighashes, sigIndices,
            methodName, resolved, currentUtxo, /*isStateful*/ false,
            /*continuation*/ null, /*newLockingScriptHex*/ null, /*newSatoshis*/ 0L,
            intentWitnessHex, pushTxLayout
        );
    }

    /**
     * Finalises a {@link PreparedCall} by splicing external signatures
     * into the unlocking script and broadcasting. Mirrors the Go SDK's
     * {@code FinalizeCall}.
     *
     * <p>{@code signatures} must contain one strict-DER (BIP66) ECDSA
     * signature per entry in {@link PreparedCall#sigIndices()}, in the
     * same order, or an empty array for a signature slot that must fail
     * (pushed as an empty item). The SDK appends the standard {@code SIGHASH_ALL |
     * FORKID} flag byte before the signature lands in the unlocking
     * script.
     *
     * @throws IllegalArgumentException if {@code signatures.size()} does
     *         not match {@code prepared.sigIndices().size()} or any
     *         signature is neither empty nor strict DER; nothing is
     *         broadcast then.
     */
    public CallOutcome finalizeCall(
        PreparedCall prepared,
        List<byte[]> signatures,
        Provider provider
    ) {
        return finalizeCall(prepared, signatures, provider, null);
    }

    /**
     * {@link #finalizeCall(PreparedCall, List, Provider)} plus late arguments:
     * a map from user-arg index to hex, for byte-string arguments whose value
     * is only known after signing (for example a WOTS+ signature over sha256
     * of the ECDSA signature). Each was passed to {@code prepareCall} as a hex
     * placeholder of the SAME byte length, so the transaction size, and so the
     * fee, is unchanged; the unlocking script is not covered by the sighash,
     * so {@code signatures} still hold. Sig and SigHashPreimage slots,
     * non-byte-string params, non-hex values and a length change are refused
     * with {@link IllegalArgumentException} before anything is broadcast;
     * {@code prepared} is immutable, so a corrected retry can reuse it.
     *
     * @param lateArgs may be {@code null} or empty
     */
    public CallOutcome finalizeCall(
        PreparedCall prepared,
        List<byte[]> signatures,
        Provider provider,
        Map<Integer, String> lateArgs
    ) {
        // Only a PreparedCall that still spends the tracked UTXO owns the
        // state: a repeat of one that was already committed must not touch it.
        UTXO spent = prepared == null ? null : prepared.contractUtxo;
        boolean ownsState = spent != null && currentUtxo != null
            && currentUtxo.txid().equals(spent.txid()) && currentUtxo.outputIndex() == spent.outputIndex();
        // D12 SDK-F1/F2: prepareCall left the tracked state untouched, so a
        // failed finalize has nothing to roll back (and must not: restoring
        // stateBefore would clobber another PreparedCall's commit).
        CallOutcome outcome = finalizeCallOnce(prepared, signatures, provider, lateArgs, ownsState);
        // Commit the post-call state the transaction carries.
        if (ownsState && prepared.stateBefore != null && prepared.continuation != null) {
            restoreState(prepared.continuation);
        }
        return outcome;
    }

    private CallOutcome finalizeCallOnce(
        PreparedCall prepared,
        List<byte[]> signatures,
        Provider provider,
        Map<Integer, String> lateArgs,
        boolean ownsState
    ) {
        if (prepared == null) {
            throw new IllegalArgumentException("RunarContract.finalizeCall: prepared is null");
        }
        if (signatures == null) {
            throw new IllegalArgumentException("RunarContract.finalizeCall: signatures is null");
        }
        if (signatures.size() != prepared.sigIndices().size()) {
            throw new IllegalArgumentException(
                "RunarContract.finalizeCall: expected " + prepared.sigIndices().size()
                    + " signatures, got " + signatures.size()
            );
        }
        for (int i = 0; i < signatures.size(); i++) {
            byte[] sig = signatures.get(i);
            if (sig == null || (sig.length > 0 && !StrictDer.isStrictDerSignature(sig))) {
                throw new IllegalArgumentException(
                    "RunarContract.finalizeCall: signature for argument " + prepared.sigIndices().get(i)
                        + " of method '" + prepared.methodName + "' is not strict DER without a sighash-type byte, "
                        + "which the SDK appends (an empty signature is allowed). OP_CHECKSIG aborts on it; "
                        + "nothing was broadcast."
                );
            }
        }

        RunarArtifact.ABIMethod m = findMethod(prepared.methodName);
        if (m == null) {
            throw new IllegalArgumentException(
                "RunarContract.finalizeCall: method '" + prepared.methodName
                    + "' not found in " + artifact.contractName()
            );
        }
        // Refuse bad late arguments before anything is built or broadcast.
        if (lateArgs != null) checkLateArgs(prepared, m, lateArgs);
        // Splice real signatures into the resolved-args list. D25: user Sigs
        // are ALL|FORKID (USER_SIG_HASH), the mode every prepared digest is
        // built under, so external signers verify.
        List<Object> resolved = new ArrayList<>(prepared.resolvedArgs);
        for (int i = 0; i < prepared.sigIndices().size(); i++) {
            int argIdx = prepared.sigIndices().get(i);
            byte[] der = signatures.get(i);
            String sigHex = der.length == 0 ? "" : ScriptUtils.bytesToHex(der)
                + String.format("%02x", USER_SIG_HASH);
            resolved.set(argIdx, sigHex);
        }
        // Then the late arguments (validated above) over their placeholders.
        if (lateArgs != null) {
            for (Map.Entry<Integer, String> e : lateArgs.entrySet()) resolved.set(e.getKey(), e.getValue());
        }
        if (prepared.pushTx != null) {
            // OP_PUSH_TX path (N-145): rebuild input 0 exactly as call() does.
            return finishPushTx(m, prepared.methodName, RawTxParser.parse(prepared.txHex()),
                prepared.pushTx, resolved, provider, ownsState);
        }
        String unlockHex = buildUnlockingScript(m, resolved, prepared.intentWitnessHex);

        // Rebuild the tx with the real unlocking script. The outputs
        // (and therefore BIP-143 sighash inputs) are identical to the
        // prepared tx, so the spliced signatures remain valid.
        RawTx tx = RawTxParser.parse(prepared.txHex());
        tx.setUnlockingScript(0, unlockHex);
        String finalHex = tx.toHex();

        String txid = provider.broadcastRaw(finalHex);
        UTXO nextUtxo = null;
        if (prepared.isStateful && prepared.newLockingScriptHex != null) {
            nextUtxo = new UTXO(txid, 0, prepared.newSatoshis, prepared.newLockingScriptHex);
        }
        if (ownsState) this.currentUtxo = nextUtxo;
        return new CallOutcome(txid, finalHex, nextUtxo);
    }

    /**
     * Validate {@code finalizeCall}'s late arguments against the prepared
     * call: each index names a user-visible byte-string param (not Sig /
     * SigHashPreimage) whose prepare-time value was a hex placeholder of the
     * same byte length.
     */
    private static void checkLateArgs(PreparedCall prepared, RunarArtifact.ABIMethod m, Map<Integer, String> lateArgs) {
        String where = "RunarContract.finalizeCall: late argument";
        List<RunarArtifact.ABIParam> params = userParams(m, prepared.isStateful);
        for (Map.Entry<Integer, String> e : lateArgs.entrySet()) {
            Integer idx = e.getKey();
            String value = e.getValue();
            if (idx == null || idx < 0 || idx >= params.size() || idx >= prepared.resolvedArgs.size()) {
                throw new IllegalArgumentException(
                    where + " " + idx + ": method '" + prepared.methodName + "' has no argument at that index");
            }
            RunarArtifact.ABIParam p = params.get(idx);
            String at = where + " " + idx + " ('" + p.name() + "'): ";
            if ("Sig".equals(p.type()) || "SigHashPreimage".equals(p.type()) || prepared.sigIndices().contains(idx)) {
                throw new IllegalArgumentException(
                    at + p.type() + " slots are filled by the signatures list or the SDK, not by lateArgs");
            }
            if (!BYTE_STRING_CTOR_TYPES.contains(p.type())) {
                throw new IllegalArgumentException(
                    at + "only byte-string params can be supplied late, this one is " + p.type());
            }
            if (!isEvenHex(value)) {
                throw new IllegalArgumentException(at + "value must be an even-length hex string");
            }
            Object placeholder = prepared.resolvedArgs.get(idx);
            int placeholderBytes;
            if (placeholder instanceof byte[] b) {
                placeholderBytes = b.length;
            } else if (placeholder instanceof String ph && isEvenHex(ph)) {
                placeholderBytes = ph.length() / 2;
            } else {
                throw new IllegalArgumentException(at + "prepareCall must have been given a hex placeholder for it");
            }
            if (placeholderBytes != value.length() / 2) {
                throw new IllegalArgumentException(
                    at + "must have the same byte length as its prepareCall placeholder (" + placeholderBytes
                        + " bytes), got " + (value.length() / 2) + ". A different length changes the "
                        + "transaction size the fee was computed for.");
            }
        }
    }

    private static boolean isEvenHex(String s) {
        if (s == null || s.length() % 2 != 0) return false;
        for (int i = 0; i < s.length(); i++) {
            if (Character.digit(s.charAt(i), 16) < 0) return false;
        }
        return true;
    }

    // ------------------------------------------------------------------
    // Internals
    // ------------------------------------------------------------------

    private RunarArtifact.ABIMethod findMethod(String name) {
        for (RunarArtifact.ABIMethod m : artifact.abi().methods()) {
            if (m.name().equals(name)) return m;
        }
        return null;
    }

    /**
     * Args, then {@code witnessHex} (the method's pre-encoded intent-witness
     * pushes from {@link #buildIntentWitnessHex}), then the selector. N-412:
     * the auto-injected {@code _prevOutScript_<i>} / {@code _serialisedOutputs}
     * params are the LAST ABI params, so the script reads them directly
     * beneath the selector, the slot {@code buildPushTxUnlock} gives them too
     * (after the preimage). Appending them after the selector put them on top
     * of it, where a multi-method dispatcher reads its selector.
     */
    private String buildUnlockingScript(RunarArtifact.ABIMethod m, List<Object> args, String witnessHex) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < args.size(); i++) {
            Object arg = args.get(i);
            String type = i < m.params().size() ? m.params().get(i).type() : "ByteString";
            sb.append(ContractScript.encodeConstructorArg(arg, type));
        }
        if (witnessHex != null) sb.append(witnessHex);
        // Append a method-selector push when the contract exposes more
        // than one public method. The compiler emits a router that
        // pops this index off the stack and dispatches accordingly.
        if (countPublicMethods() > 1) {
            int idx = findPublicMethodIndex(m.name());
            sb.append(ContractScript.encodeConstructorArg(
                java.math.BigInteger.valueOf(idx), "bigint"
            ));
        }
        return sb.toString();
    }

    /**
     * The subscript that follows the OP_CODESEPARATOR at {@code codeSepIdx}.
     *
     * <p>R-178: the three call sites each wrote
     * {@code scriptHex.substring((codeSepIdx + 1) * 2)}, which throws
     * StringIndexOutOfBoundsException when the offset is past the end — a
     * fund-moving signature path reporting a bad input as a JVM internal error.
     * There is no correct scriptCode for a separator offset that is not in the
     * script, so this refuses, and says which input was wrong.
     */
    // Package-private rather than private so the R-178 rejection can be tested
    // directly; the three call sites are inside signing flows that need a
    // provider, a signer and a funded artifact to reach.
    static String subscriptAfterCodeSep(String scriptHex, int codeSepIdx) {
        // F-0322: callers pass only a real separator offset (they test >= 0
        // first), so a negative one is refused rather than left to substring().
        if (codeSepIdx < 0) {
            throw new IllegalArgumentException(
                "codeSeparatorIndex " + codeSepIdx + " is negative");
        }
        // F-0322: compare before any arithmetic. (Integer.MAX_VALUE + 1) * 2
        // wraps to 0, which passed the check below and returned the UNTRIMMED
        // script as the scriptCode.
        if (codeSepIdx >= scriptHex.length() / 2) {
            throw new IllegalArgumentException(
                "codeSeparatorIndex " + codeSepIdx + " is past the end of the subscript ("
                    + (scriptHex.length() / 2) + " bytes)");
        }
        int trimPos = (codeSepIdx + 1) * 2;
        if (trimPos > scriptHex.length()) {
            throw new IllegalArgumentException(
                "codeSeparatorIndex " + codeSepIdx + " is past the end of the subscript ("
                    + (scriptHex.length() / 2) + " bytes)");
        }
        String scriptCode = scriptHex.substring(trimPos);
        // X-0043: an in-range index that is not an OP_CODESEPARATOR trims the
        // script at a place the node never does, so the preimage commits to a
        // scriptCode the node never computes. The index must be one of the
        // separators the opcode walk finds (a 0xab inside push data is data).
        // An empty trim is left to OpPushTx.preimage, which refuses it with the
        // pinned N-155 empty-subscript message, as the other tiers do first.
        if (!scriptCode.isEmpty() && !findCodesepOffsets(scriptHex).contains(codeSepIdx)) {
            throw new IllegalArgumentException(
                "codeSeparatorIndex " + codeSepIdx + " is not an OP_CODESEPARATOR in the subscript");
        }
        return scriptCode;
    }

}
