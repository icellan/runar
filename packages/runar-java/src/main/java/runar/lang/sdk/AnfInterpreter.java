package runar.lang.sdk;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.math.ec.ECPoint;

import runar.lang.runtime.MockCrypto;

/**
 * ANF IR interpreter for off-chain execution of compiled Rúnar contracts.
 *
 * <p>Java port of the reference interpreter shipped in every other Rúnar
 * SDK ({@code packages/runar-py/runar/sdk/anf_interpreter.py},
 * {@code packages/runar-go/anf_interpreter.go},
 * {@code packages/runar-rs/src/sdk/anf_interpreter.rs},
 * {@code packages/runar-zig/src/sdk/anf_interpreter.zig}).
 *
 * <p>Two modes:
 * <ul>
 *   <li>{@link #computeNewState computeNewState(...)} — state-tracking
 *       simulation matching the Python/Go/Rust references. Skips
 *       {@code assert}, {@code check_preimage}, {@code deserialize_state},
 *       and {@code get_state_script}; returns the
 *       new state map merged with {@code currentState}. Crypto primitives
 *       it does not implement (BN254/Poseidon2/SLH-DSA) throw
 *       {@link UnsupportedOperationException}.</li>
 *   <li>{@link #executeStrict executeStrict(...)} — strict mode: same
 *       walk as {@code computeNewState} except {@code assert} bindings
 *       evaluate their condition and throw
 *       {@link AssertionFailureException} when the value is not truthy.
 *       Useful for "execute this method and check that asserts hold"
 *       smoke tests where the host wants a definite success/failure
 *       result. Note that {@code check_preimage} and
 *       {@code deserialize_state} still no-op (they're on-chain-only),
 *       and signature verification is mocked to always succeed.</li>
 * </ul>
 *
 * <p>The interpreter does not modify the artifact or the caller's
 * input maps. Returned state maps are fresh.
 */
public final class AnfInterpreter {

    private static final HexFormat HEX = HexFormat.of();

    private static final Set<String> IMPLICIT_PARAMS = Set.of(
        "_changePKH", "_changeAmount", "_newAmount", "txPreimage"
    );

    /** F-024 (R14): true for the integer shapes a caller may pass as the input amount. */
    private static boolean isInteger(Object v) {
        return v instanceof BigInteger || v instanceof Long || v instanceof Integer;
    }

    private static BigInteger toBigIntegerValue(Object v) {
        return v instanceof BigInteger b ? b : BigInteger.valueOf(((Number) v).longValue());
    }

    /**
     * The on-disk ANF spelling of a bigint literal: decimal digits with a
     * trailing {@code n}. Unambiguous against a hex ByteString literal, which
     * never contains {@code n}.
     */
    private static final java.util.regex.Pattern BIGINT_LITERAL =
        java.util.regex.Pattern.compile("-?\\d+n");

    private static final Set<String> CHAIN_ONLY_KINDS = Set.of(
        "check_preimage", "deserialize_state", "get_state_script"
    );

    private AnfInterpreter() {}

    // ------------------------------------------------------------------
    // Witness / mock-preimage context for intent-intrinsic execution
    // ------------------------------------------------------------------

    /**
     * Mutable bag of off-chain witness inputs that the AST-level
     * intent-covenant intrinsics ({@code extractPrevOutputScript},
     * {@code requireOutputP2PKH}, {@code currentBlockHeight}) desugar
     * into. Java port of the TS {@code TestContract.setPrevOutScript /
     * setSerialisedOutputs / setMockPreimage / setMockPreimageBytes}
     * channel.
     *
     * <p>The compiler lowers {@code extractPrevOutputScript(0n, ...)}
     * into a method parameter named {@code _prevOutScript_0} plus a
     * {@code hash256(_) === expected} assert; {@code requireOutputP2PKH}
     * lowers into {@code _serialisedOutputs} plus
     * {@code hash256(_) === extractOutputHash(txPreimage)} plus a
     * per-output substring assert; {@code currentBlockHeight} is sugar
     * for {@code extractLocktime(txPreimage)}.
     *
     * <p>Pass a populated {@code WitnessContext} to
     * {@link #executeStrict(Map, String, Map, Map, List, WitnessContext)}
     * to make those desugared chains actually evaluate against off-chain
     * test inputs instead of zero-bytes.
     */
    public static final class WitnessContext {
        private final Map<Integer, byte[]> prevOutScripts = new HashMap<>();
        private byte[] serialisedOutputs;
        private final Map<String, BigInteger> mockPreimage = new HashMap<>();
        private final Map<String, byte[]> mockPreimageBytes = new HashMap<>();

        public WitnessContext() {
            // Reference defaults match the TS RunarInterpreter._mockPreimage.
            mockPreimage.put("locktime", BigInteger.ZERO);
            mockPreimage.put("amount", BigInteger.valueOf(10_000));
            mockPreimage.put("version", BigInteger.ONE);
            mockPreimage.put("sequence", BigInteger.valueOf(0xfffffffeL));
        }

        /** Mirror of {@code TestContract.setPrevOutScript(inputIndex, bytes)}. */
        public WitnessContext setPrevOutScript(int inputIndex, byte[] bytes) {
            prevOutScripts.put(inputIndex, bytes == null ? null : bytes.clone());
            return this;
        }

        /** Mirror of {@code TestContract.setSerialisedOutputs(bytes)}. */
        public WitnessContext setSerialisedOutputs(byte[] bytes) {
            this.serialisedOutputs = bytes == null ? null : bytes.clone();
            return this;
        }

        /** Mirror of {@code TestContract.setMockPreimage({ field: value })}. */
        public WitnessContext setMockPreimage(String field, BigInteger value) {
            mockPreimage.put(field, value);
            return this;
        }

        /** Mirror of {@code TestContract.setMockPreimageBytes({ field: bytes })}. */
        public WitnessContext setMockPreimageBytes(String field, byte[] bytes) {
            mockPreimageBytes.put(field, bytes == null ? null : bytes.clone());
            return this;
        }

        byte[] prevOutScript(int idx) { return prevOutScripts.get(idx); }
        boolean hasPrevOutScript(int idx) { return prevOutScripts.containsKey(idx); }
        byte[] serialisedOutputs() { return serialisedOutputs; }
        BigInteger mockBigInt(String field, BigInteger fallback) {
            BigInteger v = mockPreimage.get(field);
            return v == null ? fallback : v;
        }
        byte[] mockBytes(String field, byte[] fallback) {
            byte[] v = mockPreimageBytes.get(field);
            return v == null ? fallback : v;
        }
    }

    // ------------------------------------------------------------------
    // Public API
    // ------------------------------------------------------------------

    /**
     * Compute the new state for a stateful contract method call by
     * walking the ANF IR. Skips asserts and on-chain-only operations.
     *
     * <p>Equivalent to {@code computeNewState} in the Python/Go/Rust
     * SDKs.
     */
    public static Map<String, Object> computeNewState(
        Map<String, Object> anf,
        String methodName,
        Map<String, Object> currentState,
        Map<String, Object> args,
        List<Object> constructorArgs
    ) {
        return run(anf, methodName, currentState, args, constructorArgs, false, null, null).newState;
    }

    /**
     * Like {@link #executeStrict} but skips asserts and on-chain-only
     * operations — useful when the SDK needs both the new state and the
     * data outputs declared via {@code addDataOutput} but cannot satisfy
     * on-chain assertions (e.g. the auto-injected hashOutputs check on
     * stateful contracts, which only validates against the runtime tx).
     *
     * <p>Mirrors {@code ComputeNewStateAndDataOutputs} in the Go SDK.
     */
    public static ExecutionResult computeNewStateAndDataOutputs(
        Map<String, Object> anf,
        String methodName,
        Map<String, Object> currentState,
        Map<String, Object> args,
        List<Object> constructorArgs
    ) {
        return computeNewStateAndDataOutputs(anf, methodName, currentState, args, constructorArgs, null);
    }

    /**
     * R67: like {@link #computeNewStateAndDataOutputs(Map, String, Map, Map, List)},
     * but additionally supplies a {@link WitnessContext} so
     * {@code extractScriptCode(txPreimage)} can return the contract's own
     * real codePart (set via {@code witness.setMockPreimageBytes("scriptCode",
     * ...)}) instead of the historical empty dummy. {@code RunarContract}'s
     * call path always supplies one now.
     */
    public static ExecutionResult computeNewStateAndDataOutputs(
        Map<String, Object> anf,
        String methodName,
        Map<String, Object> currentState,
        Map<String, Object> args,
        List<Object> constructorArgs,
        WitnessContext witness
    ) {
        Run r = run(anf, methodName, currentState, args, constructorArgs, false, null, witness);
        return new ExecutionResult(r.newState, r.dataOutputs, r.rawOutputs, r.outputs);
    }

    /**
     * Result bundle returned from a strict / lenient / on-chain-authoritative
     * execution. Carries the post-call state, the data outputs declared via
     * {@code this.addDataOutput(...)}, and the raw outputs declared via
     * {@code this.addRawOutput(...)} in the method body.
     *
     * <p>{@code rawOutputs} entries are surfaced verbatim — the simulator
     * does NOT introspect their script bytes (they are caller-supplied raw
     * locking-script bytes). Callers building the broadcast transaction
     * off-chain splice them in at the correct index.
     */
    public static final class ExecutionResult {
        public final Map<String, Object> newState;
        public final List<DataOutput> dataOutputs;
        public final List<DataOutput> rawOutputs;
        /**
         * State-class outputs (state continuation + raw) in SOURCE order
         * (finding G1). A transaction builder MUST emit these in this order —
         * the on-chain covenant folds them into {@code hashOutputs} in exactly
         * this order, so any other ordering fails input 0's state-check
         * OP_VERIFY. Empty for methods that emit no {@code this.addOutput(...)}
         * or {@code this.addRawOutput(...)}.
         */
        public final List<OrderedOutput> outputs;

        ExecutionResult(
            Map<String, Object> newState,
            List<DataOutput> dataOutputs,
            List<DataOutput> rawOutputs,
            List<OrderedOutput> outputs
        ) {
            this.newState = Collections.unmodifiableMap(newState);
            this.dataOutputs = Collections.unmodifiableList(dataOutputs);
            this.rawOutputs = Collections.unmodifiableList(rawOutputs);
            this.outputs = Collections.unmodifiableList(outputs);
        }
    }

    /**
     * A single output recorded from {@code this.addDataOutput(...)} during
     * interpretation. {@code script} is hex-encoded; {@code satoshis} is
     * the declared amount.
     */
    public record DataOutput(long satoshis, String script) {}

    /**
     * A single state-class output in the exact SOURCE order the method body
     * emits it, capturing the interleaving of {@code this.addOutput(...)}
     * (state continuation) and {@code this.addRawOutput(...)} (caller-supplied
     * script). The compiler folds these into the continuation
     * {@code hashOutputs} in this same order (see
     * {@code packages/runar-compiler/src/passes/04-anf-lower.ts} —
     * {@code add_output} and {@code add_raw_output} share one
     * {@code addOutputRefs} list), so a transaction builder MUST emit them in
     * this order or the on-chain state-check OP_VERIFY rejects (finding G1).
     *
     * <p>{@code kind} is {@code "state"} or {@code "raw"}. {@code script} is
     * populated (hex) for {@code raw} entries only; {@code state} entries take
     * the freshly computed continuation locking script from the caller. Data
     * outputs ({@code add_data_output}) are NOT included here — they are always
     * emitted after every state-class output, in their own {@code dataOutputs}
     * list.
     */
    public record OrderedOutput(String kind, long satoshis, String script) {}

    /**
     * Run the method body in strict mode: every {@code assert} binding's
     * condition is evaluated and the call throws
     * {@link AssertionFailureException} on failure.
     *
     * <p>Hash primitives (SHA-256, RIPEMD-160, hash160, hash256) are real.
     * ECDSA primitives ({@code checkSig}, {@code checkMultiSig},
     * {@code checkPreimage}) are mocked to {@code true}; for real ECDSA
     * verification use {@link #executeOnChainAuthoritative}.
     */
    public static ExecutionResult executeStrict(
        Map<String, Object> anf,
        String methodName,
        Map<String, Object> currentState,
        Map<String, Object> args,
        List<Object> constructorArgs
    ) {
        Run r = run(anf, methodName, currentState, args, constructorArgs, true, null, null);
        return new ExecutionResult(r.newState, r.dataOutputs, r.rawOutputs, r.outputs);
    }

    /**
     * Strict execution with a {@link WitnessContext} carrying off-chain
     * witness bytes ({@code _prevOutScript_<i>}, {@code _serialisedOutputs})
     * and mock preimage fields ({@code locktime}, {@code amount}, ...).
     *
     * <p>Mirrors the TS reference's
     * {@code c.setPrevOutScript / c.setSerialisedOutputs /
     * c.setMockPreimage / c.setMockPreimageBytes} setup channel used to
     * exercise the four intent-intrinsic fixtures end-to-end.
     */
    public static ExecutionResult executeStrict(
        Map<String, Object> anf,
        String methodName,
        Map<String, Object> currentState,
        Map<String, Object> args,
        List<Object> constructorArgs,
        WitnessContext witness
    ) {
        Run r = run(anf, methodName, currentState, args, constructorArgs, true, null, witness);
        return new ExecutionResult(r.newState, r.dataOutputs, r.rawOutputs, r.outputs);
    }

    /**
     * On-chain authoritative simulation: strict assert enforcement PLUS real
     * ECDSA verification ({@code checkSig}, {@code checkMultiSig}) and real
     * SHA-256 preimage check ({@code checkPreimage}) against the supplied
     * 32-byte BIP-143 sighash in {@code ctx}.
     *
     * <p>The {@code ctx} parameter is mandatory and carries the sighash, so
     * callers cannot invoke this entry point accidentally without supplying
     * the cryptographic inputs that verification needs.
     *
     * <p>{@code checkSig(sig, pk)} parses {@code pk} as a SEC1 secp256k1
     * point (compressed or uncompressed), parses {@code sig} as DER (with
     * an optional trailing sighash type byte stripped), and runs ECDSA
     * verification through BouncyCastle. Failure trips the enclosing
     * {@code assert(...)} and throws {@link AssertionFailureException}.
     *
     * <p>{@code checkMultiSig(sigs, pks)} runs {@code OP_CHECKMULTISIG} as
     * {@code Spend} does: last signature against last key first, the same
     * encoding gates on every examined pair, NULLFAIL on a failing check with
     * a non-empty signature (N-259, see {@link #verifyMultiSigReal}).
     * {@code sigs} and {@code pks} must be {@code List<?>} of hex strings or
     * byte arrays.
     *
     * <p>{@code checkPreimage(preimage)} computes
     * {@code SHA256(SHA256(preimage))} and compares to {@code ctx.sighash}
     * — the on-chain {@code OP_PUSH_TX} semantic.
     *
     * <p>F-0227: pass the BIP-143 preimage as the {@code txPreimage} argument,
     * as hex or {@code byte[]}. Every {@code extract*} builtin reads it. The
     * state in its scriptCode must be {@code currentState}, and the code in it
     * must be that of {@code ctx.artifact} with {@code constructorArgs}, from
     * after the OP_CODESEPARATOR the method checks the preimage at; anything else
     * throws {@link OnChainUnverifiableException}. So does a method that
     * creates a continuation: its output scripts cannot be rebuilt here, so the
     * preimage's hashOutputs cannot be checked.
     */
    public static ExecutionResult executeOnChainAuthoritative(
        Map<String, Object> anf,
        String methodName,
        Map<String, Object> currentState,
        Map<String, Object> args,
        List<Object> constructorArgs,
        OnChainCryptoContext ctx
    ) {
        if (ctx == null || ctx.sighash() == null || ctx.sighash().length != 32) {
            throw new IllegalArgumentException(
                "executeOnChainAuthoritative: ctx.sighash must be exactly 32 bytes"
            );
        }
        Run r = run(anf, methodName, currentState, args, constructorArgs, true, ctx, null);
        return new ExecutionResult(r.newState, r.dataOutputs, r.rawOutputs, r.outputs);
    }

    /**
     * Required cryptographic context for {@link #executeOnChainAuthoritative}.
     * {@code sighash} is the 32-byte BIP-143 sighash that crypto built-ins verify
     * against. {@code artifact} is the artifact the ANF belongs to. It is needed
     * when the method calls {@code checkPreimage}, as every stateful method does:
     * with the constructor args it gives the script the preimage must carry. A
     * null artifact refuses such a call.
     */
    public record OnChainCryptoContext(byte[] sighash, RunarArtifact artifact) {
        public OnChainCryptoContext {
            if (sighash != null) sighash = sighash.clone();
        }

        /** A context without the artifact, for methods without {@code checkPreimage}. */
        public OnChainCryptoContext(byte[] sighash) {
            this(sighash, null);
        }

        /** This context with the artifact set. */
        public OnChainCryptoContext withArtifact(RunarArtifact artifact) {
            return new OnChainCryptoContext(sighash, artifact);
        }

        @Override public byte[] sighash() { return sighash == null ? null : sighash.clone(); }

        /** Convenience constructor accepting a hex-encoded sighash. */
        public static OnChainCryptoContext fromHex(String hex) {
            return new OnChainCryptoContext(HEX.parseHex(hex));
        }
    }

    /**
     * What on-chain mode verifies against. {@code preimage} is the argument whose
     * hash256 is the sighash, after {@link #bindPreimage} has checked its
     * scriptCode; null when there is none.
     */
    static final class RealCrypto {
        final byte[] sighash;
        final byte[] preimage;
        /** A {@code checkPreimage} of that argument has passed in this run. */
        boolean preimageChecked;
        /** A non-empty signature has been checked in this run. */
        boolean signed;

        RealCrypto(byte[] sighash, byte[] preimage) {
            this.sighash = sighash;
            this.preimage = preimage;
        }
    }

    /**
     * Thrown when an {@code assert} binding's condition is falsy in strict
     * mode. Carries the contract method name plus the ANF binding name (e.g.
     * {@code t17}, {@code t8}) so a developer can pinpoint the exact failing
     * guard. Cross-tier wire format mirrors the TS / Go / Zig / Ruby SDKs:
     *
     * <pre>{@code
     * assert failed in <methodName>: binding '<bindingName>' evaluated to false
     * }</pre>
     */
    public static class AssertionFailureException extends RuntimeException {
        private final String methodName;
        private final String bindingName;

        public AssertionFailureException(String methodName, String bindingName) {
            super(formatMessage(methodName, bindingName));
            this.methodName = methodName == null ? "" : methodName;
            this.bindingName = bindingName == null ? "" : bindingName;
        }

        /**
         * Legacy single-arg constructor retained for source-compatibility with
         * callers that don't yet carry the method/binding context. The
         * standard message format is parsed when possible to populate the
         * fields; otherwise they default to empty strings.
         */
        public AssertionFailureException(String message) {
            super(message);
            this.methodName = "";
            this.bindingName = "";
        }

        public String methodName() { return methodName; }
        public String bindingName() { return bindingName; }

        private static String formatMessage(String methodName, String bindingName) {
            return "assert failed in " + (methodName == null ? "" : methodName)
                + ": binding '" + (bindingName == null ? "" : bindingName) + "' evaluated to false";
        }
    }

    /**
     * Thrown by {@link #executeOnChainAuthoritative} when a check of the
     * compiled script cannot be reproduced off chain, or the reproduction
     * disagrees with the preimage. A refusal, like every
     * {@link AssertionFailureException}.
     */
    public static final class OnChainUnverifiableException extends AssertionFailureException {
        private final String reason;

        public OnChainUnverifiableException(String methodName, String bindingName, String reason) {
            super(methodName, bindingName);
            this.reason = reason;
        }

        @Override public String getMessage() {
            return "on-chain check refused in " + methodName() + " at binding '" + bindingName() + "': " + reason;
        }
    }

    /** Thrown when the ANF IR is missing or refers to an unknown method. */
    public static final class InterpreterException extends RuntimeException {
        public InterpreterException(String message) {
            super(message);
        }
    }

    // ------------------------------------------------------------------
    // Top-level walk
    // ------------------------------------------------------------------

    private static final class Run {
        final Map<String, Object> newState;
        final List<DataOutput> dataOutputs;
        final List<DataOutput> rawOutputs;
        final List<OrderedOutput> outputs;
        Run(Map<String, Object> s, List<DataOutput> o, List<DataOutput> r, List<OrderedOutput> ord) {
            this.newState = s;
            this.dataOutputs = o;
            this.rawOutputs = r;
            this.outputs = ord;
        }
    }

    @SuppressWarnings("unchecked")
    private static Run run(
        Map<String, Object> anf,
        String methodName,
        Map<String, Object> currentState,
        Map<String, Object> args,
        List<Object> constructorArgs,
        boolean strict,
        OnChainCryptoContext onChain,
        WitnessContext witness
    ) {
        if (anf == null) {
            throw new InterpreterException("AnfInterpreter: anf IR is null");
        }
        if (currentState == null) currentState = Map.of();
        if (args == null) args = Map.of();
        if (constructorArgs == null) constructorArgs = List.of();

        List<Map<String, Object>> properties = listOfObjects(anf.get("properties"));
        List<Map<String, Object>> methods = listOfObjects(anf.get("methods"));

        Map<String, Object> method = null;
        for (Map<String, Object> m : methods) {
            String name = (String) m.get("name");
            boolean isPublic = m.get("isPublic") instanceof Boolean b && b;
            if (methodName.equals(name) && isPublic) {
                method = m;
                break;
            }
        }
        if (method == null) {
            throw new InterpreterException(
                "AnfInterpreter: method '" + methodName + "' not found in ANF IR"
            );
        }

        // Build constructor index for non-initialized properties
        Map<String, Integer> ctorIdx = new HashMap<>();
        int ci = 0;
        for (Map<String, Object> p : properties) {
            if (!p.containsKey("initialValue") || p.get("initialValue") == null) {
                ctorIdx.put((String) p.get("name"), ci);
                ci++;
            }
        }

        // Initialise environment with properties: mutable -> currentState,
        // non-initialised -> constructorArgs by ctor-param index, initialised
        // -> declared initialValue.
        Map<String, Object> env = new LinkedHashMap<>();
        for (Map<String, Object> p : properties) {
            String pname = (String) p.get("name");
            // A readonly property is part of the script, so on chain the state cannot
            // set it: its initial value or constructor arg wins.
            boolean fixed = onChain != null && Boolean.TRUE.equals(p.get("readonly"))
                && (p.get("initialValue") != null || ctorIdx.get(pname) < constructorArgs.size());
            if (currentState.containsKey(pname) && !fixed) {
                env.put(pname, currentState.get(pname));
            } else if (p.get("initialValue") != null) {
                env.put(pname, p.get("initialValue"));
            } else if (ctorIdx.containsKey(pname)) {
                int idx = ctorIdx.get(pname);
                if (idx < constructorArgs.size()) {
                    env.put(pname, constructorArgs.get(idx));
                }
            }
        }

        // Method params: skip implicit ones; map by name.
        // Auto-injected intent-intrinsic params (`_prevOutScript_<i>`,
        // `_serialisedOutputs`) read from the witness context instead of
        // `args`. Missing witness bytes raise InterpreterException with
        // the same "requires witness bytes" sentinel the TS reference uses.
        List<Map<String, Object>> params = listOfObjects(method.get("params"));
        for (Map<String, Object> param : params) {
            String pname = (String) param.get("name");
            // F-024 (R14): a caller that knows the continuation's satoshis
            // binds `_newAmount` (what `continuationAmount()` reads), and one
            // that knows the spent UTXO's satoshis passes them as an INTEGER
            // `txPreimage` (a real preimage is bytes), which `extractAmount`
            // then returns.
            boolean callerBound = ("_newAmount".equals(pname) && args.containsKey(pname))
                || ("txPreimage".equals(pname) && (isInteger(args.get(pname))
                    // F-0227: on-chain mode takes the real preimage, as hex or bytes.
                    || (onChain != null
                        && (args.get(pname) instanceof String || args.get(pname) instanceof byte[]))));
            if (IMPLICIT_PARAMS.contains(pname) && !callerBound) continue;
            if (pname != null && pname.startsWith("_prevOutScript_")) {
                int idx;
                try {
                    idx = Integer.parseInt(pname.substring("_prevOutScript_".length()));
                } catch (NumberFormatException nfe) {
                    idx = -1;
                }
                byte[] bytes = witness == null ? null : witness.prevOutScript(idx);
                if (bytes != null) {
                    env.put(pname, HEX.formatHex(bytes));
                    continue;
                }
                if (args.containsKey(pname)) {
                    env.put(pname, args.get(pname));
                    continue;
                }
                if (strict) {
                    throw new InterpreterException(
                        "extractPrevOutputScript(" + idx + ") requires witness bytes. "
                            + "Call WitnessContext.setPrevOutScript(" + idx
                            + ", bytes) before invoking the method."
                    );
                }
                continue;
            }
            if ("_serialisedOutputs".equals(pname)) {
                byte[] bytes = witness == null ? null : witness.serialisedOutputs();
                if (bytes != null) {
                    env.put(pname, HEX.formatHex(bytes));
                    continue;
                }
                if (args.containsKey(pname)) {
                    env.put(pname, args.get(pname));
                    continue;
                }
                if (strict) {
                    throw new InterpreterException(
                        "requireOutputP2PKH requires witness bytes. "
                            + "Call WitnessContext.setSerialisedOutputs(bytes) before invoking the method."
                    );
                }
                continue;
            }
            if (args.containsKey(pname)) {
                env.put(paramSlot(anf, pname), args.get(pname));
            } else if (pname != null && pname.endsWith("@local")) {
                // N-360: a property-named public param the method reassigns is
                // bound in the ANF under its `<name>@local` slot; the caller's
                // args (and the ABI) use the source name.
                String source = pname.substring(0, pname.length() - "@local".length());
                if (args.containsKey(source)) {
                    env.put(pname, args.get(source));
                }
            }
        }
        // F-024 (R14): with no caller-supplied `_newAmount`, model the honest
        // continuation — it keeps the input's value, i.e. whatever
        // `extractAmount(txPreimage)` answers in this run — so the injected
        // `_newAmount >= extractAmount(txPreimage)` check (enforced in strict
        // mode) and `continuationAmount()` reads see a defined amount.
        boolean hasNewAmountParam = params.stream().anyMatch(p -> "_newAmount".equals(p.get("name")));
        if (hasNewAmountParam && !env.containsKey("_newAmount")) {
            Object txp = env.get("txPreimage");
            env.put("_newAmount", isInteger(txp)
                ? toBigIntegerValue(txp)
                : (witness != null ? witness.mockBigInt("amount", BigInteger.valueOf(10_000)) : BigInteger.valueOf(10_000)));
        }

        Map<String, Object> stateDelta = new LinkedHashMap<>();
        List<DataOutput> dataOutputs = new ArrayList<>();
        List<DataOutput> rawOutputs = new ArrayList<>();
        // State-class outputs (state continuation + raw) in source order (finding G1).
        List<OrderedOutput> outputs = new ArrayList<>();

        Map<String, byte[]> scriptBytes = new HashMap<>();
        RealCrypto realCrypto = onChain == null ? null
            : new RealCrypto(onChain.sighash(), bindPreimage(onChain, params, anf, env, constructorArgs, methodName, scriptBytes));

        evalBindings(anf, listOfObjects(method.get("body")), env, stateDelta, dataOutputs, rawOutputs, outputs, strict, realCrypto, witness, methodName, scriptBytes);

        Map<String, Object> newState = new LinkedHashMap<>();
        newState.putAll(currentState);
        newState.putAll(stateDelta);
        return new Run(newState, dataOutputs, rawOutputs, outputs);
    }

    // ------------------------------------------------------------------
    // Binding evaluation
    // ------------------------------------------------------------------

    private static void evalBindings(
        Map<String, Object> anf,
        List<Map<String, Object>> bindings,
        Map<String, Object> env,
        Map<String, Object> stateDelta,
        List<DataOutput> dataOutputs,
        List<DataOutput> rawOutputs,
        List<OrderedOutput> outputs,
        boolean strict,
        RealCrypto realCrypto,
        WitnessContext witness,
        String methodName
    ) {
        // A fresh per-method-body side map for raw byte-array-op results
        // (& | ^ << >> ~).
        evalBindings(anf, bindings, env, stateDelta, dataOutputs, rawOutputs, outputs, strict, realCrypto, witness, methodName, new HashMap<>());
    }

    /** {@code scriptBytes}: the body's own raw-stack-bytes side map (see the full overload). */
    private static void evalBindings(
        Map<String, Object> anf,
        List<Map<String, Object>> bindings,
        Map<String, Object> env,
        Map<String, Object> stateDelta,
        List<DataOutput> dataOutputs,
        List<DataOutput> rawOutputs,
        List<OrderedOutput> outputs,
        boolean strict,
        RealCrypto realCrypto,
        WitnessContext witness,
        String methodName,
        Map<String, byte[]> scriptBytes
    ) {
        // F-164 (round 2): compute the mocked-prologue-assert identity set
        // once per bindings list (fresh for the top-level method body AND
        // for each private-method-call body — both route through this
        // overload), for plain strict mode only (on-chain mode keeps
        // enforcing both prologue asserts for real, unchanged).
        java.util.Set<Map<String, Object>> mockedPrologueAsserts = (strict && realCrypto == null)
            ? detectAutoInjectedPrologueAsserts(bindings)
            : java.util.Collections.emptySet();
        evalBindings(anf, bindings, env, stateDelta, dataOutputs, rawOutputs, outputs, strict, realCrypto, witness, methodName, new java.util.HashSet<>(), scriptBytes, mockedPrologueAsserts);
    }

    /**
     * F-164 (round 2): Java port of the TS reference's
     * {@code detectAutoInjectedPrologueAsserts}
     * (packages/runar-sdk/src/anf-interpreter.ts) — see that function's doc
     * comment for the full rationale. Structural (shape/position-based,
     * NOT binding-name-based) detection of the fixed 8-binding sequence
     * {@code compilers/java/.../passes/AnfLower.java}'s stateful-prologue
     * emitter injects at the START of every public StatefulSmartContract
     * method:
     *
     * <pre>
     * [0] load_param txPreimage
     * [1] check_preimage(preimage: [0])
     * [2] assert([1])                              &lt;- mocked in strict mode
     * [3] load_param txPreimage
     * [4] call extractSigHashType([3])
     * [5] load_const &lt;declared sighash mode&gt;
     * [6] bin_op === ([4], [5])
     * [7] assert([6])                              &lt;- mocked in strict mode
     * </pre>
     *
     * This sequence can only appear at index 0 of a bindings list — the
     * compiler emits it before a single line of developer code, so a
     * user-written assert (even one that also calls
     * {@code extractSigHashType}) is lowered AFTER it, at a later index,
     * and is never matched here.
     *
     * <p>We don't mark these two ANF nodes with the existing
     * {@code isAutoInjectedStateCheck} field the way the exit-time
     * continuation-hash assert is marked: that field is part of the
     * serialized ANF IR, and setting it on the prologue asserts would add
     * a key to {@code conformance/tests/*&#47;expected-ir.json} for every
     * stateful fixture — a compiler-golden move this item must not cause.
     * An {@link java.util.IdentityHashMap}-backed set is used so membership
     * is by object REFERENCE, not by structural equality (two developer-
     * written asserts with identical content must never collide with the
     * prologue's own nodes).
     */
    private static java.util.Set<Map<String, Object>> detectAutoInjectedPrologueAsserts(
        List<Map<String, Object>> body
    ) {
        java.util.Set<Map<String, Object>> result =
            java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        if (body.size() < 8) return result;
        Map<String, Object> b0 = body.get(0);
        Map<String, Object> b1 = body.get(1);
        Map<String, Object> b2 = body.get(2);
        Map<String, Object> b3 = body.get(3);
        Map<String, Object> b4 = body.get(4);
        Map<String, Object> b5 = body.get(5);
        Map<String, Object> b6 = body.get(6);
        Map<String, Object> b7 = body.get(7);
        Map<String, Object> v0 = asObject(b0.get("value"));
        Map<String, Object> v1 = asObject(b1.get("value"));
        Map<String, Object> v2 = asObject(b2.get("value"));
        Map<String, Object> v3 = asObject(b3.get("value"));
        Map<String, Object> v4 = asObject(b4.get("value"));
        Map<String, Object> v5 = asObject(b5.get("value"));
        Map<String, Object> v6 = asObject(b6.get("value"));
        Map<String, Object> v7 = asObject(b7.get("value"));
        if (v0 == null || !"load_param".equals(v0.get("kind")) || !"txPreimage".equals(v0.get("name"))) return result;
        if (v1 == null || !"check_preimage".equals(v1.get("kind"))) return result;
        if (v2 == null || !"assert".equals(v2.get("kind")) || !b1.get("name").equals(v2.get("value"))) return result;
        if (v3 == null || !"load_param".equals(v3.get("kind")) || !"txPreimage".equals(v3.get("name"))) return result;
        if (v4 == null || !"call".equals(v4.get("kind")) || !"extractSigHashType".equals(v4.get("func"))) return result;
        List<String> args4 = stringList(v4.get("args"));
        if (args4.isEmpty() || !args4.get(0).equals(b3.get("name"))) return result;
        if (v5 == null || !"load_const".equals(v5.get("kind"))) return result;
        if (v6 == null || !"bin_op".equals(v6.get("kind")) || !"===".equals(v6.get("op"))
            || !b4.get("name").equals(v6.get("left")) || !b5.get("name").equals(v6.get("right"))) return result;
        if (v7 == null || !"assert".equals(v7.get("kind")) || !b6.get("name").equals(v7.get("value"))) return result;
        result.add(v2);
        result.add(v7);
        return result;
    }

    /**
     * Walk the binding list, propagating the continuation-taint set used
     * to skip the auto-injected stateful-contract continuation-hash assert
     * under strict mode. Bindings whose value is a {@code computeStateOutput}
     * call or {@code get_state_script} ANF node mark the head of the
     * synthetic continuation-hash subgraph; downstream bindings that consume
     * a tainted ref inherit the taint. Mirrors the Python reference's
     * {@code continuation_taint} mechanism.
     */
    private static void evalBindings(
        Map<String, Object> anf,
        List<Map<String, Object>> bindings,
        Map<String, Object> env,
        Map<String, Object> stateDelta,
        List<DataOutput> dataOutputs,
        List<DataOutput> rawOutputs,
        List<OrderedOutput> outputs,
        boolean strict,
        RealCrypto realCrypto,
        WitnessContext witness,
        String methodName,
        java.util.Set<String> continuationTaint,
        // Per-binding raw stack bytes for byte-array-op results (& | ^ << >> ~).
        // Keyed by binding name; lets a chained op read the real (possibly
        // non-minimal) length of a prior op's result instead of re-minimising
        // its numeric value. `env` stays pure (decoded values) so state
        // serialization is unaffected.
        Map<String, byte[]> scriptBytes,
        // F-164 (round 2): identity set of the auto-injected prologue's two
        // assert VALUE nodes (checkPreimage's assert + the sighash-type
        // assert) — see detectAutoInjectedPrologueAsserts. Computed once
        // per bindings list by the short evalBindings overload; threaded
        // unchanged through nested if/loop recursion here so object
        // identity keeps working regardless of nesting depth.
        java.util.Set<Map<String, Object>> mockedPrologueAsserts
    ) {
        for (Map<String, Object> binding : bindings) {
            String bindingName = (String) binding.get("name");
            Map<String, Object> valueNode = asObject(binding.get("value"));
            Object val = evalValue(anf, valueNode, env, stateDelta, dataOutputs, rawOutputs, outputs, strict, realCrypto, witness, methodName, bindingName, continuationTaint, scriptBytes, mockedPrologueAsserts);
            env.put(bindingName, val);
            // A ByteString that an operation makes is not the argument whose name it takes.
            if (val instanceof String && List.of("call", "bin_op", "unary_op").contains(valueNode.get("kind"))) {
                scriptBytes.remove(bindingName);
            }
            if (isContinuationOrigin(valueNode) || refsTainted(valueNode, continuationTaint)) {
                continuationTaint.add(bindingName);
            }
        }
    }

    private static boolean isContinuationOrigin(Map<String, Object> value) {
        if (value == null) return false;
        String kind = String.valueOf(value.getOrDefault("kind", ""));
        if ("call".equals(kind)) {
            Object f = value.get("func");
            if ("computeStateOutput".equals(f)
                || "buildChangeOutput".equals(f)
                || "buildDataOutput".equals(f)
                || "buildRawOutput".equals(f)) {
                return true;
            }
        }
        if ("get_state_script".equals(kind)
            || "add_output".equals(kind)
            || "add_raw_output".equals(kind)
            || "add_data_output".equals(kind)) {
            return true;
        }
        return false;
    }

    /** Return true if any ref-shaped field of {@code value} names a tainted binding. */
    private static boolean refsTainted(Map<String, Object> value, java.util.Set<String> taint) {
        if (value == null || taint.isEmpty()) return false;
        for (String k : new String[]{"left", "right", "operand", "object", "cond"}) {
            Object v = value.get(k);
            if (v instanceof String s && taint.contains(s)) return true;
        }
        Object args = value.get("args");
        if (args instanceof List<?> raw) {
            for (Object a : raw) {
                if (a instanceof String s && taint.contains(s)) return true;
            }
        }
        Object v = value.get("value");
        if (v instanceof String s) {
            String ref = s.startsWith("@ref:") ? s.substring(5) : s;
            if (taint.contains(ref)) return true;
        }
        for (String k : new String[]{"satoshis", "scriptBytes", "preimage"}) {
            Object x = value.get(k);
            if (x instanceof String s && taint.contains(s)) return true;
        }
        Object sv = value.get("stateValues");
        if (sv instanceof List<?> raw) {
            for (Object a : raw) {
                if (a instanceof String s && taint.contains(s)) return true;
            }
        }
        return false;
    }

    private static Object evalValue(
        Map<String, Object> anf,
        Map<String, Object> value,
        Map<String, Object> env,
        Map<String, Object> stateDelta,
        List<DataOutput> dataOutputs,
        List<DataOutput> rawOutputs,
        List<OrderedOutput> outputs,
        boolean strict,
        RealCrypto realCrypto,
        WitnessContext witness,
        String methodName,
        String bindingName,
        java.util.Set<String> continuationTaint,
        Map<String, byte[]> scriptBytes,
        java.util.Set<Map<String, Object>> mockedPrologueAsserts
    ) {
        String kind = String.valueOf(value.getOrDefault("kind", ""));

        switch (kind) {
            case "load_param": {
                // F-0202: a private helper's parameter slot holds the caller's
                // stack item, so its raw bytes (seeded under the param name by
                // evalMethodCall) follow the load. A public method's params
                // have no entry: this clears.
                String slot = paramSlot(anf, (String) value.get("name"));
                aliasScriptBytes(scriptBytes, slot, bindingName);
                return env.get(slot);
            }
            case "load_prop": {
                // F-0488: the property slot keeps the exact bytes update_prop
                // left there.
                aliasScriptBytes(scriptBytes, (String) value.get("name"), bindingName);
                return env.get((String) value.get("name"));
            }
            case "load_const": {
                Object v = value.get("value");
                if (v instanceof String s && s.startsWith("@ref:")) {
                    String target = s.substring(5);
                    aliasScriptBytes(scriptBytes, target, bindingName);
                    return env.get(target);
                }
                // On-disk ANF spells every bigint as a `"<decimal>n"` STRING
                // (see `jsonWithBigInt` in runar-cli's compile command) — that
                // is the artifact every SDK loads with a bare JSON parse.
                // Decode it here so a const operand is a BigInteger, not a
                // String: the byte-op paths below gate on
                // `!(operand instanceof String)`, so leaving it a string
                // silently routes `<< >> & | ^ ~` down the ByteString branch
                // and the SDK builds a continuation the deployed script
                // disagrees with (NEW-008). Go / Rust / Zig already decode
                // this shape; this makes all seven agree with the script.
                //
                // Unambiguous: ANF ByteString literals are hex and `n` is not
                // a hex digit, so `^-?\d+n$` cannot be a bytestring.
                if (v instanceof String s && BIGINT_LITERAL.matcher(s).matches()) {
                    return new BigInteger(s.substring(0, s.length() - 1));
                }
                return v;
            }
            case "bin_op": {
                String op = (String) value.get("op");
                String leftRef = (String) value.get("left");
                String rightRef = (String) value.get("right");
                Object left = env.get(leftRef);
                Object right = env.get(rightRef);
                String resultType = (String) value.get("result_type");
                // Numeric byte-array ops (& | ^ << >>) thread the operands' real
                // stack bytes so chained expressions match the deployed script:
                // a shift/bitwise result can be non-minimal (e.g. `2 << 8`
                // leaves a 1-byte 0x00, whereas the minimal encoding of 0 is
                // empty), and the next length-sensitive op must see that real
                // length. An operand's bytes are the side-map entry if present,
                // else the minimal encoding of its numeric value. ByteString
                // ops (result_type 'bytes' / string operands) fall through to
                // evalBinOp's minimal-operand path.
                boolean isNumericByteOp =
                    ("&".equals(op) || "|".equals(op) || "^".equals(op)
                        || "<<".equals(op) || ">>".equals(op))
                    && !"bytes".equals(resultType)
                    && !(left instanceof String)
                    && !(right instanceof String);
                if (isNumericByteOp) {
                    byte[] ab = scriptBytes.containsKey(leftRef)
                        ? scriptBytes.get(leftRef)
                        : MockCrypto.encodeScriptNumber(toBigInt(left));
                    byte[] rb;
                    if ("<<".equals(op) || ">>".equals(op)) {
                        // Shift count is read as a number on-chain — only `ab`'s
                        // length is significant, so the count operand's bytes
                        // are never consulted for length. But being read AS A
                        // NUMBER means the count must be minimally encoded, or
                        // the shift aborts.
                        assertMinimalNumericOperand(scriptBytes, rightRef, right);
                        rb = scriptNumberShiftBytes(op, ab, toBigInt(right));
                    } else {
                        byte[] bb = scriptBytes.containsKey(rightRef)
                            ? scriptBytes.get(rightRef)
                            : MockCrypto.encodeScriptNumber(toBigInt(right));
                        rb = scriptNumberBitwiseBytes(op, ab, bb);
                    }
                    scriptBytes.put(bindingName, rb);
                    return MockCrypto.decodeScriptNumber(rb);
                }
                // Numeric consumers decode BOTH operands with fRequireMinimal,
                // so a threaded non-minimal intermediate (e.g. the 1-byte
                // [0x00] that `1 >> 1` leaves) aborts the script rather than
                // silently re-minimising to 0. Byte-typed ops are exempt: they
                // never carry threaded bytes and OP_CAT/OP_EQUAL impose no
                // numeric decode.
                boolean isBytesPath = "bytes".equals(resultType)
                    || (left instanceof String && right instanceof String);
                if (isNumericConsumerOp(op) && !isBytesPath) {
                    assertMinimalNumericOperand(scriptBytes, leftRef, left);
                    assertMinimalNumericOperand(scriptBytes, rightRef, right);
                }
                return evalBinOp(op, left, right, resultType);
            }
            case "unary_op": {
                String op = (String) value.get("op");
                String operandRef = (String) value.get("operand");
                Object operand = env.get(operandRef);
                String resultType = (String) value.get("result_type");
                // OP_INVERT threads the operand's real stack bytes too
                // (length-preserving): `~(2 << 8)` inverts the 1-byte 0x00 to
                // 0xff (= -127 decoded), not the minimal encoding of 0.
                if ("~".equals(op) && !"bytes".equals(resultType) && !(operand instanceof String)) {
                    byte[] ab = scriptBytes.containsKey(operandRef)
                        ? scriptBytes.get(operandRef)
                        : MockCrypto.encodeScriptNumber(toBigInt(operand));
                    byte[] rb = scriptNumberInvertBytes(ab);
                    scriptBytes.put(bindingName, rb);
                    return MockCrypto.decodeScriptNumber(rb);
                }
                // Every other unary op reads its operand as a script NUMBER
                // (`-` -> OP_NEGATE) or coerces it to a boolean (`!` ->
                // OP_NOT), both fRequireMinimal decodes. `~` never reaches here
                // on the numeric path — it is a byte op and must keep accepting
                // non-minimal bytes.
                assertMinimalNumericOperand(scriptBytes, operandRef, operand);
                return evalUnaryOp(op, operand, resultType);
            }
            case "call": {
                String func = (String) value.get("func");
                List<String> argNames = stringList(value.get("args"));
                // X-0044: verifyRabinSig reads each operand's STACK BYTES (the
                // script appends 0x00 and applies OP_BIN2NUM, F-144), so it
                // takes the threaded bytes and skips the minimal-operand gate
                // below: OP_CAT does not require a minimal encoding.
                if ("verifyRabinSig".equals(func)) {
                    return verifyRabinSig(argNames, env, scriptBytes);
                }
                // The single funnel every numeric builtin (`abs`, `min`, `max`,
                // `within`, `safediv`, `clamp`, `sign`, `bool`, ...) reads its
                // operands through. A bigint argument is exactly what those builtins
                // decode with fRequireMinimal on chain. The only ByteString with an
                // entry here is the bound preimage, which the gate skips, so gating
                // every argument costs nothing and cannot miss a builtin.
                // `pack` is exempt (#320): it opens with OP_BIN2NUM, which
                // normalises.
                if (!"pack".equals(func)) {
                    for (String n : argNames) {
                        assertMinimalNumericOperand(scriptBytes, n, env.get(n));
                    }
                }
                List<Object> argVals = new ArrayList<>(argNames.size());
                for (String n : argNames) argVals.add(env.get(n));
                // Strict mode: a `call(assert, x)` lowering path enforces the
                // predicate the same way the dedicated `assert` ANF node does.
                if (strict && "assert".equals(func)) {
                    Object pred = argVals.isEmpty() ? null : argVals.get(0);
                    if (!isTruthy(pred)) {
                        throw new AssertionFailureException(methodName, bindingName);
                    }
                    return null;
                }
                if (realCrypto != null && "checkPreimage".equals(func)) {
                    Object preimage = argVals.isEmpty() ? null : argVals.get(0);
                    boolean bound = !argNames.isEmpty() && scriptBytes.containsKey(argNames.get(0));
                    return checkBoundPreimage(preimage, bound, realCrypto, methodName, bindingName, Map.of());
                }
                if (realCrypto != null && !argVals.isEmpty()
                    && ("checkSig".equals(func) || "checkMultiSig".equals(func))) {
                    checkSignatureDigest(argVals.get(0), realCrypto, methodName, bindingName);
                }
                return evalCall(func, argVals, realCrypto, witness);
            }
            case "method_call": {
                String mname = (String) value.get("method");
                List<String> argNames = stringList(value.get("args"));
                List<Object> argVals = new ArrayList<>(argNames.size());
                for (String n : argNames) argVals.add(env.get(n));
                return evalMethodCall(anf, mname, argVals, env, stateDelta, dataOutputs, rawOutputs, outputs, strict, realCrypto, witness, methodName, argNames, bindingName, scriptBytes);
            }
            case "if": {
                Object cond = env.get((String) value.get("cond"));
                List<Map<String, Object>> branch = isTruthy(cond)
                    ? listOfObjects(value.get("then"))
                    : listOfObjects(value.get("else"));
                Map<String, Object> childEnv = new LinkedHashMap<>(env);
                evalBindings(anf, branch, childEnv, stateDelta, dataOutputs, rawOutputs, outputs, strict, realCrypto, witness, methodName, continuationTaint, scriptBytes, mockedPrologueAsserts);
                env.putAll(childEnv);
                if (!branch.isEmpty()) {
                    String lastName = (String) branch.get(branch.size() - 1).get("name");
                    aliasScriptBytes(scriptBytes, lastName, bindingName);
                    return childEnv.get(lastName);
                }
                return null;
            }
            case "loop": {
                long count = toBigInt(value.get("count")).longValueExact();
                String iterVar = (String) value.getOrDefault("iterVar", "");
                // Iteration `i` binds `iterVar = start + i*step` (issue #121).
                // Older ANF payloads without start/step describe zero-start
                // counting-up loops.
                BigInteger start = value.containsKey("start")
                    ? toBigInt(value.get("start")) : BigInteger.ZERO;
                BigInteger step = value.containsKey("step")
                    ? toBigInt(value.get("step")) : BigInteger.ONE;
                List<Map<String, Object>> body = listOfObjects(value.get("body"));
                Object lastVal = null;
                for (long i = 0; i < count; i++) {
                    env.put(iterVar, start.add(step.multiply(BigInteger.valueOf(i))));
                    Map<String, Object> loopEnv = new LinkedHashMap<>(env);
                    evalBindings(anf, body, loopEnv, stateDelta, dataOutputs, rawOutputs, outputs, strict, realCrypto, witness, methodName, continuationTaint, scriptBytes, mockedPrologueAsserts);
                    env.putAll(loopEnv);
                    if (!body.isEmpty()) {
                        String lastName = (String) body.get(body.size() - 1).get("name");
                        aliasScriptBytes(scriptBytes, lastName, bindingName);
                        lastVal = loopEnv.get(lastName);
                    }
                }
                return lastVal;
            }
            case "assert": {
                if (strict) {
                    // Marker-based skip: the compiler auto-emits the final
                    // continuation-hash check on every stateful-contract
                    // method (hash256(continuationOutputs) ===
                    // extractOutputHash(preimage)). The lowering pass
                    // (compilers/java/.../passes/AnfLower.java) tags ONLY
                    // that assert with isAutoInjectedStateCheck: true.
                    // The on-chain VM is the authoritative source for the
                    // check; we have no script bytes off-chain to make
                    // hash256(continuation) === extractOutputHash(preimage)
                    // hold. Developer-written covenant asserts with the
                    // identical IR shape carry no marker and ARE enforced
                    // (the previous taint heuristic misfired on them; see
                    // BUG-002).
                    if (Boolean.TRUE.equals(value.get("isAutoInjectedStateCheck"))) {
                        // F-0227: on-chain mode must not skip a check it cannot make.
                        if (realCrypto != null) {
                            throw new OnChainUnverifiableException(methodName, bindingName,
                                "the continuation outputs cannot be rebuilt off-chain, so their hash cannot be "
                                    + "checked against the preimage hashOutputs");
                        }
                        return null;
                    }
                    // F-164 (round 2): the auto-injected prologue's
                    // checkPreimage assert and sighash-type assert
                    // (detected structurally — see
                    // detectAutoInjectedPrologueAsserts) are mocked in
                    // plain strict mode, matching PROTOCOL.md's documented
                    // "crypto built-ins still mock-return true" contract.
                    // Always empty when realCrypto is set (computed by the
                    // short evalBindings overload), so
                    // executeOnChainAuthoritative keeps enforcing both for
                    // real.
                    if (mockedPrologueAsserts.contains(value)) {
                        return null;
                    }
                    String predRef = (String) value.get("value");
                    Object cond = env.get(predRef);
                    if (!isTruthy(cond)) {
                        throw new AssertionFailureException(methodName, bindingName);
                    }
                }
                return null;
            }
            case "check_preimage": {
                // F-164: mirrors the "checkPreimage" call-path case below
                // (mock TRUE unless a real-crypto context is active) — same
                // mock/real split, regardless of whether a WitnessContext
                // is also present.
                if (realCrypto == null) return Boolean.TRUE;
                String preRef = (String) value.get("preimage");
                return checkBoundPreimage(
                    env.get(preRef), scriptBytes.containsKey(preRef), realCrypto, methodName, bindingName, value);
            }
            case "raw_script": {
                if (realCrypto == null) return null;
                throw new OnChainUnverifiableException(methodName, bindingName,
                    "an asm() span of the method cannot be checked off-chain");
            }
            // bindPreimage has compared the state in the preimage with currentState.
            case "deserialize_state":
                return null;
            case "update_prop": {
                String pname = (String) value.get("name");
                Object newVal = env.get((String) value.get("value"));
                env.put(pname, newVal);
                stateDelta.put(pname, newVal);
                // F-0488: the script renames the value's slot to the property;
                // no re-encoding happens until the state is serialized at the end.
                aliasScriptBytes(scriptBytes, (String) value.get("value"), pname);
                return null;
            }
            case "add_output": {
                List<String> stateValues = stringList(value.get("stateValues"));
                if (!stateValues.isEmpty() && anf != null) {
                    List<String> mutableProps = new ArrayList<>();
                    for (Map<String, Object> p : listOfObjects(anf.get("properties"))) {
                        boolean ro = p.get("readonly") instanceof Boolean b && b;
                        if (!ro) mutableProps.add((String) p.get("name"));
                    }
                    for (int i = 0; i < stateValues.size() && i < mutableProps.size(); i++) {
                        Object resolved = env.get(stateValues.get(i));
                        // env is NOT written: only update_prop changes a property
                        // (#197); a later load_prop must not see this output's value.
                        stateDelta.put(mutableProps.get(i), resolved);
                    }
                }
                // Record the state continuation output in source order (finding
                // G1): a method may interleave raw outputs around it, and the
                // on-chain covenant folds them into hashOutputs in exactly this
                // order. `script` is null — the caller supplies the freshly
                // computed continuation locking script.
                long stateSats = toBigInt(env.get((String) value.get("satoshis"))).longValueExact();
                outputs.add(new OrderedOutput("state", stateSats, null));
                return null;
            }
            case "add_data_output": {
                String satRef = (String) value.getOrDefault("satoshis", "");
                String scriptRef = (String) value.getOrDefault("scriptBytes", "");
                long sats = toBigInt(env.get(satRef)).longValueExact();
                Object scriptVal = env.get(scriptRef);
                String scriptHex = scriptVal instanceof String s ? s : "";
                dataOutputs.add(new DataOutput(sats, scriptHex));
                return null;
            }
            case "add_raw_output": {
                // `addRawOutput(satoshis, scriptBytes)`. The simulator does
                // NOT introspect the script bytes (they're caller-supplied
                // raw locking script); it forwards them in the result
                // envelope so an off-chain transaction builder can splice
                // the output in at the correct index. Crypto built-ins
                // remain mocked even in strict mode.
                long sats = toBigInt(env.get((String) value.get("satoshis"))).longValueExact();
                String script = (String) env.get((String) value.get("scriptBytes"));
                if (script == null) script = "";
                rawOutputs.add(new DataOutput(sats, script));
                // Also record in the ordered state-class output list so a
                // transaction builder can emit it at the correct source-order
                // index (finding G1).
                outputs.add(new OrderedOutput("raw", sats, script));
                return null;
            }
            case "array_literal": {
                // N-259: the element values, in order. Its only consumer is
                // checkMultiSig, which lenient mode mocks to true and on-chain
                // mode verifies over these lists; returning null made on-chain
                // checkMultiSig answer false for every input, a valid multisig
                // included.
                List<Object> out = new ArrayList<>();
                Object elems = value.get("elements");
                if (elems instanceof List<?> refs) {
                    for (Object ref : refs) out.add(env.get((String) ref));
                }
                return out;
            }
            default:
                if (CHAIN_ONLY_KINDS.contains(kind)) return null;
                return null;
        }
    }

    /**
     * The {@code env} / {@code scriptBytes} key of parameter {@code name}. A
     * property and a parameter of one name are two values on chain, so the
     * parameter gets a key of its own: {@code load_param} and {@code load_prop}
     * must not read each other's value.
     */
    private static String paramSlot(Map<String, Object> anf, String name) {
        boolean shadowed = anf != null && listOfObjects(anf.get("properties")).stream()
            .anyMatch(p -> name.equals(p.get("name")));
        return shadowed ? name + "@param" : name;
    }

    private static Object evalMethodCall(
        Map<String, Object> anf,
        String methodName,
        List<Object> argVals,
        Map<String, Object> callerEnv,
        Map<String, Object> stateDelta,
        List<DataOutput> dataOutputs,
        List<DataOutput> rawOutputs,
        List<OrderedOutput> outputs,
        boolean strict,
        RealCrypto realCrypto,
        WitnessContext witness,
        String callerMethodName,
        List<String> argNames,
        String bindingName,
        Map<String, byte[]> callerScriptBytes
    ) {
        if (anf == null || methodName == null) return null;
        for (Map<String, Object> m : listOfObjects(anf.get("methods"))) {
            String name = (String) m.get("name");
            boolean isPublic = m.get("isPublic") instanceof Boolean b && b;
            if (methodName.equals(name) && !isPublic) {
                Map<String, Object> callEnv = new LinkedHashMap<>();
                // Copy property values from caller env
                for (Map<String, Object> p : listOfObjects(anf.get("properties"))) {
                    String pname = (String) p.get("name");
                    if (callerEnv.containsKey(pname)) callEnv.put(pname, callerEnv.get(pname));
                }
                // A helper reads `this.txPreimage` as `load_prop txPreimage`,
                // but it is not a property, so carry the caller's binding (the
                // F-024 integer input amount) or `extractAmount` in the helper
                // answers the placeholder (ports #172).
                if (callerEnv.containsKey("txPreimage")) callEnv.put("txPreimage", callerEnv.get("txPreimage"));
                // Map params to args. F-0202: the helper has its own
                // binding-name scope, so it gets its own side map, never the
                // caller's; the raw stack bytes of each argument cross the
                // boundary under the parameter's name.
                // F-0488: so do the bytes of each property, in both directions.
                Map<String, byte[]> callScriptBytes = new HashMap<>();
                for (Map<String, Object> p : listOfObjects(anf.get("properties"))) {
                    byte[] raw = callerScriptBytes.get((String) p.get("name"));
                    if (raw != null) callScriptBytes.put((String) p.get("name"), raw);
                }
                List<Map<String, Object>> params = listOfObjects(m.get("params"));
                for (int i = 0; i < params.size() && i < argVals.size(); i++) {
                    String slot = paramSlot(anf, (String) params.get(i).get("name"));
                    callEnv.put(slot, argVals.get(i));
                    byte[] raw = callerScriptBytes.get(argNames.get(i));
                    if (raw != null) callScriptBytes.put(slot, raw);
                    else callScriptBytes.remove(slot);
                }
                List<Map<String, Object>> body = listOfObjects(m.get("body"));
                Map<String, Object> childDelta = new LinkedHashMap<>();
                // Strict-mode failures inside a private helper still report
                // the public method name the caller invoked. Mirrors how the
                // TS SDK threads `methodName` through evalMethodCall.
                evalBindings(anf, body, callEnv, childDelta, dataOutputs, rawOutputs, outputs, strict, realCrypto, witness, callerMethodName, callScriptBytes);
                // The call's value IS the helper's last binding: carry its raw
                // bytes out, or clear a stale entry under this binding's name.
                byte[] returned = body.isEmpty()
                    ? null : callScriptBytes.get((String) body.get(body.size() - 1).get("name"));
                if (returned != null) {
                    callerScriptBytes.put(bindingName, returned);
                } else {
                    callerScriptBytes.remove(bindingName);
                }
                stateDelta.putAll(childDelta);
                // Mirror property mutations back into caller env
                for (Map.Entry<String, Object> e : childDelta.entrySet()) {
                    callerEnv.put(e.getKey(), e.getValue());
                    byte[] raw = callScriptBytes.get(e.getKey());
                    if (raw != null) callerScriptBytes.put(e.getKey(), raw);
                    else callerScriptBytes.remove(e.getKey());
                }
                if (!body.isEmpty()) {
                    return callEnv.get((String) body.get(body.size() - 1).get("name"));
                }
                return null;
            }
        }
        return null;
    }

    // ------------------------------------------------------------------
    // Binary ops
    // ------------------------------------------------------------------

    static Object evalBinOp(String op, Object left, Object right, String resultType) {
        if ("bytes".equals(resultType) || (isHexString(left) && isHexString(right))) {
            return evalBytesBinOp(op, asString(left), asString(right));
        }
        BigInteger l = toBigInt(left);
        BigInteger r = toBigInt(right);
        switch (op) {
            case "+":  return l.add(r);
            case "-":  return l.subtract(r);
            case "*":  return l.multiply(r);
            // N-102: OP_DIV / OP_MOD abort the script on a zero divisor, so
            // there is no post-state to compute (same refusal as safediv).
            case "/":
                if (r.signum() == 0) throw new InterpreterException("OP_DIV: division by zero (the script aborts here)");
                return l.divide(r);
            case "%":
                if (r.signum() == 0) throw new InterpreterException("OP_MOD: modulo by zero (the script aborts here)");
                return l.remainder(r);
            case "==": case "===": return l.compareTo(r) == 0;
            case "!=": case "!==": return l.compareTo(r) != 0;
            case "<":  return l.compareTo(r) < 0;
            case "<=": return l.compareTo(r) <= 0;
            case ">":  return l.compareTo(r) > 0;
            case ">=": return l.compareTo(r) >= 0;
            case "&&": case "and": return isTruthy(left) && isTruthy(right);
            case "||": case "or":  return isTruthy(left) || isTruthy(right);
            // & | ^ << >> compile to OP_AND/OP_OR/OP_XOR/OP_LSHIFT/OP_RSHIFT,
            // which operate on the operands' minimal script-number BYTES, not
            // their numeric value. Route through the byte-array helpers so the
            // interpreter agrees with the deployed script byte-for-byte.
            case "&":  case "|":  case "^":  return scriptNumberBitwise(op, l, r);
            case "<<": case ">>": return scriptNumberShift(op, l, r);
            default:   return BigInteger.ZERO;
        }
    }

    private static Object evalBytesBinOp(String op, String left, String right) {
        switch (op) {
            case "+":  return left + right;
            // F-0626: OP_EQUAL compares bytes, so hex case must not matter.
            case "==": case "===": return left.equalsIgnoreCase(right);
            case "!=": case "!==": return !left.equalsIgnoreCase(right);
            // D12 BM-F4: OP_AND / OP_OR / OP_XOR on ByteStrings -- bytewise, and
            // the script aborts when the operands differ in length. This used
            // to return "" (an invented value the covenant refuses).
            case "&": case "|": case "^": {
                byte[] a = HEX.parseHex(left);
                byte[] b = HEX.parseHex(right);
                if (a.length != b.length) {
                    String name = op.equals("&") ? "OP_AND" : op.equals("|") ? "OP_OR" : "OP_XOR";
                    throw new InterpreterException(name + ": operands of " + a.length + " and " + b.length
                        + " bytes -- the script aborts on a length mismatch");
                }
                byte[] r = new byte[a.length];
                for (int i = 0; i < a.length; i++) {
                    int x = a[i] & 0xff, y = b[i] & 0xff;
                    r[i] = (byte) (op.equals("&") ? (x & y) : op.equals("|") ? (x | y) : (x ^ y));
                }
                return HEX.formatHex(r);
            }
            default:
                throw new InterpreterException(
                    "ANF interpreter does not model the binary operator '" + op + "' on ByteString operands");
        }
    }

    private static Object evalUnaryOp(String op, Object operand, String resultType) {
        if ("bytes".equals(resultType)) {
            if ("~".equals(op)) {
                byte[] data = HEX.parseHex(asString(operand));
                byte[] out = new byte[data.length];
                for (int i = 0; i < data.length; i++) out[i] = (byte) (~data[i] & 0xff);
                return HEX.formatHex(out);
            }
            return operand;
        }
        BigInteger v = toBigInt(operand);
        switch (op) {
            case "-":  return v.negate();
            case "!":  case "not": return !isTruthy(operand);
            // OP_INVERT flips the operand's script-number BYTES, not native
            // two's-complement ~n (~5 is -122 on-chain, not -6).
            case "~":  return scriptNumberInvert(v);
            default:   return v;
        }
    }

    // ------------------------------------------------------------------
    // Script-number bitwise / shift semantics (byte-array ops, NOT numeric)
    // ------------------------------------------------------------------
    //
    // OP_AND/OP_OR/OP_XOR/OP_INVERT/OP_LSHIFT/OP_RSHIFT operate on the RAW BYTES
    // of the operands' minimal script-number encoding, not on their numeric
    // value (spec/opcodes.md). AND/OR/XOR require equal-length operands and
    // abort otherwise; shifts treat the byte array as a big-endian bit string
    // and preserve its length (LSHIFT masks off overflow MSBs). These helpers
    // reproduce EXACTLY what the deployed script's opcode handlers do, so the
    // interpreter (which models values as BigInteger) agrees with the on-chain
    // script byte-for-byte. Mirrors the TS reference
    // packages/runar-testing/src/vm/utils.ts scriptNumber*. Callers convert
    // BigInteger -> minimal bytes -> byte op -> BigInteger.

    // The *Bytes helpers operate on RAW stack bytes (the exact byte array a
    // value occupies on the deployed script's stack), NOT a value's minimal
    // encoding. This matters for CHAINED expressions: a shift/bitwise RESULT can
    // be a non-minimal byte array (e.g. `2 << 8` leaves a 1-byte 0x00), and
    // feeding it to a length-sensitive `& | ^`/shift must see that real length
    // to agree with the deployed script. The interpreter threads these bytes via
    // a per-binding side map (see the `bin_op`/`unary_op` cases in evalValue);
    // values from other sources (literals, arithmetic) are minimal on-chain. The
    // BigInteger wrappers below re-encode operands to their minimal bytes and are
    // used by the single-op truth-table tests only.

    /**
     * Carry a binding's raw stack bytes across an ALIAS — a binding whose value
     * IS another binding's slot: the {@code load_const "@ref:<name>"} every
     * local rebind lowers to, an {@code if} adopting its taken arm's last
     * value, a {@code loop} adopting its body's. Without this, a chained
     * length-sensitive op re-minimises the aliased value and disagrees with the
     * deployed script (NEW-006: {@code (4n ^ 4n)} is a 1-byte {@code 0x00} on
     * the stack but empty when re-minimised from {@code 0n}).
     *
     * <p>The same holds for {@code update_prop} and {@code load_prop} (F-0488):
     * StackLower renames or copies the stack slot in every one of these cases
     * and never emits an OP_BIN2NUM. Mirrors {@code aliasScriptBytes} in the TS
     * SDK's anf-interpreter.
     *
     * <p>CLEARS when the source has no entry: the alias target is then a
     * freshly pushed, minimal value, so a stale entry left by an earlier
     * binding of the SAME name ({@code let m0 = 4n ^ 4n; m0 = 300n;}) would
     * otherwise be read as this slot's width — a silently wrong value rather
     * than a throw.
     */
    private static void aliasScriptBytes(Map<String, byte[]> scriptBytes, String from, String to) {
        byte[] bytes = scriptBytes.get(from);
        if (bytes != null) {
            scriptBytes.put(to, bytes);
        } else {
            scriptBytes.remove(to);
        }
    }

    /** OP_AND/OP_OR/OP_XOR on raw stack bytes. Aborts (throws) on a length
     *  mismatch, exactly like the on-chain opcodes. */
    public static byte[] scriptNumberBitwiseBytes(String op, byte[] av, byte[] bv) {
        if (av.length != bv.length) {
            String name = "&".equals(op) ? "OP_AND" : "|".equals(op) ? "OP_OR" : "OP_XOR";
            throw new InterpreterException(name + ": operands must be same length");
        }
        byte[] result = new byte[av.length];
        for (int i = 0; i < av.length; i++) {
            int x = av[i] & 0xff;
            int y = bv[i] & 0xff;
            int r = "&".equals(op) ? (x & y) : "|".equals(op) ? (x | y) : (x ^ y);
            result[i] = (byte) r;
        }
        return result;
    }

    /** OP_INVERT: flip every bit of the operand's raw stack bytes (length-preserving). */
    public static byte[] scriptNumberInvertBytes(byte[] av) {
        byte[] result = new byte[av.length];
        for (int i = 0; i < av.length; i++) {
            result[i] = (byte) (~av[i] & 0xff);
        }
        return result;
    }

    /** OP_LSHIFT/OP_RSHIFT on raw stack bytes as a big-endian bit string,
     *  preserving byte length (LSHIFT masks off overflow MSBs). {@code shift} is
     *  the numeric shift count (read as a number on-chain, so only {@code val}'s
     *  bytes are length-significant). Negative shifts abort like the opcodes. */
    public static byte[] scriptNumberShiftBytes(String op, byte[] val, BigInteger shift) {
        if (shift.signum() < 0) {
            throw new InterpreterException(
                ("<<".equals(op) ? "OP_LSHIFT" : "OP_RSHIFT") + ": negative shift");
        }
        if (val.length == 0 || shift.signum() == 0) {
            return val.clone();
        }
        int bitLen = val.length * 8;
        // A shift count >= bitLen zeroes every significant bit (LSHIFT masks the
        // overflow MSBs; RSHIFT drops all bits), so clamp huge counts to bitLen
        // rather than overflowing int in intValueExact() — matching the
        // arbitrary-precision tiers, which never abort on a large count.
        int n = shift.compareTo(BigInteger.valueOf(bitLen)) >= 0
            ? bitLen : shift.intValueExact();
        // Interpret the (little-endian) script-number bytes as a big-endian bit
        // string: val[0] is the most-significant byte of `num`.
        BigInteger num = BigInteger.ZERO;
        for (int i = 0; i < val.length; i++) {
            num = num.shiftLeft(8).or(BigInteger.valueOf(val[i] & 0xff));
        }
        if ("<<".equals(op)) {
            num = num.shiftLeft(n).and(BigInteger.ONE.shiftLeft(bitLen).subtract(BigInteger.ONE));
        } else {
            num = num.shiftRight(n);
        }
        byte[] result = new byte[val.length];
        for (int i = val.length - 1; i >= 0; i--) {
            result[i] = (byte) num.and(BigInteger.valueOf(0xff)).intValue();
            num = num.shiftRight(8);
        }
        return result;
    }

    /**
     * Whether a bin_op consumes its operands NUMERICALLY, i.e. lowers to an
     * opcode that decodes them with {@code fRequireMinimal = true}:
     * OP_ADD/OP_SUB/OP_MUL/OP_DIV/OP_MOD, OP_NUMEQUAL(VERIFY)/OP_NUMNOTEQUAL and
     * the relational ops. The byte-array ops {@code & | ^} and a shift's VALUE
     * operand are deliberately absent — they take raw bytes and only require
     * equal length. {@code &&}/{@code ||} cast to bool, which imposes no
     * minimal-encoding requirement either.
     */
    private static boolean isNumericConsumerOp(String op) {
        switch (op) {
            case "+": case "-": case "*": case "/": case "%":
            case "==": case "===": case "!=": case "!==":
            case "<": case "<=": case ">": case ">=":
                return true;
            default:
                return false;
        }
    }

    /**
     * X-0044: the exact stack bytes of a {@code verifyRabinSig} operand. A
     * numeric value is its threaded byte-op bytes when it has them, else its
     * minimal Script-number encoding; a ByteString is its raw bytes (a
     * digit-only hex padding such as {@code "10"} is bytes, never decimal).
     */
    private static byte[] rabinOperandBytes(String ref, Map<String, Object> env, Map<String, byte[]> scriptBytes) {
        byte[] raw = scriptBytes.get(ref);
        if (raw != null) return raw;
        Object v = env.get(ref);
        if (v == null) {
            throw new InterpreterException("verifyRabinSig: operand '" + ref + "' is not bound");
        }
        if (v instanceof String s && !BIGINT_LITERAL.matcher(s).matches()) {
            try {
                return HexFormat.of().parseHex(s);
            } catch (IllegalArgumentException e) {
                throw new InterpreterException("verifyRabinSig: operand \"" + s + "\" is not hex-encoded bytes");
            }
        }
        if (v instanceof byte[] b) return b;
        // X-0044 round 2: anything but a number, a boolean, bytes or a string
        // (a List, a Map, ...) used to read as 0 through toBigInt. Refuse it.
        if (!(v instanceof BigInteger || v instanceof Long || v instanceof Integer
                || v instanceof Boolean || v instanceof String)) {
            throw new InterpreterException("verifyRabinSig: unsupported operand of type " + v.getClass().getName());
        }
        return MockCrypto.encodeScriptNumber(toBigInt(v));
    }

    /**
     * X-0044: {@code verifyRabinSig} as the compiled script computes it:
     * {@code (sig^2 + padding) mod n == SHA256(msg) mod n}, with sig, padding
     * and n read as unsigned little-endian integers of their stack bytes
     * (F-144).
     *
     * <p>Round 2 (review B1): where the compiled script ABORTS this throws, in
     * every mode, instead of answering false. The script aborts at exactly two
     * OP_VERIFY gates, in this order (measured on the real Spend engine):
     * padding &gt;= 65536 (BUG-010) and sig &gt;= n (F-368; n = 0 always trips
     * it). Answering false let {@code !verifyRabinSig(..)} and the any-of-N
     * {@code ||} pattern report a spend valid that the chain rejects.
     */
    private static boolean verifyRabinSig(List<String> refs, Map<String, Object> env, Map<String, byte[]> scriptBytes) {
        if (refs.size() != 4) {
            throw new InterpreterException("verifyRabinSig: expected 4 operands, got " + refs.size());
        }
        byte[] msg = rabinOperandBytes(refs.get(0), env, scriptBytes);
        BigInteger sig = unsignedLE(rabinOperandBytes(refs.get(1), env, scriptBytes));
        byte[] padding = rabinOperandBytes(refs.get(2), env, scriptBytes);
        BigInteger n = unsignedLE(rabinOperandBytes(refs.get(3), env, scriptBytes));
        if (unsignedLE(padding).compareTo(BigInteger.valueOf(65536)) >= 0) {
            throw new InterpreterException("verifyRabinSig: padding >= 65536, the script aborts here (OP_VERIFY)");
        }
        if (sig.compareTo(n) >= 0) {
            throw new InterpreterException("verifyRabinSig: sig >= n, the script aborts here (OP_VERIFY)");
        }
        return MockCrypto.verifyRabinSig(
            new runar.lang.types.ByteString(msg), sig, new runar.lang.types.ByteString(padding), n);
    }

    private static BigInteger unsignedLE(byte[] le) {
        byte[] be = new byte[le.length];
        for (int i = 0; i < le.length; i++) be[le.length - 1 - i] = le[i];
        return new BigInteger(1, be);
    }

    /**
     * Abort if {@code ref}'s threaded stack bytes are a NON-minimal encoding of
     * its decoded value — the exact case a numeric consumer rejects on chain
     * ("non-minimally encoded script number"). Only byte-array ops thread bytes,
     * so a ref absent from the side map is minimal by construction and passes.
     *
     * <p>Without this, {@code 1 >> 1} (which leaves the 1-byte {@code [0x00]},
     * NOT the empty minimal zero) is re-minimised to {@code 0} by the numeric
     * path: the interpreter reports a VALID spend for a script that aborts on
     * chain, leaving the UTXO permanently unspendable.
     */
    private static void assertMinimalNumericOperand(
        Map<String, byte[]> scriptBytes, String ref, Object val
    ) {
        byte[] raw = scriptBytes.get(ref);
        // The bound preimage is a ByteString; a byte-op result is a BigInteger.
        if (raw == null || !(val instanceof BigInteger)) return;
        if (!java.util.Arrays.equals(raw, MockCrypto.encodeScriptNumber(toBigInt(val)))) {
            throw new InterpreterException(
                "non-minimally encoded script number: operand '" + ref + "' occupies "
                + raw.length + " stack byte(s) but decodes to " + toBigInt(val));
        }
    }

    /** OP_AND/OP_OR/OP_XOR on two script-number-valued BigIntegers (minimal
     *  operands). Aborts on length mismatch, exactly like the on-chain opcodes. */
    static BigInteger scriptNumberBitwise(String op, BigInteger a, BigInteger b) {
        return MockCrypto.decodeScriptNumber(scriptNumberBitwiseBytes(
            op, MockCrypto.encodeScriptNumber(a), MockCrypto.encodeScriptNumber(b)));
    }

    /** OP_INVERT on a script-number-valued BigInteger (minimal operand). */
    static BigInteger scriptNumberInvert(BigInteger a) {
        return MockCrypto.decodeScriptNumber(
            scriptNumberInvertBytes(MockCrypto.encodeScriptNumber(a)));
    }

    /** OP_LSHIFT/OP_RSHIFT on a script-number-valued BigInteger (minimal
     *  operand). Preserves byte length; negative shifts abort like the opcodes. */
    static BigInteger scriptNumberShift(String op, BigInteger a, BigInteger shift) {
        return MockCrypto.decodeScriptNumber(
            scriptNumberShiftBytes(op, MockCrypto.encodeScriptNumber(a), shift));
    }

    // ------------------------------------------------------------------
    // Built-in calls
    // ------------------------------------------------------------------

    static Object evalCall(String func, List<Object> args, RealCrypto realCrypto, WitnessContext witness) {
        // F-0227: on-chain mode reads every field from the preimage, never a mock.
        if (realCrypto != null && PREIMAGE_FIELDS.containsKey(func)) {
            String field = HEX.formatHex(preimageField(func, args.isEmpty() ? null : args.get(0)));
            return switch (PREIMAGE_FIELDS.get(func).kind()) {
                case 'u' -> bin2numBigInt(field + "00");
                case 's' -> bin2numBigInt(field);
                default -> field;
            };
        }
        switch (func) {
            // Mocked crypto unless real-crypto context is supplied.
            case "checkSig": {
                if (realCrypto == null) return Boolean.TRUE;
                // N-197: OP_CHECKSIG ABORTS on a malformed signature or
                // public-key encoding; it does not push false. Answering false
                // let `checkSig(a, A) || checkSig(b, B)` take the other arm and
                // accept a spend the chain aborts on.
                String reason = checkSigEncodingError(args.get(0), args.get(1));
                if (reason != null) {
                    throw new InterpreterException("checkSig: " + reason
                        + " \u2014 OP_CHECKSIG aborts the script on a malformed signature or public key encoding, it does not push false");
                }
                boolean ok = verifyEcdsaReal(args.get(0), args.get(1), realCrypto.sighash);
                // N-198: NULLFAIL (BIP146). On a node, a NON-EMPTY signature
                // that does not verify aborts the script; only an empty one
                // pushes false. So the arm of `checkSig(a, A) || checkSig(b, B)`
                // that must fail takes an empty signature (EMPTY_SIG, issue
                // #106). Spend has no NULLFAIL.
                byte[] sigBytes = toBytes(args.get(0));
                if (!ok && sigBytes != null && sigBytes.length > 0) {
                    throw new InterpreterException("checkSig: the signature is non-empty and does not verify (NULLFAIL)"
                        + " \u2014 OP_CHECKSIG aborts the script under NULLFAIL (BIP146) rather than push false;"
                        + " the arm that must fail takes an empty signature (EMPTY_SIG)");
                }
                return ok;
            }
            case "checkMultiSig": {
                if (realCrypto == null) return Boolean.TRUE;
                return verifyMultiSigReal(args.get(0), args.get(1), realCrypto.sighash);
            }
            case "checkPreimage": {
                return Boolean.TRUE; // on-chain mode answers it in evalValue
            }

            // Real hashes
            case "sha256":     return hashHex("sha256", args.get(0));
            case "hash256":    return hashHex("hash256", args.get(0));
            case "hash160":    return hashHex("hash160", args.get(0));
            case "ripemd160":  return hashHex("ripemd160", args.get(0));
            // D11: the compiled script's partial-SHA-256 finalize. It used to
            // throw UnsupportedOperationException for every input.
            // D16: one SHA-256 block compression. It used to throw
            // UnsupportedOperationException for every input.
            case "sha256Compress":
                return sha256CompressHex(
                    args.size() > 0 ? args.get(0) : null,
                    args.size() > 1 ? args.get(1) : null);
            case "sha256Finalize":
                return sha256FinalizeHex(
                    args.size() > 0 ? args.get(0) : null,
                    args.size() > 1 ? args.get(1) : null,
                    args.size() > 2 ? args.get(2) : null);

            case "assert":     return null;

            // Byte ops
            // D12 BM-F4: int2str compiles to OP_NUM2BIN, exactly like num2bin.
            case "num2bin":
            case "int2str": {
                BigInteger n = toBigInt(args.get(0));
                int len = toBigInt(args.get(1)).intValueExact();
                return num2binHex(n, len);
            }
            // #320: OP_BIN2NUM OP_SIZE OP_NUM2BIN, the minimal encoding.
            case "pack":       return HEX.formatHex(MockCrypto.encodeScriptNumber(toBigInt(args.get(0))));
            case "unpack":
            case "bin2num":    return bin2numBigInt(asString(args.get(0)));
            case "cat":        return asString(args.get(0)) + asString(args.get(1));
            // R67: `substr` compiles to `<data> <start> OP_SPLIT OP_NIP
            // <length> OP_SPLIT OP_DROP` -- TWO chained OP_SPLITs, the
            // second against the REMAINDER `size(data) - start`. It
            // ABORTS whenever `start` is outside [0, size(data)] or
            // `length` is outside [0, size(data) - start], which
            // collapses to: start<0, length<0, or start+length>size(data).
            // This used to clamp -- the comment here used to say "Empty
            // extractScriptCode (SDK mock) + substr(sc, 0, len-49) produces
            // a negative length ... match Go", but Go's own clamp was
            // ITSELF the bug (N-171). `extractScriptCode` now supplies a
            // realistic scriptCode (R67) so the one caller that fed this an
            // empty placeholder (FungibleToken.merge) no longer hits the
            // abort path either.
            case "substr": {
                String h = asString(args.get(0));
                int s = toBigInt(args.get(1)).intValueExact();
                int len = toBigInt(args.get(2)).intValueExact();
                if (s < 0 || len < 0 || (long) s * 2 + (long) len * 2 > h.length()) {
                    throw new ArithmeticException("substr: start " + s + ", length " + len + " is outside a " + h.length() / 2 + "-byte value");
                }
                return h.substring(s * 2, s * 2 + len * 2);
            }
            // F-1420: `data[i]` on a ByteString, the unsigned value of one byte. The
            // script fails when there is no byte at `i`; it does not wrap or clamp.
            case "__array_access": {
                String h = asString(args.get(0));
                BigInteger index = toBigInt(args.get(1));
                int size = h.length() / 2;
                if (index.signum() < 0 || index.compareTo(BigInteger.valueOf(size)) >= 0) {
                    throw new ArithmeticException("index " + index + " is outside a ByteString of " + size + " bytes");
                }
                int at = index.intValue() * 2;
                return new BigInteger(h.substring(at, at + 2), 16);
            }
            case "reverseBytes": {
                String h = asString(args.get(0));
                // D12: the compiled script reverses only the first 520 bytes,
                // so a longer input has no off-chain answer that matches it.
                if (h.length() / 2 > 520) {
                    throw new InterpreterException("reverseBytes: input of " + h.length() / 2
                        + " bytes exceeds the 520-byte limit the compiled script reverses");
                }
                StringBuilder sb = new StringBuilder(h.length());
                for (int i = h.length() - 2; i >= 0; i -= 2) {
                    sb.append(h, i, i + 2);
                }
                return sb.toString();
            }
            case "len":        return BigInteger.valueOf(asString(args.get(0)).length() / 2);

            // F-274: `left`/`right` compile to an OP_SPLIT-based script that
            // ABORTS whenever the computed split position is outside
            // [0, size(data)] -- `left` splits at `length` directly, `right`
            // splits at `size(data) - length` (05-stack-lower.ts:
            // BUILTIN_OPCODES.left, lowerRight). A negative or past-the-end
            // `length` must throw, never return a clamped value.
            case "left": {
                String h = asString(args.get(0));
                int len = toBigInt(args.get(1)).intValueExact();
                if (len < 0 || len * 2 > h.length()) {
                    throw new ArithmeticException("left: length " + len + " is outside a " + h.length() / 2 + "-byte value");
                }
                return h.substring(0, len * 2);
            }
            case "right": {
                String h = asString(args.get(0));
                int len = toBigInt(args.get(1)).intValueExact();
                if (len < 0 || len * 2 > h.length()) {
                    throw new ArithmeticException("right: length " + len + " is outside a " + h.length() / 2 + "-byte value");
                }
                return h.substring(h.length() - len * 2);
            }

            // N-171 (sibling of F-274): `split` is a bare OP_SPLIT and binds
            // the RIGHT half. It ABORTS whenever `index` is outside
            // [0, size(data)]. Unmodelled before this (fell through to the
            // `default` arm's `null`), the same bug shape F-274 fixed for
            // `left`/`right`.
            case "split": {
                String h = asString(args.get(0));
                int index = toBigInt(args.get(1)).intValueExact();
                if (index < 0 || index * 2 > h.length()) {
                    throw new ArithmeticException("split: index " + index + " is outside a " + h.length() / 2 + "-byte value");
                }
                return h.substring(index * 2);
            }

            // Math built-ins (delegate to MockCrypto where possible)
            case "abs":        return MockCrypto.abs(toBigInt(args.get(0)));
            case "min":        return MockCrypto.min(toBigInt(args.get(0)), toBigInt(args.get(1)));
            case "max":        return MockCrypto.max(toBigInt(args.get(0)), toBigInt(args.get(1)));
            case "within":     return MockCrypto.within(toBigInt(args.get(0)), toBigInt(args.get(1)), toBigInt(args.get(2)));
            // The division-shaped builtins and pow/sqrt ABORT where the
            // compiled script aborts (zero divisor in OP_DIV/OP_MOD, the pow
            // exponent guard, the sqrt domain guards) instead of inventing a
            // value, like the other opcode-abort paths here (F-134).
            case "safediv": {
                BigInteger d = toBigInt(args.get(1));
                if (d.signum() == 0) throw new InterpreterException("safediv: division by zero");
                return toBigInt(args.get(0)).divide(d);
            }
            case "safemod": {
                BigInteger d = toBigInt(args.get(1));
                if (d.signum() == 0) throw new InterpreterException("safemod: modulo by zero");
                return toBigInt(args.get(0)).remainder(d);
            }
            case "clamp":      return MockCrypto.clamp(toBigInt(args.get(0)), toBigInt(args.get(1)), toBigInt(args.get(2)));
            case "sign":       return MockCrypto.sign(toBigInt(args.get(0)));
            case "pow": {
                BigInteger e = toBigInt(args.get(1));
                if (e.signum() < 0) throw new InterpreterException("pow: negative exponent");
                if (e.compareTo(BigInteger.valueOf(32)) > 0) {
                    throw new InterpreterException("pow: exponent outside the supported domain (exp > 32)");
                }
                return MockCrypto.pow(toBigInt(args.get(0)), e);
            }
            case "sqrt": {
                BigInteger v = toBigInt(args.get(0));
                if (v.signum() < 0) throw new InterpreterException("sqrt: negative input");
                if (v.bitLength() > 495) {
                    throw new InterpreterException("sqrt: input outside the supported domain (n >= 2^495)");
                }
                return v.sqrt();
            }
            case "gcd": {
                // The script aborts past 256 Euclid rounds (F-0049).
                try {
                    return MockCrypto.gcd(toBigInt(args.get(0)), toBigInt(args.get(1)));
                } catch (ArithmeticException e) {
                    throw new InterpreterException(e.getMessage());
                }
            }
            case "divmod": {
                BigInteger b = toBigInt(args.get(1));
                if (b.signum() == 0) throw new InterpreterException("divmod: division by zero");
                return toBigInt(args.get(0)).divide(b);
            }
            case "log2": {
                BigInteger v = toBigInt(args.get(0));
                // The script is exact for every n > 0 and aborts for n <= 0 (N-103).
                if (v.signum() <= 0) throw new InterpreterException("log2: non-positive input");
                return BigInteger.valueOf(v.bitLength() - 1);
            }
            // GK-BUG-010: `bool(x): boolean` in runar-lang, so a Boolean --
            // a boolean state field assigned from it must serialize as one.
            case "bool":       return isTruthy(args.get(0));
            case "mulDiv": {
                BigInteger c = toBigInt(args.get(2));
                if (c.signum() == 0) throw new InterpreterException("mulDiv: division by zero");
                return toBigInt(args.get(0)).multiply(toBigInt(args.get(1))).divide(c);
            }
            case "percentOf":  return toBigInt(args.get(0)).multiply(toBigInt(args.get(1))).divide(BigInteger.valueOf(10000));

            // Preimage extractors. When a WitnessContext is supplied, read
            // the mock preimage fields from it (mirroring the TS reference's
            // `_mockPreimage` / `_mockPreimageBytes`). Otherwise fall back
            // to the same zero / default values the TS interpreter emits.
            case "extractLocktime":
                return witness != null
                    ? witness.mockBigInt("locktime", BigInteger.ZERO)
                    : BigInteger.ZERO;
            case "extractAmount":
                // F-024 (R14): an integer txPreimage is the caller-supplied input amount.
                if (!args.isEmpty() && isInteger(args.get(0))) return toBigIntegerValue(args.get(0));
                return witness != null
                    ? witness.mockBigInt("amount", BigInteger.valueOf(10_000))
                    : BigInteger.valueOf(10_000);
            case "extractVersion":
                return witness != null
                    ? witness.mockBigInt("version", BigInteger.ONE)
                    : BigInteger.ONE;
            case "extractSequence":
                return witness != null
                    ? witness.mockBigInt("sequence", BigInteger.valueOf(0xfffffffeL))
                    : BigInteger.valueOf(0xfffffffeL);
            case "extractInputIndex":
                return BigInteger.ZERO;
            case "extractSigHashType":
                return BigInteger.valueOf(0x41);
            case "extractOutputHash":
            case "extractOutputs":
                return HEX.formatHex(
                    witness != null ? witness.mockBytes("outputHash", new byte[32]) : new byte[32]
                );
            case "extractHashPrevouts":
                return HEX.formatHex(
                    witness != null ? witness.mockBytes("hashPrevouts", new byte[32]) : new byte[32]
                );
            case "extractHashSequence":
                return HEX.formatHex(
                    witness != null ? witness.mockBytes("hashSequence", new byte[32]) : new byte[32]
                );
            case "extractOutpoint":
                return HEX.formatHex(
                    witness != null ? witness.mockBytes("outpoint", new byte[36]) : new byte[36]
                );
            // R67: the contract's own real codePart when the caller
            // supplied it via `WitnessContext.setMockPreimageBytes("scriptCode",
            // ...)` -- `RunarContract`'s call path always supplies it now.
            // Falls back to the historical empty dummy otherwise (e.g. a
            // bare `computeNewState` call with no witness in a test).
            case "extractScriptCode":
                return witness != null
                    ? HEX.formatHex(witness.mockBytes("scriptCode", new byte[0]))
                    : "";

            // F-0712: the legacy (non-RFC) WOTS+ verify, as the compiled
            // script computes it. It has no state effect, but refusing it
            // refused every stateful method that calls it.
            case "verifyWOTS":
                return verifyWots(args);

            // Post-quantum / proof-system primitives: refused loudly, never
            // silently truthy.
            case "verifySLHDSA_SHA2_128s":
            case "verifySLHDSA_SHA2_128f":
            case "verifySLHDSA_SHA2_192s":
            case "verifySLHDSA_SHA2_192f":
            case "verifySLHDSA_SHA2_256s":
            case "verifySLHDSA_SHA2_256f":
            case "poseidon2Hash":
            case "bn254FieldAdd":
            case "bn254FieldMul":
                throw new UnsupportedOperationException(
                    "AnfInterpreter: '" + func + "' is not implementable off-chain in the Java SDK; "
                        + "test contracts that use this primitive via the compiler+VM path."
                );

            // Compiler-synthesized scaffolding (not runar-lang builtins): the
            // SDK rebuilds these outputs itself, so null is the correct
            // off-chain answer (same carve-out as the TS interpreter's A-3 list).
            case "computeStateOutput":
            case "buildChangeOutput":
            case "buildDataOutput":
            case "buildRawOutput":
            case "super":
                return null;

            // An unmodelled builtin (e.g. the Go-scoped BabyBear family, used
            // only inside asserts) yields null, as in the Go and Rust
            // interpreters. A null that reaches a state field produces a
            // continuation the covenant refuses, so the call fails closed at
            // broadcast.
            default:
                return null;
        }
    }

    // ------------------------------------------------------------------
    // Hash / number helpers
    // ------------------------------------------------------------------

    /**
     * F-0712: {@code verifyWOTS(msg, sig, pubkey)} as the compiled script
     * ({@code wots-codegen.ts} and its Java peer {@code Wots.java}) computes
     * it. Where the script ABORTS this throws instead of answering false, so
     * {@code !verifyWOTS(..)} or an any-of-N {@code ||} can never report a
     * spend the chain rejects: the key is OP_SPLIT at 32 (shorter aborts) and
     * the signature size is pinned to 2144 by OP_SIZE / OP_EQUALVERIFY
     * (R-135). Otherwise the verdict is OP_EQUAL of the recomputed root
     * against pk[32..], so a key of any other length (at least 32) is a plain
     * false, which is what {@link MockCrypto#verifyWOTS} answers for it.
     */
    private static boolean verifyWots(List<Object> args) {
        if (args.size() != 3) {
            throw new InterpreterException("verifyWOTS: expected 3 operands, got " + args.size());
        }
        byte[] msg = toBytes(args.get(0));
        byte[] sig = toBytes(args.get(1));
        byte[] pk = toBytes(args.get(2));
        if (msg == null) throw new InterpreterException("verifyWOTS: msg must be hex-encoded bytes");
        if (sig == null) throw new InterpreterException("verifyWOTS: sig must be hex-encoded bytes");
        if (pk == null) throw new InterpreterException("verifyWOTS: pubkey must be hex-encoded bytes");
        if (pk.length < 32) {
            throw new InterpreterException("verifyWOTS: public key is " + pk.length
                + " bytes, shorter than the 32-byte pubSeed split, the script aborts here (OP_SPLIT)");
        }
        if (sig.length != 67 * 32) {
            throw new InterpreterException("verifyWOTS: signature is " + sig.length
                + " bytes, not 2144, the script aborts here (OP_EQUALVERIFY)");
        }
        return MockCrypto.verifyWOTS(
            new runar.lang.types.ByteString(msg),
            new runar.lang.types.ByteString(sig),
            new runar.lang.types.ByteString(pk));
    }

    /**
     * D16: {@code sha256Compress(state, block)} as the compiled script computes
     * it, refusing exactly what the script refuses (F-114: a state that is not
     * 32 bytes or a block that is not 64) with the diagnostics every tier
     * shares.
     */
    private static String sha256CompressHex(Object stateArg, Object blockArg) {
        byte[] state = HEX.parseHex(asString(stateArg));
        byte[] block = HEX.parseHex(asString(blockArg));
        if (state.length != 32) {
            throw new IllegalArgumentException("sha256Compress: state must be 32 bytes, got " + state.length);
        }
        if (block.length != 64) {
            throw new IllegalArgumentException("sha256Compress: block must be 64 bytes, got " + block.length);
        }
        return HEX.formatHex(MockCrypto.sha256Compress(
            new runar.lang.types.ByteString(state), new runar.lang.types.ByteString(block)).toByteArray());
    }

    /**
     * D11: {@code sha256Finalize(state, remaining, msgBitLen)} as the compiled
     * script computes it, refusing exactly what the script refuses (F-114
     * state size, F-142 remaining length, GK-BUG-013 and F-0389 msgBitLen)
     * with the diagnostics every tier shares. {@code MockCrypto} makes the F-0389
     * check.
     */
    private static String sha256FinalizeHex(Object stateArg, Object remainingArg, Object bitLenArg) {
        byte[] state = HEX.parseHex(asString(stateArg));
        byte[] remaining = HEX.parseHex(asString(remainingArg));
        if (!(bitLenArg instanceof BigInteger) && !(bitLenArg instanceof Long) && !(bitLenArg instanceof Integer)) {
            throw new IllegalArgumentException("sha256Finalize: msgBitLen must be a bigint");
        }
        BigInteger bitLen = toBigInt(bitLenArg);
        if (state.length != 32) {
            throw new IllegalArgumentException("sha256Finalize: state must be 32 bytes, got " + state.length);
        }
        if (remaining.length > 119) {
            throw new IllegalArgumentException("sha256Finalize: remaining must be 0-119 bytes, got " + remaining.length);
        }
        if (bitLen.signum() < 0 || bitLen.bitLength() > 64) {
            throw new IllegalArgumentException("sha256Finalize: msgBitLen must be in [0, 2^64), got " + bitLen);
        }
        return HEX.formatHex(MockCrypto.sha256Finalize(
            new runar.lang.types.ByteString(state), new runar.lang.types.ByteString(remaining), bitLen).toByteArray());
    }

    private static String hashHex(String name, Object input) {
        byte[] data = HEX.parseHex(asString(input));
        switch (name) {
            case "sha256":    return HEX.formatHex(MockCrypto.sha256(data));
            case "hash256":   return HEX.formatHex(MockCrypto.hash256(data));
            case "hash160":   return HEX.formatHex(MockCrypto.hash160(data));
            case "ripemd160": return HEX.formatHex(MockCrypto.ripemd160(data));
            default:          return "";
        }
    }

    /**
     * Bitcoin Script {@code num2bin} encoding: little-endian sign-and-magnitude
     * with the sign bit landing on the MSB of the padded output (not on the
     * last magnitude byte before padding).
     *
     * <p>Note: the Go and Python reference interpreters cut a corner here and
     * leave the sign bit on the last magnitude byte; that produces a wrong
     * round-trip for negative numbers ({@code bin2num(num2bin(-7, 8))} ends
     * up as 135). Java honours the spec because the on-chain VM does too.
     */
    static String num2binHex(BigInteger n, int byteLen) {
        // D12 BM-F5: a negative size, or a field too narrow for the value,
        // makes OP_NUM2BIN abort. This used to truncate / return "".
        if (byteLen < 0) {
            throw new InterpreterException("num2bin: negative size " + byteLen + " -- OP_NUM2BIN aborts");
        }
        if (n.signum() != 0) {
            int minimal = n.abs().bitLength() / 8 + 1; // magnitude bytes + room for the sign bit
            if (minimal > byteLen) {
                throw new InterpreterException("num2bin: " + n + " needs " + minimal
                    + " bytes, more than the requested " + byteLen + " -- OP_NUM2BIN aborts");
            }
        }
        if (n.signum() == 0) return repeatHex("00", byteLen);
        boolean negative = n.signum() < 0;
        BigInteger abs = n.abs();
        List<Integer> bytes = new ArrayList<>();
        while (abs.signum() > 0) {
            bytes.add(abs.and(BigInteger.valueOf(0xff)).intValueExact());
            abs = abs.shiftRight(8);
        }
        // If the highest magnitude byte has bit 7 set, push another zero byte
        // up so the sign bit (set below) doesn't collide with magnitude data.
        if (!bytes.isEmpty() && (bytes.get(bytes.size() - 1) & 0x80) != 0) {
            bytes.add(0x00);
        }
        while (bytes.size() < byteLen) bytes.add(0);
        if (bytes.size() > byteLen) bytes = bytes.subList(0, byteLen);

        if (negative) {
            int last = bytes.size() - 1;
            bytes.set(last, bytes.get(last) | 0x80);
        }

        StringBuilder sb = new StringBuilder(byteLen * 2);
        for (int b : bytes) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    /** Bitcoin Script {@code bin2num} decoding: little-endian sign-and-magnitude. */
    static BigInteger bin2numBigInt(String h) {
        if (h == null || h.isEmpty()) return BigInteger.ZERO;
        byte[] bytes = HEX.parseHex(h);
        if (bytes.length == 0) return BigInteger.ZERO;
        boolean negative = (bytes[bytes.length - 1] & 0x80) != 0;
        if (negative) bytes[bytes.length - 1] = (byte) (bytes[bytes.length - 1] & 0x7f);
        BigInteger result = BigInteger.ZERO;
        for (int i = bytes.length - 1; i >= 0; i--) {
            result = result.shiftLeft(8).or(BigInteger.valueOf(bytes[i] & 0xff));
        }
        return negative ? result.negate() : result;
    }

    private static String repeatHex(String chunk, int count) {
        StringBuilder sb = new StringBuilder(chunk.length() * count);
        for (int i = 0; i < count; i++) sb.append(chunk);
        return sb.toString();
    }

    // ------------------------------------------------------------------
    // Real ECDSA / preimage verification (executeOnChainAuthoritative)
    // ------------------------------------------------------------------

    /** Coerce {@code arg} to a byte array. Hex string or raw byte[] accepted. */
    private static byte[] toBytes(Object v) {
        if (v == null) return null;
        if (v instanceof byte[] b) return b;
        if (v instanceof String s) {
            try { return HEX.parseHex(s); }
            catch (IllegalArgumentException e) { return null; }
        }
        return null;
    }

    /**
     * N-197: why {@code OP_CHECKSIG} would ABORT the whole script on these
     * operands, or {@code null} when it would run and push a boolean. Mirrors
     * {@code @bsv/sdk} {@code Spend}'s {@code checkSignatureEncoding} then
     * {@code checkPublicKeyEncoding} (version-1 rules): a non-empty signature
     * must be strict DER (BIP66) with a low S; the public key -- checked even
     * when the signature is empty -- must be 33 bytes behind 0x02/0x03 or 65
     * bytes behind 0x04 and decode to a curve point (the shape is checked
     * first: BouncyCastle's decodePoint also accepts 0x06/0x07 hybrid keys).
     * An empty signature, or a well-formed one that does not verify, is not an
     * encoding abort ({@code Spend} has no NULLFAIL; it pushes false); the
     * {@code checkSig} call site applies NULLFAIL after verification (N-198).
     * A non-empty
     * signature is in checksig format, DER followed by exactly one sighash-type
     * byte, as {@code Spend} requires: bare DER with no sighash byte aborts
     * (N-255). Operands that are not bytes at all are left to
     * {@link #verifyEcdsaReal}.
     */
    static String checkSigEncodingError(Object sigVal, Object pkVal) {
        byte[] sig = toBytes(sigVal);
        byte[] pk = toBytes(pkVal);
        if (sig == null || pk == null) return null;
        if (sig.length > 0) {
            if (sig.length < 2 || sig.length != (sig[1] & 0xff) + 3) {
                return "the signature is not strict DER";
            }
            byte[] der = Arrays.copyOf(sig, sig.length - 1);
            if (!StrictDer.isStrictDerSignature(der)) return "the signature is not strict DER";
            int rLen = der[3] & 0xff;
            BigInteger s = new BigInteger(1, Arrays.copyOfRange(der, 6 + rLen, der.length));
            if (s.signum() < 1 || s.compareTo(LocalSigner.DOMAIN.getN().shiftRight(1)) > 0) {
                return "the signature does not have a low S value";
            }
        }
        int prefix = pk.length > 0 ? pk[0] & 0xff : -1;
        boolean shapeOk = ((prefix == 0x02 || prefix == 0x03) && pk.length == 33)
            || (prefix == 0x04 && pk.length == 65);
        if (!shapeOk) return "the public key is not a 33-byte compressed or 65-byte uncompressed key";
        try {
            LocalSigner.DOMAIN.getCurve().decodePoint(pk);
        } catch (RuntimeException e) {
            return "the public key is not a point on secp256k1";
        }
        return null;
    }

    /**
     * Verify an ECDSA signature against a 32-byte digest using BouncyCastle
     * (same secp256k1 curve as {@link LocalSigner}). Pubkey is SEC1
     * (compressed 33 bytes or uncompressed 65 bytes); signature is DER with
     * an optional trailing sighash type byte stripped. Returns false on any
     * decode error so the enclosing assert fires. The {@code checkSig} call
     * site first applies {@link #checkSigEncodingError} and aborts on a
     * malformed encoding, as {@code OP_CHECKSIG} does (N-197); so does
     * {@code checkMultiSig}, per examined pair (N-259).
     */
    static boolean verifyEcdsaReal(Object sigVal, Object pkVal, byte[] sighash) {
        byte[] sigBytes = toBytes(sigVal);
        byte[] pkBytes  = toBytes(pkVal);
        if (sigBytes == null || pkBytes == null || sighash == null || sighash.length != 32) {
            return false;
        }
        // Strip trailing sighash type byte from a DER+hashtype blob.
        byte[] der = sigBytes;
        if (der.length >= 2 && (der[0] & 0xff) == 0x30) {
            int declared = (der[1] & 0xff) + 2;
            if (der.length == declared + 1) {
                der = Arrays.copyOf(der, declared);
            }
        }
        // F-242: strict DER (BIP66), as OP_CHECKSIG on a node.
        if (!StrictDer.isStrictDerSignature(der)) {
            return false;
        }
        try {
            ECPoint q = LocalSigner.DOMAIN.getCurve().decodePoint(pkBytes);
            ECPublicKeyParameters params = new ECPublicKeyParameters(q, LocalSigner.DOMAIN);
            ECDSASigner signer = new ECDSASigner();
            signer.init(false, params);
            ASN1Sequence seq = ASN1Sequence.getInstance(der);
            BigInteger r = ((ASN1Integer) seq.getObjectAt(0)).getValue();
            BigInteger s = ((ASN1Integer) seq.getObjectAt(1)).getValue();
            return signer.verifySignature(sighash, r, s);
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * N-259: {@code OP_CHECKMULTISIG} as {@code @bsv/sdk} {@code Spend} runs it
     * over the compiled layout {@code 0 <sig1..sigN> N <pk1..pkM> M}. The LAST
     * signature is examined against the LAST key first and both lists are
     * walked toward the first. Each examined pair passes the N-197 encoding
     * gates first and a malformed one aborts (a pair never reached is never
     * checked); a signature that verifies consumes its key, a key is consumed
     * either way, and the check fails once fewer keys remain than signatures.
     * N &gt; M aborts, as in {@code Spend}. NULLFAIL (BIP146, N-198): a failing
     * check with ANY non-empty signature aborts on a node ({@code Spend} has
     * no NULLFAIL); only an all-empty one returns false.
     */
    @SuppressWarnings("unchecked")
    static boolean verifyMultiSigReal(Object sigsVal, Object pksVal, byte[] sighash) {
        if (!(sigsVal instanceof List<?> rawSigs) || !(pksVal instanceof List<?> rawPks)) {
            return false;
        }
        List<Object> sigs = (List<Object>) rawSigs;
        List<Object> pks  = (List<Object>) rawPks;
        if (sigs.size() > pks.size()) {
            throw new InterpreterException("checkMultiSig: " + sigs.size() + " signatures for " + pks.size()
                + " public keys \u2014 OP_CHECKMULTISIG aborts the script when there are more signatures than keys");
        }
        int isig = sigs.size() - 1;
        int ikey = pks.size() - 1;
        boolean success = true;
        while (success && isig >= 0) {
            String reason = checkSigEncodingError(sigs.get(isig), pks.get(ikey));
            if (reason != null) {
                throw new InterpreterException("checkMultiSig: " + reason
                    + " \u2014 OP_CHECKMULTISIG aborts the script on a malformed signature or public key encoding, it does not push false");
            }
            byte[] sigBytes = toBytes(sigs.get(isig));
            if (sigBytes != null && sigBytes.length > 0 && verifyEcdsaReal(sigs.get(isig), pks.get(ikey), sighash)) {
                isig--;
            }
            ikey--;
            if (isig > ikey) success = false; // fewer keys left than signatures
        }
        if (!success) {
            for (Object sig : sigs) {
                byte[] b = toBytes(sig);
                if (b != null && b.length > 0) {
                    throw new InterpreterException("checkMultiSig: a signature is non-empty and the check fails (NULLFAIL)"
                        + " \u2014 OP_CHECKMULTISIG aborts the script under NULLFAIL (BIP146) rather than push false;"
                        + " a multisig that must fail takes empty signatures (EMPTY_SIG)");
                }
            }
        }
        return success;
    }

    /**
     * Verify that {@code SHA256(SHA256(preimage)) == sighash} — the on-chain
     * {@code OP_PUSH_TX} semantic for {@code checkPreimage}.
     */
    static boolean verifyPreimageReal(Object preimageVal, byte[] sighash) {
        byte[] preBytes = toBytes(preimageVal);
        if (preBytes == null || sighash == null || sighash.length != 32) return false;
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] first = md.digest(preBytes);
            md.reset();
            byte[] second = md.digest(first);
            return Arrays.equals(second, sighash);
        } catch (NoSuchAlgorithmException e) {
            return false;
        }
    }

    /** Offset, length and kind of a preimage field; see {@link #PREIMAGE_FIELDS}. */
    private record PreimageField(int offset, int length, char kind) {}

    /**
     * F-0227: where the compiled extractors split each field out of the
     * BIP-143 preimage. A negative offset counts from the end; length 0 is
     * scriptCode, which runs from byte 104 to 52 bytes before the end. Kind
     * {@code u} is a zero-padded OP_BIN2NUM, {@code s} a plain one, {@code b}
     * bytes.
     */
    private static final Map<String, PreimageField> PREIMAGE_FIELDS = Map.ofEntries(
        Map.entry("extractVersion", new PreimageField(0, 4, 'u')),
        Map.entry("extractHashPrevouts", new PreimageField(4, 32, 'b')),
        Map.entry("extractHashSequence", new PreimageField(36, 32, 'b')),
        Map.entry("extractOutpoint", new PreimageField(68, 36, 'b')),
        Map.entry("extractInputIndex", new PreimageField(100, 4, 's')),
        Map.entry("extractScriptCode", new PreimageField(104, 0, 'b')),
        Map.entry("extractAmount", new PreimageField(-52, 8, 's')),
        Map.entry("extractSequence", new PreimageField(-44, 4, 'u')),
        Map.entry("extractOutputHash", new PreimageField(-40, 32, 'b')),
        Map.entry("extractOutputs", new PreimageField(-40, 32, 'b')),
        Map.entry("extractLocktime", new PreimageField(-8, 4, 'u')),
        Map.entry("extractSigHashType", new PreimageField(-4, 4, 'u'))
    );

    /** The bytes {@code func} splits out; throws where the script's OP_SPLIT aborts. */
    private static byte[] preimageField(String func, Object preimage) {
        byte[] bytes = toBytes(preimage);
        if (bytes == null) {
            throw new InterpreterException(func + ": on-chain mode aborts: the preimage must be hex or bytes");
        }
        PreimageField f = PREIMAGE_FIELDS.get(func);
        int start = f.offset() < 0 ? bytes.length + f.offset() : f.offset();
        int end = f.length() == 0 ? bytes.length - 52 : start + f.length();
        if (start < 0 || end < start || end > bytes.length) {
            throw new InterpreterException(
                func + ": preimage of " + bytes.length + " bytes is too short; OP_SPLIT aborts");
        }
        return Arrays.copyOfRange(bytes, start, end);
    }

    /**
     * The script in a scriptCode, as hex, or null when its CompactSize length is
     * wrong.
     */
    private static String scriptCodeScript(byte[] scriptCode) {
        if (scriptCode.length == 0) return null;
        int first = scriptCode[0] & 0xff;
        int size = first == 0xfd ? 2 : first == 0xfe ? 4 : first == 0xff ? 8 : 0;
        if (scriptCode.length < 1 + size) return null;
        BigInteger length = size == 0
            ? BigInteger.valueOf(first)
            : unsignedLE(Arrays.copyOfRange(scriptCode, 1, 1 + size));
        String script = HEX.formatHex(scriptCode, 1 + size, scriptCode.length);
        return length.equals(BigInteger.valueOf(script.length() / 2)) ? script : null;
    }

    /**
     * Refuse unless the scriptCode of every SigHashPreimage argument whose
     * hash256 is the sighash is this contract's: the state of the call, and the
     * code the artifact and {@code constructorArgs} give, from where the method
     * checks that argument. Each one gets an entry in {@code scriptBytes}, which
     * follows the value through aliases, branches and helpers; no other
     * ByteString has one. Returns the preimage, or null.
     */
    private static byte[] bindPreimage(
        OnChainCryptoContext ctx, List<Map<String, Object>> params, Map<String, Object> anf,
        Map<String, Object> env, List<Object> constructorArgs, String methodName, Map<String, byte[]> scriptBytes
    ) {
        byte[] bound = null;
        for (Map<String, Object> param : params) {
            String name = (String) param.get("name");
            String slot = paramSlot(anf, name);
            Object preimage = env.get(slot);
            if (!"SigHashPreimage".equals(param.get("type")) || !verifyPreimageReal(preimage, ctx.sighash())) continue;
            String script = scriptCodeScript(preimageField("extractScriptCode", preimage));
            boolean stateful = listOfObjects(anf.get("properties")).stream()
                .anyMatch(p -> !Boolean.TRUE.equals(p.get("readonly")));
            String tail = stateful ? "6a" + checkPreimageState(script, anf, env, methodName, name) : "";
            checkPreimageScript(script, tail, constructorArgs, ctx.artifact(), methodName, name);
            bound = toBytes(preimage);
            scriptBytes.put(slot, bound);
        }
        return bound;
    }

    /**
     * Refuse unless {@code script} is the script of the artifact with
     * {@code constructorArgs} and the state in {@code tail}, from after the
     * OP_CODESEPARATOR the method checks its preimage at. An inscription in it is
     * data, not code: it is taken over.
     */
    private static void checkPreimageScript(
        String script, String tail, List<Object> constructorArgs, RunarArtifact artifact,
        String methodName, String bindingName
    ) {
        if (artifact == null) {
            throw new OnChainUnverifiableException(methodName, bindingName,
                "the artifact is needed to compare the preimage's scriptCode with the contract's script");
        }
        String expected;
        try {
            RunarContract contract = new RunarContract(artifact, constructorArgs);
            Inscription inscription = Inscription.parseEnvelope(script == null ? "" : script);
            if (inscription != null) contract.withInscription(inscription);
            expected = contract.preimageScript(methodName, bindingName, tail);
        } catch (RuntimeException e) {
            throw new OnChainUnverifiableException(methodName, bindingName,
                "the contract's script cannot be built: " + e.getMessage());
        }
        if (!expected.equalsIgnoreCase(script)) {
            throw new OnChainUnverifiableException(methodName, bindingName,
                "the preimage's scriptCode is not the script of this contract");
        }
    }

    /** Why {@link #checkSignatureDigest} and {@link #checkBoundPreimage} refuse. */
    private static final String OTHER_DIGEST =
        "a signature covers another digest than the supplied sighash: "
            + "it is checked at another point of the script than the preimage, or has another sighash type";

    /**
     * On chain each check hashes the transaction with the script from the last
     * OP_CODESEPARATOR on, and a signature brings its own sighash type. This mode
     * has one digest: that of the preimage, where the method checks it. Refuse a
     * non-empty signature that has another one, before that check or of another
     * type. Without a preimage the type is unknown and is not checked.
     */
    private static void checkSignatureDigest(Object sigs, RealCrypto realCrypto, String methodName, String bindingName) {
        for (Object sig : sigs instanceof List<?> list ? list : java.util.Collections.singletonList(sigs)) {
            byte[] bytes = toBytes(sig);
            if (bytes == null || bytes.length == 0) continue;
            realCrypto.signed = true;
            if (realCrypto.preimage != null
                && !(realCrypto.preimageChecked && hasSighashType(realCrypto.preimage, bytes[bytes.length - 1]))) {
                throw new OnChainUnverifiableException(methodName, bindingName, OTHER_DIGEST);
            }
        }
    }

    /** The last four bytes of a BIP-143 preimage are its sighash type, little-endian. */
    private static boolean hasSighashType(byte[] preimage, byte type) {
        return Arrays.equals(new byte[] {type, 0, 0, 0}, Arrays.copyOfRange(preimage, preimage.length - 4, preimage.length));
    }

    /**
     * {@code checkPreimage} on chain: false when the hash differs, or the sighash
     * type is not the one the script appends to its signature ({@code node}, the
     * {@code check_preimage} value: {@code sighashFlag}, default 0x41).
     * {@code bound}: the operand is an argument that {@link #bindPreimage}
     * compared with the contract's script. Equal bytes from elsewhere are not
     * enough: this check may cover another part of it.
     */
    private static boolean checkBoundPreimage(
        Object preimage, boolean bound, RealCrypto realCrypto, String methodName, String bindingName,
        Map<String, Object> node
    ) {
        if (realCrypto.signed) throw new OnChainUnverifiableException(methodName, bindingName, OTHER_DIGEST);
        if (!verifyPreimageReal(preimage, realCrypto.sighash)) return false;
        if (!bound) {
            throw new OnChainUnverifiableException(methodName, bindingName,
                "the preimage is not a SigHashPreimage argument of the method, so its scriptCode was not checked");
        }
        byte[] bytes = toBytes(preimage);
        Object flag = node.get("sighashFlag");
        if (!hasSighashType(bytes, flag == null ? (byte) 0x41 : toBigInt(flag).byteValue())) return false;
        int version = java.nio.ByteBuffer.wrap(bytes).order(java.nio.ByteOrder.LITTLE_ENDIAN).getInt();
        if ("all".equals(node.get("bindingVariant")) && version <= 1) {
            throw new OnChainUnverifiableException(methodName, bindingName,
                "the method has @bindingVariant all, so it needs a transaction with nVersion greater than 1");
        }
        realCrypto.preimageChecked = true;
        return true;
    }

    /**
     * Refuse unless the state section of the script, after its last OP_RETURN, is
     * the serialization of the mutable properties the interpreter runs with. The
     * whole section is compared: with a variable-length field, another state's
     * bytes can end with the caller's. Returns the section.
     */
    private static String checkPreimageState(
        String script, Map<String, Object> anf, Map<String, Object> env, String methodName, String bindingName
    ) {
        int at = script == null ? -1 : ScriptUtils.findLastOpReturn(script);
        String section = at < 0 ? null : script.substring(at + 2);
        List<RunarArtifact.StateField> fields = new ArrayList<>();
        for (Map<String, Object> p : listOfObjects(anf.get("properties"))) {
            if (Boolean.TRUE.equals(p.get("readonly"))) continue;
            fields.add(new RunarArtifact.StateField(
                (String) p.get("name"), (String) p.get("type"), fields.size(), null, null));
        }
        String state;
        try {
            state = StateSerializer.serialize(fields, env);
        } catch (RuntimeException e) {
            throw new OnChainUnverifiableException(methodName, bindingName,
                "the current state cannot be serialized: " + e.getMessage());
        }
        if (section == null || !section.equalsIgnoreCase(state)) {
            throw new OnChainUnverifiableException(methodName, bindingName,
                "the preimage's scriptCode does not carry the state the call runs with");
        }
        return state;
    }

    // ------------------------------------------------------------------
    // Coercion helpers
    // ------------------------------------------------------------------

    static BigInteger toBigInt(Object v) {
        if (v == null) return BigInteger.ZERO;
        if (v instanceof BigInteger bi) return bi;
        if (v instanceof Long l) return BigInteger.valueOf(l);
        if (v instanceof Integer i) return BigInteger.valueOf(i);
        if (v instanceof Double d) return BigInteger.valueOf(d.longValue());
        if (v instanceof Boolean b) return b ? BigInteger.ONE : BigInteger.ZERO;
        if (v instanceof String s) {
            String trimmed = s;
            if (!trimmed.isEmpty() && trimmed.charAt(trimmed.length() - 1) == 'n') {
                trimmed = trimmed.substring(0, trimmed.length() - 1);
            }
            try {
                return new BigInteger(trimmed);
            } catch (NumberFormatException nfe) {
                return BigInteger.ZERO;
            }
        }
        return BigInteger.ZERO;
    }

    static boolean isTruthy(Object v) {
        if (v == null) return false;
        if (v instanceof Boolean b) return b;
        if (v instanceof BigInteger bi) return bi.signum() != 0;
        if (v instanceof Long l) return l != 0;
        if (v instanceof Integer i) return i != 0;
        if (v instanceof Double d) return d != 0.0;
        if (v instanceof String s) return !s.isEmpty() && !"0".equals(s) && !"false".equals(s);
        return false;
    }

    static String asString(Object v) {
        if (v == null) return "";
        if (v instanceof String s) return s;
        return v.toString();
    }

    /** Heuristic: even-length hex string that isn't a numeric literal. */
    static boolean isHexString(Object v) {
        if (!(v instanceof String s) || s.isEmpty() || s.length() % 2 != 0) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!ok) return false;
        }
        return true;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asObject(Object o) {
        if (o == null) return Map.of();
        if (o instanceof Map<?, ?> m) return (Map<String, Object>) m;
        throw new InterpreterException("AnfInterpreter: expected object, got " + o.getClass().getSimpleName());
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> listOfObjects(Object o) {
        if (o == null) return List.of();
        if (!(o instanceof List<?> raw)) {
            throw new InterpreterException("AnfInterpreter: expected array, got " + o.getClass().getSimpleName());
        }
        List<Map<String, Object>> out = new ArrayList<>(raw.size());
        for (Object item : raw) {
            if (item instanceof Map<?, ?> m) out.add((Map<String, Object>) m);
        }
        return out;
    }

    private static List<String> stringList(Object o) {
        if (!(o instanceof List<?> raw)) return List.of();
        List<String> out = new ArrayList<>(raw.size());
        for (Object item : raw) {
            if (item instanceof String s) out.add(s);
        }
        return out;
    }

    // ------------------------------------------------------------------
    // Convenience: load ANF from a JSON artifact string
    // ------------------------------------------------------------------

    /**
     * Extract the {@code anf} sub-tree from a compiled artifact JSON
     * string. Accepts either a bare artifact, a wrapper that embeds the
     * {@code anf} alongside an {@code artifact} field, or a wrapper
     * with {@code artifact.anf}.
     *
     * <p>Returns {@code null} if no ANF tree is present.
     */
    @SuppressWarnings("unchecked")
    public static Map<String, Object> loadAnf(String json) {
        Object tree = Json.parse(json);
        Map<String, Object> root = Json.asObject(tree);
        if (root.containsKey("anf") && root.get("anf") instanceof Map) {
            return (Map<String, Object>) root.get("anf");
        }
        if (root.containsKey("artifact") && root.get("artifact") instanceof Map) {
            Map<String, Object> art = (Map<String, Object>) root.get("artifact");
            if (art.containsKey("anf") && art.get("anf") instanceof Map) {
                return (Map<String, Object>) art.get("anf");
            }
        }
        return null;
    }
}
