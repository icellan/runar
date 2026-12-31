package runar.lang.sdk.codegen;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import runar.lang.sdk.RunarArtifact;
import runar.lang.sdk.RunarContract;
import runar.lang.sdk.RunarArtifact.ABIMethod;
import runar.lang.sdk.RunarArtifact.ABIParam;
import runar.lang.sdk.RunarArtifact.StateField;

/**
 * Emits a typed Java wrapper class for a compiled {@link RunarArtifact}.
 *
 * <p>Parity target: the TypeScript {@code generateTypescript()} in
 * {@code packages/runar-sdk/src/codegen/gen-typescript.ts} and the Ruby
 * {@code Runar::SDK::Codegen.generate_ruby} in
 * {@code packages/runar-rb/lib/runar/sdk/codegen.rb}.
 *
 * <p>The generated class wraps {@link runar.lang.sdk.RunarContract} and exposes:
 * <ul>
 *   <li>A typed constructor taking a {@code <Contract>ConstructorArgs} record</li>
 *   <li>A {@code connect(Provider, Signer)} method to attach a deployment context</li>
 *   <li>{@code static fromTxId(...)} and {@code static fromUtxo(...)} re-attach factories</li>
 *   <li>{@code attachInscription(Inscription)} to splice a 1sat ordinals envelope</li>
 *   <li>{@code getLockingScript()} delegating to the underlying contract</li>
 *   <li>{@code deploy(BigInteger satoshis)} returning the {@code DeployOutcome}</li>
 *   <li>One typed method per public ABI method, with {@code Sig} and
 *       {@code SigHashPreimage} parameters elided (auto-computed by the SDK)</li>
 *   <li>{@code prepare<Method>} / {@code finalize<Method>} companions for any
 *       method that has at least one {@code Sig} parameter</li>
 *   <li>A {@code <Contract>StatefulCallOptions} record for non-terminal stateful
 *       methods, and a {@code TerminalOutput} record for terminal methods</li>
 *   <li>Typed {@code state()} accessors per state field on stateful contracts</li>
 * </ul>
 */
public final class TypedContractGenerator {

    private static final String DEFAULT_PACKAGE = "runar.generated.contracts";

    private TypedContractGenerator() {}

    /** Generate using {@value #DEFAULT_PACKAGE} as the target package. */
    public static String generate(RunarArtifact artifact) {
        return generate(artifact, DEFAULT_PACKAGE);
    }

    /**
     * Generate typed Java source for the given artifact under the target
     * package name. The returned string is a complete .java source file
     * (header comment, package, imports, class).
     */
    public static String generate(RunarArtifact artifact, String packageName) {
        if (artifact == null) throw new IllegalArgumentException("artifact is null");
        if (packageName == null || packageName.isBlank()) {
            throw new IllegalArgumentException("packageName is null or blank");
        }
        checkCodegenNames(artifact);

        String contractName = artifact.contractName();
        String className = contractName + "Contract";
        boolean isStateful = artifact.isStateful();
        List<ABIMethod> publicMethods = publicMethods(artifact);

        boolean hasStatefulMethods = isStateful && publicMethods.stream()
            .anyMatch(m -> !isTerminal(m, isStateful));
        boolean hasTerminalMethods = publicMethods.stream()
            .anyMatch(m -> isTerminal(m, isStateful));

        Imports imports = new Imports();
        imports.add("java.math.BigInteger");
        imports.add("java.util.ArrayList");
        imports.add("java.util.List");
        imports.add("runar.lang.sdk.Inscription");
        imports.add("runar.lang.sdk.PreparedCall");
        imports.add("runar.lang.sdk.Provider");
        imports.add("runar.lang.sdk.RunarArtifact");
        imports.add("runar.lang.sdk.RunarContract");
        imports.add("runar.lang.sdk.ScriptUtils");
        imports.add("runar.lang.sdk.Signer");
        imports.add("runar.lang.sdk.UTXO");
        if (hasStatefulMethods || hasTerminalMethods) {
            imports.add("java.util.Map");
        }

        StringBuilder body = new StringBuilder();
        body.append("public final class ").append(className).append(" {\n\n");

        emitNestedTypes(body, contractName, isStateful, hasStatefulMethods, hasTerminalMethods, imports);
        emitFields(body);

        List<ABIParam> ctorParams = artifact.abi().constructor().params();
        emitConstructors(body, className, contractName, ctorParams, imports);
        emitFromFactories(body, className);
        emitConnect(body);
        emitContractAccessor(body);
        emitAttachInscription(body, className);
        emitGetLockingScript(body);
        emitDeploy(body);

        for (ABIMethod method : publicMethods) {
            emitMethod(body, contractName, method, isStateful, imports);
        }

        if (isStateful) {
            for (StateField field : artifact.stateFields()) {
                emitStateAccessor(body, field, imports);
            }
        }

        body.append("}\n");

        StringBuilder out = new StringBuilder();
        out.append("// Generated by: runar codegen\n");
        out.append("// Source: ").append(contractName).append("\n");
        out.append("// Do not edit manually.\n\n");
        out.append("package ").append(packageName).append(";\n\n");
        for (String imp : imports.sorted()) {
            out.append("import ").append(imp).append(";\n");
        }
        out.append('\n');
        out.append(body);
        return out.toString();
    }

    /**
     * F-0451: the generator writes artifact names into source text unescaped,
     * so a name that is not an identifier would become code in the generated
     * file. {@code $} is an identifier character in Rúnar (spec/grammar.md)
     * and in Java.
     */
    private static void checkCodegenNames(RunarArtifact artifact) {
        checkName("contract", artifact.contractName());
        for (ABIParam p : artifact.abi().constructor().params()) checkName("constructor param", p.name());
        for (ABIMethod m : publicMethods(artifact)) {
            checkName("method", m.name());
            for (ABIParam p : m.params()) checkName("method param", p.name());
        }
        for (StateField f : artifact.stateFields()) checkName("state field", f.name());
    }

    private static void checkName(String what, String name) {
        if (name == null || !name.matches("[A-Za-z_$][A-Za-z0-9_$]*")) {
            throw new IllegalArgumentException("codegen: " + what + " name \"" + name
                + "\" is not an identifier; refusing to write it into source code");
        }
    }

    // ---------------------------------------------------------------------
    // Emit helpers — one per top-level feature
    // ---------------------------------------------------------------------

    private static void emitNestedTypes(
        StringBuilder b,
        String contractName,
        boolean isStateful,
        boolean hasStatefulMethods,
        boolean hasTerminalMethods,
        Imports imports
    ) {
        // No nested types currently necessary for the constructor-args record
        // when the constructor has no params. The actual record is emitted by
        // emitConstructors() so its field list lines up with ctorParams.

        if (hasStatefulMethods) {
            b.append("    /** Options accepted by non-terminal stateful methods on ").append(contractName).append(". */\n");
            b.append("    public record ").append(contractName).append("StatefulCallOptions(\n");
            b.append("        BigInteger satoshis,\n");
            b.append("        String changeAddress,\n");
            b.append("        String changePubKey,\n");
            b.append("        Map<String, Object> newState,\n");
            b.append("        List<OutputSpec> outputs\n");
            b.append("    ) {}\n\n");

            b.append("    /** A single stateful continuation output (used inside StatefulCallOptions.outputs). */\n");
            b.append("    public record OutputSpec(BigInteger satoshis, Map<String, Object> state) {}\n\n");
        }

        if (hasTerminalMethods) {
            b.append("    /** Terminal output: provide either {@code address} (converted to P2PKH) or {@code scriptHex}. */\n");
            b.append("    public record TerminalOutput(BigInteger satoshis, String address, String scriptHex) {}\n\n");
        }
    }

    private static void emitFields(StringBuilder b) {
        b.append("    private final RunarContract inner;\n");
        b.append("    private Provider provider;\n");
        b.append("    private Signer signer;\n\n");
    }

    private static void emitConstructors(
        StringBuilder b,
        String className,
        String contractName,
        List<ABIParam> ctorParams,
        Imports imports
    ) {
        if (!ctorParams.isEmpty()) {
            // Constructor-args record sits next to the class so callers
            // can write `new CounterContract(artifact, new CounterContract.CounterConstructorArgs(...))`.
            b.append("    /** Constructor arguments for ").append(contractName).append(". */\n");
            b.append("    public record ").append(contractName).append("ConstructorArgs(\n");
            for (int i = 0; i < ctorParams.size(); i++) {
                ABIParam p = ctorParams.get(i);
                b.append("        ").append(javaType(p.type(), imports)).append(' ').append(p.name());
                if (i < ctorParams.size() - 1) b.append(',');
                b.append('\n');
            }
            b.append("    ) {}\n\n");

            b.append("    /** Constructs a wrapper around a fresh ").append(contractName).append(" contract. */\n");
            b.append("    public ").append(className).append("(RunarArtifact artifact, ")
                .append(contractName).append("ConstructorArgs args) {\n");
            b.append("        List<Object> ctorArgs = new ArrayList<>();\n");
            for (ABIParam p : ctorParams) {
                b.append("        ctorArgs.add(").append(toSdkValue("args." + p.name() + "()", p.type())).append(");\n");
            }
            b.append("        this.inner = new RunarContract(artifact, ctorArgs);\n");
            b.append("    }\n\n");
        } else {
            b.append("    /** Constructs a wrapper around a fresh ").append(contractName).append(" contract. */\n");
            b.append("    public ").append(className).append("(RunarArtifact artifact) {\n");
            b.append("        this.inner = new RunarContract(artifact, List.of());\n");
            b.append("    }\n\n");
        }

        // Private constructor used by from-X factories.
        b.append("    private ").append(className).append("(RunarContract inner) {\n");
        b.append("        this.inner = inner;\n");
        b.append("    }\n\n");
    }

    private static void emitFromFactories(StringBuilder b, String className) {
        b.append("    /** Re-attaches to an existing on-chain contract by raw UTXO. */\n");
        b.append("    public static ").append(className).append(" fromUtxo(RunarArtifact artifact, UTXO utxo) {\n");
        b.append("        return new ").append(className).append("(RunarContract.fromUtxo(artifact, utxo));\n");
        b.append("    }\n\n");

        b.append("    /** Re-attaches by fetching the UTXO via {@code provider}. */\n");
        b.append("    public static ").append(className)
            .append(" fromTxId(RunarArtifact artifact, String txid, int outputIndex, Provider provider) {\n");
        b.append("        return new ").append(className)
            .append("(RunarContract.fromTxId(artifact, txid, outputIndex, provider));\n");
        b.append("    }\n\n");
    }

    private static void emitConnect(StringBuilder b) {
        b.append("    /** Attach a deployment context. Required before calling deploy() or any method. */\n");
        b.append("    public void connect(Provider provider, Signer signer) {\n");
        b.append("        this.provider = provider;\n");
        b.append("        this.signer = signer;\n");
        b.append("    }\n\n");
    }

    private static void emitContractAccessor(StringBuilder b) {
        b.append("    /** Returns the underlying {@link RunarContract}. */\n");
        b.append("    public RunarContract contract() {\n");
        b.append("        return inner;\n");
        b.append("    }\n\n");
    }

    private static void emitAttachInscription(StringBuilder b, String className) {
        b.append("    /** Splices a 1sat ordinals envelope into the locking script. */\n");
        b.append("    public ").append(className).append(" attachInscription(Inscription insc) {\n");
        b.append("        inner.withInscription(insc);\n");
        b.append("        return this;\n");
        b.append("    }\n\n");
    }

    private static void emitGetLockingScript(StringBuilder b) {
        b.append("    /** Returns the current rendered locking script hex. */\n");
        b.append("    public String getLockingScript() {\n");
        b.append("        return inner.lockingScript();\n");
        b.append("    }\n\n");
    }

    private static void emitDeploy(StringBuilder b) {
        b.append("    /** Deploys the contract on-chain. Requires {@link #connect}. */\n");
        b.append("    public RunarContract.DeployOutcome deploy(BigInteger satoshis) {\n");
        b.append("        return inner.deploy(provider, signer, satoshis.longValueExact());\n");
        b.append("    }\n\n");
    }

    private static void emitMethod(
        StringBuilder b,
        String contractName,
        ABIMethod method,
        boolean isStateful,
        Imports imports
    ) {
        boolean terminal = isTerminal(method, isStateful);
        List<ClassifiedParam> classified = classify(method.params(), isStateful);
        List<ClassifiedParam> userParams = classified.stream()
            .filter(p -> !p.hidden && !p.internal)
            .toList();
        List<ClassifiedParam> sdkArgs = classified.stream()
            .filter(p -> !p.internal)
            .toList();
        List<ClassifiedParam> sigParams = sdkArgs.stream()
            .filter(p -> "Sig".equals(p.abiType))
            .toList();

        String safeName = safeMethodName(method.name());
        String optionsParam = optionsParamFor(contractName, terminal, isStateful);
        String optionsArgName = optionsArgName(terminal, isStateful);

        // ---- Doc comment + main method ----------------------------------
        b.append("    /** ").append(terminal ? "Terminal" : "State-mutating")
            .append(" method: ").append(method.name()).append(". */\n");
        b.append("    public RunarContract.CallOutcome ").append(safeName).append('(');
        emitMethodSignatureParams(b, userParams, optionsParam, imports);
        b.append(") {\n");
        emitCallArgsBuilder(b, sdkArgs);
        emitInnerCall(b, method.name(), terminal, isStateful, optionsArgName);
        b.append("    }\n\n");

        // Convenience overload without the options param (only when the
        // options param is optional — i.e. *not* a stateful terminal).
        if (!(terminal && isStateful)) {
            b.append("    public RunarContract.CallOutcome ").append(safeName).append('(');
            emitMethodSignatureParams(b, userParams, null, imports);
            b.append(") {\n");
            b.append("        return ").append(safeName).append('(');
            emitOverloadDelegateArgs(b, userParams);
            b.append("null);\n");
            b.append("    }\n\n");
        }

        // ---- prepare<Method> / finalize<Method> -------------------------
        if (!sigParams.isEmpty()) {
            String capitalized = capitalize(safeName);
            String prepareName = "prepare" + capitalized;
            String finalizeName = "finalize" + capitalized;

            // prepare: same signature minus Sig params (Sig is what's being deferred)
            List<ClassifiedParam> prepareParams = userParams.stream()
                .filter(p -> !"Sig".equals(p.abiType))
                .toList();

            b.append("    /** Prepares ").append(method.name())
                .append(" for external signing — returns sighashes to sign. */\n");
            b.append("    public PreparedCall ").append(prepareName).append('(');
            emitMethodSignatureParams(b, prepareParams, optionsParam, imports);
            b.append(") {\n");
            emitCallArgsBuilder(b, sdkArgs);
            emitInnerPrepareCall(b, method.name(), terminal, isStateful, optionsArgName);
            b.append("    }\n\n");

            if (!(terminal && isStateful)) {
                b.append("    public PreparedCall ").append(prepareName).append('(');
                emitMethodSignatureParams(b, prepareParams, null, imports);
                b.append(") {\n");
                b.append("        return ").append(prepareName).append('(');
                emitOverloadDelegateArgs(b, prepareParams);
                b.append("null);\n");
                b.append("    }\n\n");
            }

            // finalize: takes prepared + one byte[] per Sig param, in order
            b.append("    /** Finalises ")
                .append(method.name())
                .append(" by splicing external signatures into the unlocking script. */\n");
            b.append("    public RunarContract.CallOutcome ").append(finalizeName).append('(');
            b.append("PreparedCall prepared");
            for (ClassifiedParam sp : sigParams) {
                b.append(", byte[] ").append(sp.name);
            }
            b.append(") {\n");
            b.append("        List<byte[]> sigs = new ArrayList<>();\n");
            for (ClassifiedParam sp : sigParams) {
                b.append("        sigs.add(").append(sp.name).append(");\n");
            }
            b.append("        return inner.finalizeCall(prepared, sigs, provider);\n");
            b.append("    }\n\n");
        }
    }

    private static void emitMethodSignatureParams(
        StringBuilder b,
        List<ClassifiedParam> userParams,
        String optionsParam,
        Imports imports
    ) {
        boolean first = true;
        for (ClassifiedParam p : userParams) {
            if (!first) b.append(", ");
            first = false;
            b.append(javaType(p.abiType, imports)).append(' ').append(p.name);
        }
        if (optionsParam != null) {
            if (!first) b.append(", ");
            b.append(optionsParam);
        }
    }

    private static void emitOverloadDelegateArgs(StringBuilder b, List<ClassifiedParam> userParams) {
        for (ClassifiedParam p : userParams) {
            b.append(p.name).append(", ");
        }
    }

    private static void emitCallArgsBuilder(StringBuilder b, List<ClassifiedParam> sdkArgs) {
        b.append("        List<Object> callArgs = new ArrayList<>();\n");
        for (ClassifiedParam p : sdkArgs) {
            if (p.hidden) {
                b.append("        callArgs.add(null); // ").append(p.abiType)
                    .append(" auto-computed by SDK\n");
            } else {
                b.append("        callArgs.add(").append(toSdkValue(p.name, p.abiType)).append(");\n");
            }
        }
    }

    private static void emitInnerCall(
        StringBuilder b,
        String methodName,
        boolean terminal,
        boolean isStateful,
        String optionsArgName
    ) {
        if (terminal && isStateful) {
            // Stateful terminal: outputs are required. Convert the
            // wrapper-emitted TerminalOutput list into SDK
            // CallOptions.TerminalOutput entries and pass via the rich
            // CallOptions overload so the SDK builds a no-continuation,
            // no-change tx with exactly these outputs.
            b.append("        java.util.Objects.requireNonNull(").append(optionsArgName)
                .append(", \"terminal stateful method requires an outputs list\");\n");
            b.append("        java.util.List<runar.lang.sdk.CallOptions.TerminalOutput> sdkOuts = new java.util.ArrayList<>();\n");
            b.append("        for (TerminalOutput o : ").append(optionsArgName).append(") {\n");
            b.append("            sdkOuts.add(new runar.lang.sdk.CallOptions.TerminalOutput(o.satoshis(), o.address(), o.scriptHex()));\n");
            b.append("        }\n");
            b.append("        runar.lang.sdk.CallOptions sdkOpts = runar.lang.sdk.CallOptions.terminal(sdkOuts);\n");
            b.append("        return inner.callWithOptions(\"").append(methodName)
                .append("\", callArgs, sdkOpts, provider, signer);\n");
        } else if (isStateful) {
            // Non-terminal stateful: thread both newState and satoshis
            // (continuation-amount override, N-144) through to the rich
            // CallOptions overload so StatefulCallOptions.satoshis is no
            // longer a silent no-op.
            b.append("        java.util.Map<String, Object> stateUpdates = ")
                .append(optionsArgName).append(" != null ? ")
                .append(optionsArgName).append(".newState() : null;\n");
            b.append("        Long satoshisOverride = ")
                .append(optionsArgName).append(" != null && ")
                .append(optionsArgName).append(".satoshis() != null ? ")
                .append(optionsArgName).append(".satoshis().longValueExact() : null;\n");
            b.append("        String changeAddr = ")
                .append(optionsArgName).append(" != null ? ")
                .append(optionsArgName).append(".changeAddress() : null;\n");
            b.append("        String changePubKey = ")
                .append(optionsArgName).append(" != null ? ")
                .append(optionsArgName).append(".changePubKey() : null;\n");
            // N-430: StatefulCallOptions.outputs (List<OutputSpec>) is converted
            // to the SDK's CallOptions.OutputSpec list, like the terminal path
            // converts TerminalOutput.
            b.append("        java.util.List<runar.lang.sdk.CallOptions.OutputSpec> sdkSpecs = null;\n");
            b.append("        if (").append(optionsArgName).append(" != null && ")
                .append(optionsArgName).append(".outputs() != null) {\n");
            b.append("            sdkSpecs = new java.util.ArrayList<>();\n");
            b.append("            for (OutputSpec o : ").append(optionsArgName).append(".outputs()) {\n");
            b.append("                sdkSpecs.add(new runar.lang.sdk.CallOptions.OutputSpec(o.satoshis(), o.state()));\n");
            b.append("            }\n");
            b.append("        }\n");
            b.append("        runar.lang.sdk.CallOptions sdkOpts = (stateUpdates == null && satoshisOverride == null\n");
            b.append("                && changeAddr == null && changePubKey == null && sdkSpecs == null)\n");
            b.append("            ? null\n");
            b.append("            : new runar.lang.sdk.CallOptions(stateUpdates, null, null).withSatoshis(satoshisOverride)\n");
            b.append("                .withChangeAddress(changeAddr).withChangePubKey(changePubKey).withOutputs(sdkSpecs);\n");
            b.append("        return inner.callWithOptions(\"").append(methodName)
                .append("\", callArgs, sdkOpts, provider, signer);\n");
        } else {
            // Stateless terminal — outputs is optional. When non-null,
            // route through the rich CallOptions overload; otherwise the
            // legacy path (provider-fetched funding + change to signer).
            b.append("        if (").append(optionsArgName).append(" != null) {\n");
            b.append("            java.util.List<runar.lang.sdk.CallOptions.TerminalOutput> sdkOuts = new java.util.ArrayList<>();\n");
            b.append("            for (TerminalOutput o : ").append(optionsArgName).append(") {\n");
            b.append("                sdkOuts.add(new runar.lang.sdk.CallOptions.TerminalOutput(o.satoshis(), o.address(), o.scriptHex()));\n");
            b.append("            }\n");
            b.append("            runar.lang.sdk.CallOptions sdkOpts = runar.lang.sdk.CallOptions.terminal(sdkOuts);\n");
            b.append("            return inner.callWithOptions(\"").append(methodName)
                .append("\", callArgs, sdkOpts, provider, signer);\n");
            b.append("        }\n");
            b.append("        return inner.call(\"").append(methodName)
                .append("\", callArgs, (java.util.Map<String, Object>) null, provider, signer);\n");
        }
    }

    private static void emitInnerPrepareCall(
        StringBuilder b,
        String methodName,
        boolean terminal,
        boolean isStateful,
        String optionsArgName
    ) {
        if (terminal && isStateful) {
            b.append("        java.util.Objects.requireNonNull(").append(optionsArgName)
                .append(", \"terminal stateful method requires an outputs list\");\n");
            b.append("        java.util.List<runar.lang.sdk.CallOptions.TerminalOutput> sdkOuts = new java.util.ArrayList<>();\n");
            b.append("        for (TerminalOutput o : ").append(optionsArgName).append(") {\n");
            b.append("            sdkOuts.add(new runar.lang.sdk.CallOptions.TerminalOutput(o.satoshis(), o.address(), o.scriptHex()));\n");
            b.append("        }\n");
            b.append("        runar.lang.sdk.CallOptions sdkOpts = runar.lang.sdk.CallOptions.terminal(sdkOuts);\n");
            b.append("        return inner.prepareCallWithOptions(\"").append(methodName)
                .append("\", callArgs, sdkOpts, provider, signer);\n");
        } else if (isStateful) {
            // Same option threading as emitInnerCall (N-144), so the prepared
            // tx honours StatefulCallOptions.satoshis like call() does (N-145).
            b.append("        java.util.Map<String, Object> stateUpdates = ")
                .append(optionsArgName).append(" != null ? ")
                .append(optionsArgName).append(".newState() : null;\n");
            b.append("        Long satoshisOverride = ")
                .append(optionsArgName).append(" != null && ")
                .append(optionsArgName).append(".satoshis() != null ? ")
                .append(optionsArgName).append(".satoshis().longValueExact() : null;\n");
            b.append("        String changeAddr = ")
                .append(optionsArgName).append(" != null ? ")
                .append(optionsArgName).append(".changeAddress() : null;\n");
            b.append("        String changePubKey = ")
                .append(optionsArgName).append(" != null ? ")
                .append(optionsArgName).append(".changePubKey() : null;\n");
            // N-430: StatefulCallOptions.outputs (List<OutputSpec>) is converted
            // to the SDK's CallOptions.OutputSpec list, like the terminal path
            // converts TerminalOutput.
            b.append("        java.util.List<runar.lang.sdk.CallOptions.OutputSpec> sdkSpecs = null;\n");
            b.append("        if (").append(optionsArgName).append(" != null && ")
                .append(optionsArgName).append(".outputs() != null) {\n");
            b.append("            sdkSpecs = new java.util.ArrayList<>();\n");
            b.append("            for (OutputSpec o : ").append(optionsArgName).append(".outputs()) {\n");
            b.append("                sdkSpecs.add(new runar.lang.sdk.CallOptions.OutputSpec(o.satoshis(), o.state()));\n");
            b.append("            }\n");
            b.append("        }\n");
            b.append("        runar.lang.sdk.CallOptions sdkOpts = (stateUpdates == null && satoshisOverride == null\n");
            b.append("                && changeAddr == null && changePubKey == null && sdkSpecs == null)\n");
            b.append("            ? null\n");
            b.append("            : new runar.lang.sdk.CallOptions(stateUpdates, null, null).withSatoshis(satoshisOverride)\n");
            b.append("                .withChangeAddress(changeAddr).withChangePubKey(changePubKey).withOutputs(sdkSpecs);\n");
            b.append("        return inner.prepareCallWithOptions(\"").append(methodName)
                .append("\", callArgs, sdkOpts, provider, signer);\n");
        } else {
            b.append("        if (").append(optionsArgName).append(" != null) {\n");
            b.append("            java.util.List<runar.lang.sdk.CallOptions.TerminalOutput> sdkOuts = new java.util.ArrayList<>();\n");
            b.append("            for (TerminalOutput o : ").append(optionsArgName).append(") {\n");
            b.append("                sdkOuts.add(new runar.lang.sdk.CallOptions.TerminalOutput(o.satoshis(), o.address(), o.scriptHex()));\n");
            b.append("            }\n");
            b.append("            runar.lang.sdk.CallOptions sdkOpts = runar.lang.sdk.CallOptions.terminal(sdkOuts);\n");
            b.append("            return inner.prepareCallWithOptions(\"").append(methodName)
                .append("\", callArgs, sdkOpts, provider, signer);\n");
            b.append("        }\n");
            b.append("        return inner.prepareCall(\"").append(methodName)
                .append("\", callArgs, (java.util.Map<String, Object>) null, provider, signer);\n");
        }
    }

    private static String optionsParamFor(String contractName, boolean terminal, boolean isStateful) {
        if (terminal && isStateful) {
            return "List<TerminalOutput> outputs";
        }
        if (isStateful) {
            return contractName + "StatefulCallOptions options";
        }
        return "List<TerminalOutput> outputs";
    }

    private static String optionsArgName(boolean terminal, boolean isStateful) {
        if (terminal && isStateful) return "outputs";
        if (isStateful) return "options";
        return "outputs";
    }

    private static void emitStateAccessor(StringBuilder b, StateField field, Imports imports) {
        String javaT = javaType(field.type(), imports);
        b.append("    /** Decoded state field {@code ").append(field.name()).append("}. */\n");
        b.append("    public ").append(javaT).append(' ').append(safeMethodName(field.name())).append("() {\n");
        b.append("        return ").append(fromSdkStateValue("inner.state(\"" + field.name() + "\")", field, javaT))
            .append(";\n");
        b.append("    }\n\n");
    }

    /**
     * F-0070: expression converting the raw value {@code RunarContract.state}
     * holds into the accessor's Java type. A plain cast threw
     * ClassCastException: byte-typed state is a hex String (the typed ctor
     * passes {@code .toHex()}, {@code StateSerializer.deserialize} returns
     * hex) and an initialised bigint is the artifact's {@code "0n"} String.
     */
    private static String fromSdkStateValue(String expr, StateField field, String javaT) {
        return switch (field.type()) {
            case "bigint", "int" ->
                "runar.lang.sdk.StateSerializer.stateBigInteger(" + expr + ", \"" + field.name() + "\")";
            case "Sig", "PubKey", "Addr", "ByteString", "Ripemd160", "Sha256", "Point", "SigHashPreimage" ->
                javaT + ".fromHex((String) " + expr + ")";
            default -> "(" + javaT + ") " + expr;
        };
    }

    // ---------------------------------------------------------------------
    // Helpers (preserved from previous implementation)
    // ---------------------------------------------------------------------

    /** Map an ABI type string to a Java type, adding the required import. */
    private static String javaType(String abiType, Imports imports) {
        return switch (abiType) {
            case "bigint", "int" -> "BigInteger";
            case "boolean", "bool" -> "boolean";
            case "Sig" -> {
                imports.add("runar.lang.types.Sig");
                yield "Sig";
            }
            case "PubKey" -> {
                imports.add("runar.lang.types.PubKey");
                yield "PubKey";
            }
            case "Addr" -> {
                imports.add("runar.lang.types.Addr");
                yield "Addr";
            }
            case "ByteString", "Ripemd160", "Sha256", "Point", "SigHashPreimage" -> {
                imports.add("runar.lang.types.ByteString");
                yield "ByteString";
            }
            default -> "Object";
        };
    }

    /**
     * Expression converting a user-facing typed value into the raw
     * {@code Object} shape the SDK's call/ctor layer expects.
     */
    private static String toSdkValue(String expr, String abiType) {
        return switch (abiType) {
            case "bigint", "int", "boolean", "bool" -> expr;
            case "Sig", "PubKey", "Addr", "ByteString", "Ripemd160", "Sha256", "Point", "SigHashPreimage" ->
                expr + ".toHex()";
            default -> expr;
        };
    }

    /** Drop-in parity with TS/Go {@code isTerminalMethod}. */
    private static boolean isTerminal(ABIMethod m, boolean isStateful) {
        if (!isStateful) return true;
        if (m.isTerminal() != null) return m.isTerminal();
        // N-038: a SIGHASH_SINGLE method continues without declaring `_changePKH`.
        return !m.hasContinuation();
    }

    /** Drop-in parity with TS/Go {@code classifyParams}. */
    private static List<ClassifiedParam> classify(List<ABIParam> params, boolean isStateful) {
        List<ClassifiedParam> out = new ArrayList<>(params.size());
        for (ABIParam p : params) {
            boolean hidden = "Sig".equals(p.type())
                || (isStateful && "SigHashPreimage".equals(p.type()));
            // Same predicate as RunarContract.call's arity check (F-245):
            // stateful continuation params + intent-intrinsic witnesses.
            boolean internal = RunarContract.isSdkSuppliedParam(p.name(), p.type(), isStateful);
            out.add(new ClassifiedParam(p.name(), p.type(), hidden, internal));
        }
        return out;
    }

    private static List<ABIMethod> publicMethods(RunarArtifact artifact) {
        List<ABIMethod> out = new ArrayList<>();
        for (ABIMethod m : artifact.abi().methods()) {
            if (m.isPublic()) out.add(m);
        }
        return out;
    }

    private static final Set<String> RESERVED = Set.of(
        "contract", "deploy", "provider", "signer", "inner",
        "state", "connect", "getLockingScript", "attachInscription"
    );

    /**
     * Avoid collision with the wrapper's reserved method names. Parity
     * with the TS/Go {@code safeMethodName} helper.
     */
    private static String safeMethodName(String name) {
        if (RESERVED.contains(name)) {
            return "call" + Character.toUpperCase(name.charAt(0)) + name.substring(1);
        }
        return name;
    }

    private static String capitalize(String s) {
        if (s.isEmpty()) return s;
        return Character.toUpperCase(s.charAt(0)) + s.substring(1);
    }

    // ---------------------------------------------------------------------

    private static final class ClassifiedParam {
        final String name;
        final String abiType;
        /** Auto-computed by SDK, elided from user signature, passed as null in args. */
        final boolean hidden;
        /** Fully SDK-internal, never passed in args (stateful-only preimages/change params). */
        final boolean internal;

        ClassifiedParam(String name, String abiType, boolean hidden, boolean internal) {
            this.name = name;
            this.abiType = abiType;
            this.hidden = hidden;
            this.internal = internal;
        }
    }

    private static final class Imports {
        private final Set<String> set = new LinkedHashSet<>();

        void add(String fqn) {
            set.add(fqn);
        }

        List<String> sorted() {
            List<String> list = new ArrayList<>(set);
            Collections.sort(list);
            return list;
        }
    }
}
