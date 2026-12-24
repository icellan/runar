package runar.lang.sdk.codegen;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.math.BigInteger;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.ForwardingJavaFileManager;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileManager;
import javax.tools.JavaFileObject;
import javax.tools.SimpleJavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;

import org.junit.jupiter.api.Test;

import runar.lang.sdk.PreparedCall;
import runar.lang.sdk.RunarArtifact;
import runar.lang.sdk.RunarArtifact.ABI;
import runar.lang.sdk.RunarArtifact.ABIConstructor;
import runar.lang.sdk.RunarArtifact.ABIMethod;
import runar.lang.sdk.RunarArtifact.ABIParam;
import runar.lang.sdk.RunarArtifact.StateField;
import runar.lang.types.Addr;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

class TypedContractGeneratorTest {

    // ---------------------------------------------------------------------
    // P2PKH (stateless, has Sig param) — checks constructor record,
    // typed unlock(), prepareUnlock/finalizeUnlock companions.
    // ---------------------------------------------------------------------

    @Test
    void generatesExpectedP2pkhSource() {
        RunarArtifact artifact = buildP2PKHArtifact();
        String src = TypedContractGenerator.generate(artifact, "runar.generated.p2pkh");

        // Check the major shape elements (full golden is fragile across formatting changes;
        // assert each contract of the generated source instead).
        assertContains(src, "package runar.generated.p2pkh;");
        assertContains(src, "public final class P2PKHContract {");
        assertContains(src, "public record P2PKHConstructorArgs(");
        assertContains(src, "Addr pubKeyHash");
        assertContains(src, "public P2PKHContract(RunarArtifact artifact, P2PKHConstructorArgs args)");
        assertContains(src, "ctorArgs.add(args.pubKeyHash().toHex());");
        assertContains(src, "private P2PKHContract(RunarContract inner)");
        assertContains(src, "public static P2PKHContract fromUtxo(");
        assertContains(src, "public static P2PKHContract fromTxId(");
        assertContains(src, "public void connect(Provider provider, Signer signer)");
        assertContains(src, "public P2PKHContract attachInscription(Inscription insc)");
        assertContains(src, "public String getLockingScript()");
        assertContains(src, "public RunarContract.DeployOutcome deploy(BigInteger satoshis)");
        // Terminal method: stateless ⇒ outputs?: TerminalOutput[] (optional)
        assertContains(src, "public RunarContract.CallOutcome unlock(PubKey pubKey, List<TerminalOutput> outputs)");
        assertContains(src, "public RunarContract.CallOutcome unlock(PubKey pubKey)");
        // Sig is hidden — its slot is filled with null in the SDK args
        assertContains(src, "callArgs.add(null); // Sig auto-computed by SDK");
        assertContains(src, "callArgs.add(pubKey.toHex());");
        // prepare/finalize
        assertContains(src, "public PreparedCall prepareUnlock(PubKey pubKey, List<TerminalOutput> outputs)");
        assertContains(src, "public PreparedCall prepareUnlock(PubKey pubKey)");
        assertContains(src, "public RunarContract.CallOutcome finalizeUnlock(PreparedCall prepared, byte[] sig)");
        assertContains(src, "sigs.add(sig);");
        assertContains(src, "return inner.finalizeCall(prepared, sigs, provider);");
        // No stateful options surface for stateless contracts
        assertFalse(src.contains("StatefulCallOptions"),
            "stateless contract must not emit a StatefulCallOptions record");
    }

    @Test
    void generatedP2pkhCompilesCleanly() throws Exception {
        RunarArtifact artifact = buildP2PKHArtifact();
        String src = TypedContractGenerator.generate(artifact, "runar.generated.p2pkh");
        Class<?> cls = compileInMemory("runar.generated.p2pkh.P2PKHContract", src);
        assertEquals("P2PKHContract", cls.getSimpleName());
    }

    @Test
    void generatedConstructorTakesArtifactAndArgsRecord() throws Exception {
        RunarArtifact artifact = buildP2PKHArtifact();
        String src = TypedContractGenerator.generate(artifact, "runar.generated.p2pkh");
        Class<?> cls = compileInMemory("runar.generated.p2pkh.P2PKHContract", src);

        Constructor<?>[] ctors = cls.getDeclaredConstructors();
        // Public constructor (artifact, args) + private(RunarContract) factory
        // helper. assert by inspection.
        Constructor<?> publicCtor = null;
        for (Constructor<?> c : ctors) {
            if (java.lang.reflect.Modifier.isPublic(c.getModifiers())) {
                publicCtor = c; break;
            }
        }
        assertNotNull(publicCtor, "expected a public constructor");
        Class<?>[] params = publicCtor.getParameterTypes();
        assertEquals(2, params.length, "constructor should take (artifact, args)");
        assertEquals(RunarArtifact.class, params[0]);
        // Args record is a nested type on the wrapper itself
        assertEquals("P2PKHConstructorArgs", params[1].getSimpleName());
    }

    @Test
    void generatedP2pkhUnlockReturnsCallOutcomeWithoutSig() throws Exception {
        RunarArtifact artifact = buildP2PKHArtifact();
        String src = TypedContractGenerator.generate(artifact, "runar.generated.p2pkh");
        Class<?> cls = compileInMemory("runar.generated.p2pkh.P2PKHContract", src);

        // unlock(pubKey) — convenience overload (no outputs)
        Method unlock = cls.getDeclaredMethod("unlock", PubKey.class);
        assertEquals("CallOutcome", unlock.getReturnType().getSimpleName(),
            "stateless terminal methods now return CallOutcome (parity with TS CallResult)");

        for (Method m : cls.getDeclaredMethods()) {
            if ("unlock".equals(m.getName())) {
                assertFalse(Arrays.asList(m.getParameterTypes()).contains(Sig.class),
                    "unlock() must not declare a Sig parameter");
            }
        }
    }

    @Test
    void p2pkhExposesConnectAndFromFactories() throws Exception {
        RunarArtifact artifact = buildP2PKHArtifact();
        String src = TypedContractGenerator.generate(artifact, "runar.generated.p2pkh");
        Class<?> cls = compileInMemory("runar.generated.p2pkh.P2PKHContract", src);

        Method connect = cls.getDeclaredMethod("connect",
            runar.lang.sdk.Provider.class, runar.lang.sdk.Signer.class);
        assertEquals(void.class, connect.getReturnType());

        Method fromUtxo = cls.getDeclaredMethod("fromUtxo",
            RunarArtifact.class, runar.lang.sdk.UTXO.class);
        assertEquals(cls, fromUtxo.getReturnType(), "fromUtxo returns the wrapper type");

        Method fromTxId = cls.getDeclaredMethod("fromTxId",
            RunarArtifact.class, String.class, int.class, runar.lang.sdk.Provider.class);
        assertEquals(cls, fromTxId.getReturnType(), "fromTxId returns the wrapper type");
    }

    @Test
    void p2pkhPrepareAndFinalizeUnlockExist() throws Exception {
        RunarArtifact artifact = buildP2PKHArtifact();
        String src = TypedContractGenerator.generate(artifact, "runar.generated.p2pkh");
        Class<?> cls = compileInMemory("runar.generated.p2pkh.P2PKHContract", src);

        Method prepare = cls.getDeclaredMethod("prepareUnlock", PubKey.class);
        assertEquals(PreparedCall.class, prepare.getReturnType(),
            "prepareX returns PreparedCall");

        Method finalize_ = cls.getDeclaredMethod("finalizeUnlock", PreparedCall.class, byte[].class);
        assertEquals("CallOutcome", finalize_.getReturnType().getSimpleName(),
            "finalizeX returns CallOutcome");
    }

    // ---------------------------------------------------------------------
    // Counter (stateful, non-terminal increment + terminal reset)
    // ---------------------------------------------------------------------

    @Test
    void generatesTypedStatefulCounterWrapper() throws Exception {
        RunarArtifact artifact = buildCounterArtifact();
        String src = TypedContractGenerator.generate(artifact, "runar.generated.counter");
        Class<?> cls = compileInMemory("runar.generated.counter.CounterContract", src);

        // Stateful options struct
        assertContains(src, "public record CounterStatefulCallOptions(");
        assertContains(src, "BigInteger satoshis,");
        assertContains(src, "String changeAddress,");
        assertContains(src, "String changePubKey,");
        assertContains(src, "Map<String, Object> newState,");
        assertContains(src, "List<OutputSpec> outputs");

        // Non-terminal stateful method takes options
        Method increment = cls.getDeclaredMethod("increment",
            BigInteger.class, cls.getDeclaredClasses()[indexOfNested(cls, "CounterStatefulCallOptions")]);
        assertEquals("CallOutcome", increment.getReturnType().getSimpleName(),
            "stateful non-terminal must return CallOutcome");

        // Terminal stateful method takes outputs
        Method reset = cls.getDeclaredMethod("reset", List.class);
        assertEquals("CallOutcome", reset.getReturnType().getSimpleName(),
            "stateful terminal must return CallOutcome");

        // Convenience overload: increment(amount) (no options)
        Method incrementSimple = cls.getDeclaredMethod("increment", BigInteger.class);
        assertEquals("CallOutcome", incrementSimple.getReturnType().getSimpleName());

        // State accessor
        Method count = cls.getDeclaredMethod("count");
        assertEquals(BigInteger.class, count.getReturnType());
    }

    @Test
    void generatedCounterWrapperCompilesCleanly() throws Exception {
        RunarArtifact artifact = buildCounterArtifact();
        String src = TypedContractGenerator.generate(artifact, "runar.generated.counter");
        Class<?> cls = compileInMemory("runar.generated.counter.CounterContract", src);
        assertNotNull(cls);
    }

    // ------------------------------------------------------------------
    // F-0070 (CL-BUG-319, AG-BUG-049 item 2): every state accessor was
    // `return (T) inner.state("x");`. RunarContract keeps byte-typed state as
    // a hex String (the typed ctor passes .toHex(), StateSerializer.deserialize
    // returns hex) and an initialised bigint as the artifact's "0n" String, so
    // the PubKey / Addr / ByteString / Sig accessors and an initialised bigint
    // accessor threw ClassCastException on every call.
    //
    // Proves: for a REAL compiled stateful artifact (Java tier, compiled in the
    // test) with PubKey, Addr, ByteString, Sig, bigint, boolean and an
    // initialised bigint state field, the generated wrapper compiles and every
    // accessor returns the right typed value, both for a fresh typed
    // construction and for fromUtxo over the rendered locking script (the
    // StateSerializer.deserialize path).
    // Does not prove: accessor values after a call (the interpreter's state
    // shapes), Ripemd160/Sha256/Point fields (still surfaced as ByteString),
    // or any of AG-BUG-049's other items.
    // ------------------------------------------------------------------

    private static final String F0070_SRC = String.join("\n",
        "import { StatefulSmartContract, assert, checkSig } from 'runar-lang';",
        "import type { PubKey, Addr, ByteString, Sig } from 'runar-lang';",
        "",
        "class StateTypes extends StatefulSmartContract {",
        "  owner: PubKey;",
        "  payee: Addr;",
        "  memo: ByteString;",
        "  lastSig: Sig;",
        "  count: bigint;",
        "  active: boolean;",
        "  bumps: bigint = 5n;",
        "",
        "  constructor(owner: PubKey, payee: Addr, memo: ByteString, lastSig: Sig, count: bigint, active: boolean) {",
        "    super(owner, payee, memo, lastSig, count, active);",
        "    this.owner = owner;",
        "    this.payee = payee;",
        "    this.memo = memo;",
        "    this.lastSig = lastSig;",
        "    this.count = count;",
        "    this.active = active;",
        "  }",
        "",
        "  public bump(sig: Sig) {",
        "    assert(checkSig(sig, this.owner));",
        "    this.count = this.count + 1n;",
        "    this.bumps = this.bumps + 1n;",
        "  }",
        "}", "");

    private static final String F0070_OWNER =
        "023ef30130654689a64c864d6dd38760481c55fc525e2c6c7084e2d2d3d4d51be9";
    private static final String F0070_PAYEE = "cfbf1b7ffd3c7c8fc5e5b4e2c4b8ac3fd1ab5a0e";
    private static final String F0070_MEMO = "deadbeef00";
    private static final String F0070_SIG =
        "3044022011111111111111111111111111111111111111111111111111111111111111110220"
            + "2222222222222222222222222222222222222222222222222222222222222222" + "41";

    private static RunarArtifact compileF0070Artifact() throws Exception {
        java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("f0070-state-types");
        java.nio.file.Path srcFile = dir.resolve("StateTypes.runar.ts");
        java.nio.file.Path out = dir.resolve("artifact.json");
        try {
            java.nio.file.Files.writeString(srcFile, F0070_SRC);
            ByteArrayOutputStream stdout = new ByteArrayOutputStream();
            ByteArrayOutputStream stderr = new ByteArrayOutputStream();
            int exit = new runar.compiler.Cli(
                new java.io.PrintStream(stdout, true, StandardCharsets.UTF_8),
                new java.io.PrintStream(stderr, true, StandardCharsets.UTF_8)
            ).run(new String[] {"--source", srcFile.toString(), "--emit-artifact", out.toString()});
            assertEquals(0, exit, stderr.toString(StandardCharsets.UTF_8));
            return RunarArtifact.fromJson(java.nio.file.Files.readString(out));
        } finally {
            java.nio.file.Files.deleteIfExists(out);
            java.nio.file.Files.deleteIfExists(srcFile);
            java.nio.file.Files.deleteIfExists(dir);
        }
    }

    /** Invokes a no-arg accessor, surfacing a ClassCastException as a test failure naming the field. */
    private static Object f0070Read(Class<?> cls, Object wrapper, String name) throws Exception {
        try {
            return cls.getMethod(name).invoke(wrapper);
        } catch (java.lang.reflect.InvocationTargetException e) {
            if (e.getCause() instanceof ClassCastException cce) {
                fail("state accessor " + name + "() threw ClassCastException: " + cce.getMessage());
            }
            throw e;
        }
    }

    private static void f0070AssertAccessors(Class<?> cls, Object wrapper, String origin) throws Exception {
        Object owner = f0070Read(cls, wrapper, "owner");
        assertEquals(PubKey.class, owner.getClass(), origin + ": owner()");
        assertEquals(F0070_OWNER, ((PubKey) owner).toHex(), origin + ": owner()");

        Object payee = f0070Read(cls, wrapper, "payee");
        assertEquals(Addr.class, payee.getClass(), origin + ": payee()");
        assertEquals(F0070_PAYEE, ((Addr) payee).toHex(), origin + ": payee()");

        Object memo = f0070Read(cls, wrapper, "memo");
        assertEquals(runar.lang.types.ByteString.class, memo.getClass(), origin + ": memo()");
        assertEquals(F0070_MEMO, ((runar.lang.types.ByteString) memo).toHex(), origin + ": memo()");

        Object lastSig = f0070Read(cls, wrapper, "lastSig");
        assertEquals(Sig.class, lastSig.getClass(), origin + ": lastSig()");
        assertEquals(F0070_SIG, ((Sig) lastSig).toHex(), origin + ": lastSig()");

        assertEquals(BigInteger.valueOf(42), f0070Read(cls, wrapper, "count"), origin + ": count()");
        assertEquals(Boolean.TRUE, f0070Read(cls, wrapper, "active"), origin + ": active()");
        assertEquals(BigInteger.valueOf(5), f0070Read(cls, wrapper, "bumps"), origin + ": bumps()");
    }

    @Test
    void f0070GeneratedStateAccessorsDecodeRealStateValues() throws Exception {
        RunarArtifact artifact = compileF0070Artifact();
        String src = TypedContractGenerator.generate(artifact, "runar.generated.f0070");
        Class<?> cls = compileInMemory("runar.generated.f0070.StateTypesContract", src);

        // Accessor return types are the ABI-mapped Java types.
        assertEquals(PubKey.class, cls.getMethod("owner").getReturnType());
        assertEquals(Addr.class, cls.getMethod("payee").getReturnType());
        assertEquals(runar.lang.types.ByteString.class, cls.getMethod("memo").getReturnType());
        assertEquals(Sig.class, cls.getMethod("lastSig").getReturnType());
        assertEquals(BigInteger.class, cls.getMethod("count").getReturnType());
        assertEquals(boolean.class, cls.getMethod("active").getReturnType());
        assertEquals(BigInteger.class, cls.getMethod("bumps").getReturnType());

        // Origin 1: a fresh typed construction.
        Class<?> ctorArgsCls = cls.getDeclaredClasses()[indexOfNested(cls, "StateTypesConstructorArgs")];
        Object ctorArgs = ctorArgsCls.getDeclaredConstructor(
            PubKey.class, Addr.class, runar.lang.types.ByteString.class, Sig.class,
            BigInteger.class, boolean.class
        ).newInstance(
            PubKey.fromHex(F0070_OWNER), Addr.fromHex(F0070_PAYEE),
            runar.lang.types.ByteString.fromHex(F0070_MEMO), Sig.fromHex(F0070_SIG),
            BigInteger.valueOf(42), true
        );
        Object fresh = cls.getDeclaredConstructor(RunarArtifact.class, ctorArgsCls)
            .newInstance(artifact, ctorArgs);
        f0070AssertAccessors(cls, fresh, "fresh");

        // Origin 2: fromUtxo over the rendered locking script (state decoded
        // by StateSerializer.deserialize).
        String lockingScript = (String) cls.getMethod("getLockingScript").invoke(fresh);
        runar.lang.sdk.UTXO utxo = new runar.lang.sdk.UTXO("cd".repeat(32), 0, 10_000L, lockingScript);
        Object reattached = cls.getMethod("fromUtxo", RunarArtifact.class, runar.lang.sdk.UTXO.class)
            .invoke(null, artifact, utxo);
        f0070AssertAccessors(cls, reattached, "fromUtxo");
    }

    // ------------------------------------------------------------------
    // N-144: the generated {Contract}StatefulCallOptions.satoshis field used
    // to be read nowhere (generator emitted `inner.call(...)` with only
    // newState()), so setting it was a silent no-op. End-to-end through a
    // compiled-and-loaded wrapper against MockProvider, using the REAL
    // compiled Counter artifact (not the synthetic fixtures above) because
    // RunarContract.call needs a real OP_CODESEPARATOR-bearing script to lay
    // out the continuation.
    // ------------------------------------------------------------------

    @Test
    void generatedWrapperStatefulCallOptionsSatoshisSetsContinuationAmount() throws Exception {
        RunarArtifact artifact = loadRealCounterArtifact();
        String src = TypedContractGenerator.generate(artifact, "runar.generated.countersatexplicit");
        Class<?> cls = compileInMemory("runar.generated.countersatexplicit.CounterContract", src);

        runar.lang.sdk.MockProvider provider = new runar.lang.sdk.MockProvider();
        runar.lang.sdk.LocalSigner signer = new runar.lang.sdk.LocalSigner(
            "18e14a7b6a307f426a94f8114701e7c8e774e7f9a47e2c2035db29a206321725");

        Object wrapper = newWrapperInstance(cls, artifact, provider, signer, 5_000L);

        Class<?> optsCls = cls.getDeclaredClasses()[indexOfNested(cls, "CounterStatefulCallOptions")];
        // (BigInteger satoshis, String changeAddress, String changePubKey, Map<String,Object> newState, List<OutputSpec> outputs)
        Object options = optsCls.getDeclaredConstructor(
            BigInteger.class, String.class, String.class, Map.class, List.class
        ).newInstance(BigInteger.valueOf(9_999L), null, null, null, null);

        Method increment = cls.getDeclaredMethod("increment", optsCls);
        runar.lang.sdk.RunarContract.CallOutcome outcome =
            (runar.lang.sdk.RunarContract.CallOutcome) increment.invoke(wrapper, options);

        assertEquals(9_999L, outcome.nextContractUtxo().satoshis(),
            "generated StatefulCallOptions.satoshis must reach the continuation output through "
                + "the wrapper — this used to be a silent no-op");
    }

    @Test
    void generatedWrapperStatefulCallDefaultOptionsKeepUtxoSatoshis() throws Exception {
        RunarArtifact artifact = loadRealCounterArtifact();
        String src = TypedContractGenerator.generate(artifact, "runar.generated.countersatdefault");
        Class<?> cls = compileInMemory("runar.generated.countersatdefault.CounterContract", src);

        runar.lang.sdk.MockProvider provider = new runar.lang.sdk.MockProvider();
        runar.lang.sdk.LocalSigner signer = new runar.lang.sdk.LocalSigner(
            "18e14a7b6a307f426a94f8114701e7c8e774e7f9a47e2c2035db29a206321725");

        Object wrapper = newWrapperInstance(cls, artifact, provider, signer, 5_000L);

        // No-options convenience overload (emitted because increment is a
        // non-terminal stateful method).
        Method increment = cls.getDeclaredMethod("increment");
        runar.lang.sdk.RunarContract.CallOutcome outcome =
            (runar.lang.sdk.RunarContract.CallOutcome) increment.invoke(wrapper);

        assertEquals(5_000L, outcome.nextContractUtxo().satoshis(),
            "with no satoshis override, the continuation must keep the spent UTXO's value "
                + "(unaffected by N-144, asserted as a companion guard)");
    }

    // ------------------------------------------------------------------
    // N-145: the generated prepare<Method> for a non-terminal stateful method
    // forwarded only newState() to inner.prepareCall, dropping
    // StatefulCallOptions.satoshis exactly as the call emission did before
    // N-144. FungibleToken.send(sig, to, outputSatoshis) is used because a
    // prepare/finalize pair is only emitted for methods with a Sig param.
    // Proves the override reaches the prepared tx's continuation output via
    // the wrapper; does not re-prove prepare/call byte parity
    // (PreparedCallParityTest covers that on RunarContract directly).
    // ------------------------------------------------------------------

    @Test
    void generatedWrapperPrepareForwardsStatefulCallOptionsSatoshis() throws Exception {
        RunarArtifact artifact;
        try (java.io.InputStream in = TypedContractGeneratorTest.class.getClassLoader()
                .getResourceAsStream("artifacts/token-ft.runar.json")) {
            assertNotNull(in, "test artifact not found on classpath: artifacts/token-ft.runar.json");
            artifact = RunarArtifact.fromJson(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        }
        String src = TypedContractGenerator.generate(artifact, "runar.generated.tokenprepsat");
        String clsName = "runar.generated.tokenprepsat." + artifact.contractName() + "Contract";
        Class<?> cls = compileInMemory(clsName, src);

        runar.lang.sdk.MockProvider provider = new runar.lang.sdk.MockProvider();
        runar.lang.sdk.LocalSigner signer = new runar.lang.sdk.LocalSigner(
            "18e14a7b6a307f426a94f8114701e7c8e774e7f9a47e2c2035db29a206321725");
        String pubHex = runar.lang.sdk.ScriptUtils.bytesToHex(signer.pubKey());

        Class<?> ctorArgsCls = cls.getDeclaredClasses()[
            indexOfNested(cls, artifact.contractName() + "ConstructorArgs")];
        Object ctorArgs = ctorArgsCls.getDeclaredConstructors()[0].newInstance(
            PubKey.fromHex(pubHex), BigInteger.valueOf(100), BigInteger.ZERO,
            runar.lang.types.ByteString.fromHex("abcd"));
        Object wrapper = cls.getDeclaredConstructor(RunarArtifact.class, ctorArgsCls)
            .newInstance(artifact, ctorArgs);
        cls.getMethod("connect", runar.lang.sdk.Provider.class, runar.lang.sdk.Signer.class)
            .invoke(wrapper, provider, signer);
        runar.lang.sdk.RunarContract inner =
            (runar.lang.sdk.RunarContract) cls.getMethod("contract").invoke(wrapper);
        runar.lang.sdk.UTXO spend =
            new runar.lang.sdk.UTXO("cc".repeat(32), 0, 5_000L, inner.lockingScript());
        inner.setCurrentUtxo(spend);
        provider.addKnownOutpoint(spend);
        provider.addUtxo(signer.address(), new runar.lang.sdk.UTXO(
            "ab".repeat(32), 0, 200_000L,
            runar.lang.sdk.ScriptUtils.buildP2PKHScript(signer.address())));

        Class<?> optsCls = cls.getDeclaredClasses()[
            indexOfNested(cls, artifact.contractName() + "StatefulCallOptions")];
        Object options = optsCls.getDeclaredConstructor(
            BigInteger.class, String.class, String.class, Map.class, List.class
        ).newInstance(BigInteger.valueOf(9_999L), null, null, null, null);

        Method prepareSend = cls.getDeclaredMethod(
            "prepareSend", PubKey.class, BigInteger.class, optsCls);
        PreparedCall prepared = (PreparedCall) prepareSend.invoke(
            wrapper, PubKey.fromHex(pubHex), BigInteger.valueOf(1_000), options);
        runar.lang.sdk.RunarContract.CallOutcome outcome = inner.finalizeCall(
            prepared, List.of(signer.sign(prepared.sighashes().get(0), null)), provider);

        assertEquals(9_999L, outcome.nextContractUtxo().satoshis(),
            "generated StatefulCallOptions.satoshis must reach the prepared continuation output "
                + "(the explicit addOutput amount here is 1000)");
    }

    // ------------------------------------------------------------------
    // N-427: the generated {Contract}StatefulCallOptions declared
    // changeAddress and changePubKey but the wrapper never mapped them into
    // the SDK CallOptions (N-425 made the SDK honour both), so they were
    // silently dropped on call and prepare. Proves: both options set on the
    // generated record reach the tx built through the wrapper - the change
    // output pays changeAddress (one occurrence of its HASH160) and, with
    // changePubKey, the covenant's _changePKH push carries the same HASH160
    // (a second occurrence) - on call() and on prepare(). Does not prove
    // script validity (Java has no ScriptVM) nor the `outputs` option
    // (covered by the N-430 test below).
    // ------------------------------------------------------------------

    private static final String N427_ADDR_B = "1KvP21twgz7RTnDbAztPGTjx3YCAk3Evpu";
    private static final String N427_PUB_B = "023ef30130654689a64c864d6dd38760481c55fc525e2c6c7084e2d2d3d4d51be9";

    private static int countOccurrences(String hay, String needle) {
        int n = 0;
        for (int i = hay.indexOf(needle); i >= 0; i = hay.indexOf(needle, i + 1)) n++;
        return n;
    }

    private static String n427Pkh() {
        return runar.lang.sdk.ScriptUtils.bytesToHex(
            runar.lang.runtime.MockCrypto.hash160(runar.lang.sdk.ScriptUtils.hexToBytes(N427_PUB_B)));
    }

    private String n427Call(String pkg, String changeAddress, String changePubKey) throws Exception {
        RunarArtifact artifact = loadRealCounterArtifact();
        String src = TypedContractGenerator.generate(artifact, "runar.generated." + pkg);
        Class<?> cls = compileInMemory("runar.generated." + pkg + ".CounterContract", src);
        runar.lang.sdk.MockProvider provider = new runar.lang.sdk.MockProvider();
        runar.lang.sdk.LocalSigner signer = new runar.lang.sdk.LocalSigner(
            "18e14a7b6a307f426a94f8114701e7c8e774e7f9a47e2c2035db29a206321725");
        Object wrapper = newWrapperInstance(cls, artifact, provider, signer, 5_000L);
        Class<?> optsCls = cls.getDeclaredClasses()[indexOfNested(cls, "CounterStatefulCallOptions")];
        Object options = optsCls.getDeclaredConstructor(
            BigInteger.class, String.class, String.class, Map.class, List.class
        ).newInstance(null, changeAddress, changePubKey, null, null);
        Method increment = cls.getDeclaredMethod("increment", optsCls);
        return ((runar.lang.sdk.RunarContract.CallOutcome) increment.invoke(wrapper, options)).rawTxHex();
    }

    @Test
    void generatedWrapperStatefulCallOptionsChangeAddressAndPubKeyReachTheTx() throws Exception {
        String pkh = n427Pkh();
        // D25: Counter's continuation methods are all mutate-only, so increment
        // commits under SIGHASH_SINGLE|FORKID and declares no _changePKH: the
        // change output is not covenant-committed, so changeAddress alone for
        // another key is no longer an N-426 mismatch and the wrapper's
        // changeAddress reaches the tx as the change output (one HASH160
        // occurrence, with or without changePubKey). The _changePKH mapping of
        // changePubKey is covered on an ALL contract by N425StatefulChangeAddressTest.
        assertEquals(1, countOccurrences(n427Call("n427a", N427_ADDR_B, null), pkh),
            "changeAddress must reach the change output through the wrapper");
        assertEquals(1, countOccurrences(n427Call("n427b", N427_ADDR_B, N427_PUB_B), pkh),
            "a SINGLE method has no _changePKH for changePubKey to reach");
        assertEquals(0, countOccurrences(n427Call("n427c", null, null), pkh));
    }

    @Test
    void generatedWrapperPrepareForwardsStatefulCallOptionsChangeAddress() throws Exception {
        RunarArtifact artifact = loadRealCounterArtifact();
        // A Sig param is needed for prepare/finalize to be emitted.
        RunarArtifact sigArtifact;
        try (java.io.InputStream in = TypedContractGeneratorTest.class.getClassLoader()
                .getResourceAsStream("artifacts/token-ft.runar.json")) {
            assertNotNull(in);
            sigArtifact = RunarArtifact.fromJson(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        }
        assertNotNull(artifact);
        String src = TypedContractGenerator.generate(sigArtifact, "runar.generated.n427p");
        Class<?> cls = compileInMemory("runar.generated.n427p." + sigArtifact.contractName() + "Contract", src);
        runar.lang.sdk.MockProvider provider = new runar.lang.sdk.MockProvider();
        runar.lang.sdk.LocalSigner signer = new runar.lang.sdk.LocalSigner(
            "18e14a7b6a307f426a94f8114701e7c8e774e7f9a47e2c2035db29a206321725");
        String pubHex = runar.lang.sdk.ScriptUtils.bytesToHex(signer.pubKey());
        Class<?> ctorArgsCls = cls.getDeclaredClasses()[
            indexOfNested(cls, sigArtifact.contractName() + "ConstructorArgs")];
        Object ctorArgs = ctorArgsCls.getDeclaredConstructors()[0].newInstance(
            PubKey.fromHex(pubHex), BigInteger.valueOf(100), BigInteger.ZERO,
            runar.lang.types.ByteString.fromHex("abcd"));
        Object wrapper = cls.getDeclaredConstructor(RunarArtifact.class, ctorArgsCls)
            .newInstance(sigArtifact, ctorArgs);
        cls.getMethod("connect", runar.lang.sdk.Provider.class, runar.lang.sdk.Signer.class)
            .invoke(wrapper, provider, signer);
        runar.lang.sdk.RunarContract inner =
            (runar.lang.sdk.RunarContract) cls.getMethod("contract").invoke(wrapper);
        runar.lang.sdk.UTXO spend =
            new runar.lang.sdk.UTXO("cc".repeat(32), 0, 5_000L, inner.lockingScript());
        inner.setCurrentUtxo(spend);
        provider.addKnownOutpoint(spend);
        provider.addUtxo(signer.address(), new runar.lang.sdk.UTXO(
            "ab".repeat(32), 0, 200_000L,
            runar.lang.sdk.ScriptUtils.buildP2PKHScript(signer.address())));

        Class<?> optsCls = cls.getDeclaredClasses()[
            indexOfNested(cls, sigArtifact.contractName() + "StatefulCallOptions")];
        Object options = optsCls.getDeclaredConstructor(
            BigInteger.class, String.class, String.class, Map.class, List.class
        ).newInstance(null, N427_ADDR_B, N427_PUB_B, null, null);
        Method prepareSend = cls.getDeclaredMethod(
            "prepareSend", PubKey.class, BigInteger.class, optsCls);
        PreparedCall prepared = (PreparedCall) prepareSend.invoke(
            wrapper, PubKey.fromHex(pubHex), BigInteger.valueOf(1_000), options);
        assertEquals(2, countOccurrences(prepared.txHex(), n427Pkh()),
            "prepare must forward changeAddress (output) and changePubKey (_changePKH)");
    }

    // ------------------------------------------------------------------
    // N-430: the generated {Contract}StatefulCallOptions declared `outputs`
    // (List<OutputSpec>) but the wrapper dropped it because the SDK
    // CallOptions had no field for it. Proves: an OutputSpec of 7000 sat set
    // on the generated record reaches the tx built through the wrapper (the
    // continuation is built at 7000, not at the spent UTXO's 5000), and
    // without it no 7000-sat output exists. Does not prove script validity
    // (Java has no ScriptVM), several specs, or the prepare path.
    // ------------------------------------------------------------------

    private String n430Increment(String pkg, boolean withOutputs) throws Exception {
        RunarArtifact artifact = loadRealCounterArtifact();
        String src = TypedContractGenerator.generate(artifact, "runar.generated." + pkg);
        Class<?> cls = compileInMemory("runar.generated." + pkg + ".CounterContract", src);
        runar.lang.sdk.MockProvider provider = new runar.lang.sdk.MockProvider();
        runar.lang.sdk.LocalSigner signer = new runar.lang.sdk.LocalSigner(
            "18e14a7b6a307f426a94f8114701e7c8e774e7f9a47e2c2035db29a206321725");
        Object wrapper = newWrapperInstance(cls, artifact, provider, signer, 5_000L);
        Class<?> optsCls = cls.getDeclaredClasses()[indexOfNested(cls, "CounterStatefulCallOptions")];
        Class<?> specCls = cls.getDeclaredClasses()[indexOfNested(cls, "OutputSpec")];
        Object outputs = null;
        if (withOutputs) {
            Object spec = specCls.getDeclaredConstructor(BigInteger.class, Map.class)
                .newInstance(BigInteger.valueOf(7_000), Map.of("count", BigInteger.ONE));
            outputs = List.of(spec);
        }
        Object options = optsCls.getDeclaredConstructor(
            BigInteger.class, String.class, String.class, Map.class, List.class
        ).newInstance(null, null, null, null, outputs);
        Method increment = cls.getDeclaredMethod("increment", optsCls);
        return ((runar.lang.sdk.RunarContract.CallOutcome) increment.invoke(wrapper, options)).rawTxHex();
    }

    @Test
    void generatedWrapperStatefulCallOptionsOutputsReachTheTx() throws Exception {
        String sats7000 = "581b000000000000";
        assertEquals(0, countOccurrences(n430Increment("n430a", false), sats7000));
        assertEquals(1, countOccurrences(n430Increment("n430b", true), sats7000),
            "StatefulCallOptions.outputs must reach the tx as a 7000-sat continuation output");
    }

    private static RunarArtifact loadRealCounterArtifact() throws Exception {
        try (java.io.InputStream in = TypedContractGeneratorTest.class.getClassLoader()
                .getResourceAsStream("artifacts/stateful-counter.runar.json")) {
            assertNotNull(in, "test artifact not found on classpath: artifacts/stateful-counter.runar.json");
            return RunarArtifact.fromJson(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        }
    }

    /** Builds a connected wrapper instance with a deployed UTXO at {@code utxoSats}. */
    private static Object newWrapperInstance(
        Class<?> cls,
        RunarArtifact artifact,
        runar.lang.sdk.MockProvider provider,
        runar.lang.sdk.LocalSigner signer,
        long utxoSats
    ) throws Exception {
        Class<?> ctorArgsCls = cls.getDeclaredClasses()[indexOfNested(cls, "CounterConstructorArgs")];
        Object ctorArgs = ctorArgsCls.getDeclaredConstructor(BigInteger.class).newInstance(BigInteger.ZERO);
        Object wrapper = cls.getDeclaredConstructor(RunarArtifact.class, ctorArgsCls)
            .newInstance(artifact, ctorArgs);

        cls.getMethod("connect", runar.lang.sdk.Provider.class, runar.lang.sdk.Signer.class)
            .invoke(wrapper, provider, signer);

        runar.lang.sdk.RunarContract inner =
            (runar.lang.sdk.RunarContract) cls.getMethod("contract").invoke(wrapper);
        runar.lang.sdk.UTXO currentUtxo =
            new runar.lang.sdk.UTXO("cc".repeat(32), 0, utxoSats, inner.lockingScript());
        inner.setCurrentUtxo(currentUtxo);
        // Phase A5 non-vacuity: the fail-closed MockProvider must also know the
        // spent outpoint, or validation checks nothing and passes vacuously.
        provider.addKnownOutpoint(currentUtxo);
        provider.addUtxo(signer.address(), new runar.lang.sdk.UTXO(
            "ab".repeat(32), 0, 200_000L,
            runar.lang.sdk.ScriptUtils.buildP2PKHScript(signer.address())));
        return wrapper;
    }

    @Test
    void counterIncrementHasPrepareAndFinalizeBecauseSigParamPresent() throws Exception {
        // The Counter increment() method here has a Sig param to exercise
        // prepare/finalize on a stateful non-terminal method.
        RunarArtifact artifact = buildCounterWithSigArtifact();
        String src = TypedContractGenerator.generate(artifact, "runar.generated.countersig");
        assertContains(src, "public PreparedCall prepareIncrement(");
        assertContains(src, "public RunarContract.CallOutcome finalizeIncrement(PreparedCall prepared, byte[] sig)");
        compileInMemory("runar.generated.countersig.CounterContract", src);
    }

    // ---------------------------------------------------------------------
    // F-245: intent-intrinsic witness params are SDK-supplied
    // ---------------------------------------------------------------------

    /**
     * F-245. {@code _prevOutScript_<i>} / {@code _serialisedOutputs} are
     * filled by the SDK from {@code setPrevOutScript} /
     * {@code setSerialisedOutputs} and excluded from
     * {@code RunarContract.call}'s arity check, so the generated wrapper must
     * neither declare nor forward them.
     *
     * <p>Proves: the generated wrapper compiles, exposes
     * {@code advance(BigInteger)} only, and a call through it on a
     * validating MockProvider is accepted by the SDK's arity check and
     * broadcast with the witness pushes in the unlocking script.
     * Does not prove: script validity (the Java tier has no Script VM;
     * MockProvider checks outpoints and value conservation only).
     */
    @Test
    void generatedWrapperExcludesIntentWitnessParams() throws Exception {
        RunarArtifact artifact = new RunarArtifact(
            "runar-v0.1.0", "0.1.0", "IntentWitness",
            new ABI(new ABIConstructor(List.of()), List.of(new ABIMethod(
                "advance",
                List.of(
                    new ABIParam("amount", "bigint", null),
                    new ABIParam("_prevOutScript_0", "ByteString", null),
                    new ABIParam("_serialisedOutputs", "ByteString", null)
                ),
                true,
                null,
                null
            ))),
            "51",
            "OP_1",
            "2026-04-24T00:00:00Z",
            null, null, null, null, null
        );
        String src = TypedContractGenerator.generate(artifact, "runar.generated.intentwitness");
        assertFalse(src.contains("_prevOutScript_0"), "wrapper declares/forwards _prevOutScript_0:\n" + src);
        assertFalse(src.contains("_serialisedOutputs"), "wrapper declares/forwards _serialisedOutputs:\n" + src);

        Class<?> cls = compileInMemory("runar.generated.intentwitness.IntentWitnessContract", src);
        Method advance = cls.getDeclaredMethod("advance", BigInteger.class);
        Object wrapper = cls.getConstructor(RunarArtifact.class).newInstance(artifact);
        runar.lang.sdk.RunarContract inner =
            (runar.lang.sdk.RunarContract) cls.getMethod("contract").invoke(wrapper);

        runar.lang.sdk.MockProvider provider = new runar.lang.sdk.MockProvider();
        runar.lang.sdk.MockSigner signer = new runar.lang.sdk.MockSigner();
        provider.addUtxo(signer.address(), new runar.lang.sdk.UTXO("ee".repeat(32), 0, 100_000L,
            runar.lang.sdk.ScriptUtils.buildP2PKHScript(signer.address())));
        runar.lang.sdk.UTXO contractUtxo = new runar.lang.sdk.UTXO("ab".repeat(32), 0, 10_000L, "51");
        provider.addKnownOutpoint(contractUtxo);
        inner.setCurrentUtxo(contractUtxo);
        inner.setPrevOutScript(0, "aa");
        inner.setSerialisedOutputs("cc");
        cls.getMethod("connect", runar.lang.sdk.Provider.class, runar.lang.sdk.Signer.class)
            .invoke(wrapper, provider, signer);

        advance.invoke(wrapper, BigInteger.valueOf(123L));
        assertEquals(1, provider.getBroadcastedTxs().size(), "call through the wrapper must broadcast");
        String txHex = provider.getBroadcastedTxs().get(0);
        assertTrue(txHex.contains("01aa") && txHex.contains("01cc"), "witness pushes missing: " + txHex);
    }

    // ---------------------------------------------------------------------
    // No-args contract — confirms parameterless constructor path.
    // ---------------------------------------------------------------------

    @Test
    void noArgsContractEmitsParameterlessConstructor() throws Exception {
        RunarArtifact artifact = buildNoArgsArtifact();
        String src = TypedContractGenerator.generate(artifact, "runar.generated.simple");
        assertContains(src, "public SimpleContract(RunarArtifact artifact)");
        assertFalse(src.contains("SimpleConstructorArgs"),
            "no constructor params ⇒ no ConstructorArgs record");
        compileInMemory("runar.generated.simple.SimpleContract", src);
    }

    // ---------------------------------------------------------------------
    // Default-package overload
    // ---------------------------------------------------------------------

    @Test
    void generateWithDefaultPackageUsesRunarGeneratedContracts() {
        String src = TypedContractGenerator.generate(buildP2PKHArtifact());
        assertContains(src, "package runar.generated.contracts;");
    }

    // ---------------------------------------------------------------------
    // Fixtures
    // ---------------------------------------------------------------------

    private static RunarArtifact buildP2PKHArtifact() {
        ABIConstructor ctor = new ABIConstructor(List.of(
            new ABIParam("pubKeyHash", "Addr", null)
        ));
        ABIMethod unlock = new ABIMethod(
            "unlock",
            List.of(
                new ABIParam("sig", "Sig", null),
                new ABIParam("pubKey", "PubKey", null)
            ),
            true, null, null
        );
        return new RunarArtifact(
            "runar-v0.1.0", "0.1.0", "P2PKH",
            new ABI(ctor, List.of(unlock)),
            "a9007c7c9c69007c7cac69",
            "OP_HASH160 OP_0 OP_SWAP OP_SWAP OP_NUMEQUAL OP_VERIFY OP_0 OP_SWAP OP_SWAP OP_CHECKSIG OP_VERIFY",
            "2026-04-24T00:00:00Z",
            null, null, null, null, null
        );
    }

    /**
     * Stateful Counter, no-Sig variant: increment is non-terminal, reset is terminal.
     */
    private static RunarArtifact buildCounterArtifact() {
        ABIConstructor ctor = new ABIConstructor(List.of(
            new ABIParam("count", "bigint", null)
        ));
        ABIMethod increment = new ABIMethod(
            "increment",
            List.of(
                new ABIParam("amount", "bigint", null),
                new ABIParam("txPreimage", "SigHashPreimage", null),
                new ABIParam("_changePKH", "ByteString", null),
                new ABIParam("_changeAmount", "bigint", null)
            ),
            true,
            false,
            null
        );
        ABIMethod reset = new ABIMethod(
            "reset",
            List.of(
                new ABIParam("txPreimage", "SigHashPreimage", null)
            ),
            true,
            true,
            null
        );
        return new RunarArtifact(
            "runar-v0.1.0", "0.1.0", "Counter",
            new ABI(ctor, List.of(increment, reset)),
            "76009c63",
            "OP_DUP OP_0 OP_NUMEQUAL OP_IF",
            "2026-04-24T00:00:00Z",
            List.of(new StateField("count", "bigint", 0, null, null)),
            null, null, null, null
        );
    }

    /**
     * Stateful Counter where increment additionally has a Sig param, so
     * the generator emits prepare/finalize companions on a non-terminal
     * stateful method.
     */
    private static RunarArtifact buildCounterWithSigArtifact() {
        ABIConstructor ctor = new ABIConstructor(List.of(
            new ABIParam("count", "bigint", null)
        ));
        ABIMethod increment = new ABIMethod(
            "increment",
            List.of(
                new ABIParam("amount", "bigint", null),
                new ABIParam("sig", "Sig", null),
                new ABIParam("txPreimage", "SigHashPreimage", null),
                new ABIParam("_changePKH", "ByteString", null),
                new ABIParam("_changeAmount", "bigint", null)
            ),
            true,
            false,
            null
        );
        return new RunarArtifact(
            "runar-v0.1.0", "0.1.0", "Counter",
            new ABI(ctor, List.of(increment)),
            "76009c63",
            "OP_DUP OP_0 OP_NUMEQUAL OP_IF",
            "2026-04-24T00:00:00Z",
            List.of(new StateField("count", "bigint", 0, null, null)),
            null, null, null, null
        );
    }

    private static RunarArtifact buildNoArgsArtifact() {
        ABIConstructor ctor = new ABIConstructor(List.of());
        ABIMethod execute = new ABIMethod("execute", List.of(), true, null, null);
        return new RunarArtifact(
            "runar-v0.1.0", "0.1.0", "Simple",
            new ABI(ctor, List.of(execute)),
            "00",
            "OP_0",
            "2026-04-24T00:00:00Z",
            null, null, null, null, null
        );
    }

    // ---------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------

    private static int indexOfNested(Class<?> outer, String simpleName) {
        Class<?>[] nested = outer.getDeclaredClasses();
        for (int i = 0; i < nested.length; i++) {
            if (simpleName.equals(nested[i].getSimpleName())) return i;
        }
        throw new AssertionError("nested class " + simpleName + " not found on " + outer.getName()
            + " (have: " + Arrays.stream(nested).map(Class::getSimpleName).toList() + ")");
    }

    private static void assertContains(String haystack, String needle) {
        assertTrue(haystack.contains(needle),
            "expected generated source to contain:\n--- needle ---\n" + needle
                + "\n--- got ---\n" + haystack);
    }

    // ---------------------------------------------------------------------
    // In-memory Java compilation harness (unchanged from prior version)
    // ---------------------------------------------------------------------

    private static Class<?> compileInMemory(String fqcn, String source) throws Exception {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        assertNotNull(compiler,
            "javax.tools.JavaCompiler not available — run tests on a JDK (not a JRE)");

        DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
        StandardJavaFileManager stdManager = compiler.getStandardFileManager(diagnostics, null, StandardCharsets.UTF_8);

        List<java.io.File> cpEntries = new ArrayList<>();
        for (Class<?> anchor : List.of(
            RunarArtifact.class,
            runar.lang.sdk.RunarContract.class,
            runar.lang.sdk.Provider.class,
            runar.lang.sdk.Signer.class,
            runar.lang.sdk.UTXO.class,
            runar.lang.sdk.PreparedCall.class,
            runar.lang.sdk.Inscription.class,
            runar.lang.types.ByteString.class,
            runar.lang.types.Addr.class,
            runar.lang.types.PubKey.class,
            runar.lang.types.Sig.class,
            TypedContractGenerator.class
        )) {
            java.security.CodeSource cs = anchor.getProtectionDomain().getCodeSource();
            if (cs == null || cs.getLocation() == null) continue;
            try {
                java.io.File f = new java.io.File(cs.getLocation().toURI());
                if (!cpEntries.contains(f)) cpEntries.add(f);
            } catch (Exception ignore) {
                // unreachable in test context
            }
        }
        String runtimeCp = System.getProperty("java.class.path");
        if (runtimeCp != null) {
            for (String entry : runtimeCp.split(java.io.File.pathSeparator)) {
                if (entry.isEmpty()) continue;
                java.io.File f = new java.io.File(entry);
                if (!cpEntries.contains(f)) cpEntries.add(f);
            }
        }
        stdManager.setLocation(javax.tools.StandardLocation.CLASS_PATH, cpEntries);

        InMemoryFileManager fileManager = new InMemoryFileManager(stdManager);

        JavaFileObject file = new InMemorySourceFile(fqcn, source);
        List<String> options = Arrays.asList("-source", "17", "-target", "17");
        JavaCompiler.CompilationTask task = compiler.getTask(
            null, fileManager, diagnostics, options, null, List.of(file)
        );

        boolean ok = task.call();
        if (!ok) {
            String errors = diagnostics.getDiagnostics().stream()
                .filter(d -> d.getKind() == Diagnostic.Kind.ERROR)
                .map(d -> d.getLineNumber() + ": " + d.getMessage(null))
                .collect(Collectors.joining("\n"));
            fail("generated source failed to compile:\n" + errors + "\n--- source ---\n" + source);
        }

        InMemoryClassLoader loader = new InMemoryClassLoader(
            TypedContractGeneratorTest.class.getClassLoader(), fileManager.classes
        );
        return loader.loadClass(fqcn);
    }

    private static final class InMemorySourceFile extends SimpleJavaFileObject {
        private final String source;

        InMemorySourceFile(String fqcn, String source) {
            super(URI.create("string:///" + fqcn.replace('.', '/') + Kind.SOURCE.extension),
                Kind.SOURCE);
            this.source = source;
        }

        @Override
        public CharSequence getCharContent(boolean ignoreEncodingErrors) {
            return source;
        }
    }

    private static final class InMemoryClassFile extends SimpleJavaFileObject {
        final ByteArrayOutputStream buf = new ByteArrayOutputStream();

        InMemoryClassFile(String fqcn) {
            super(URI.create("bytes:///" + fqcn.replace('.', '/') + Kind.CLASS.extension),
                Kind.CLASS);
        }

        @Override
        public java.io.OutputStream openOutputStream() {
            return buf;
        }
    }

    private static final class InMemoryFileManager
        extends ForwardingJavaFileManager<StandardJavaFileManager> {

        final Map<String, InMemoryClassFile> classes = new HashMap<>();

        InMemoryFileManager(StandardJavaFileManager delegate) {
            super(delegate);
        }

        @Override
        public JavaFileObject getJavaFileForOutput(Location location, String className,
                                                   JavaFileObject.Kind kind, javax.tools.FileObject sibling)
            throws IOException {
            if (kind == JavaFileObject.Kind.CLASS) {
                InMemoryClassFile f = new InMemoryClassFile(className);
                classes.put(className, f);
                return f;
            }
            return super.getJavaFileForOutput(location, className, kind, sibling);
        }
    }

    private static final class InMemoryClassLoader extends ClassLoader {
        private final Map<String, InMemoryClassFile> classes;

        InMemoryClassLoader(ClassLoader parent, Map<String, InMemoryClassFile> classes) {
            super(parent);
            this.classes = classes;
        }

        @Override
        protected Class<?> findClass(String name) throws ClassNotFoundException {
            InMemoryClassFile f = classes.get(name);
            if (f == null) throw new ClassNotFoundException(name);
            byte[] bytes = f.buf.toByteArray();
            return defineClass(name, bytes, 0, bytes.length);
        }
    }

    @SuppressWarnings("unused")
    private static final Object KEEP_IMPORTS = Collections.unmodifiableList(new ArrayList<Object>());
}
