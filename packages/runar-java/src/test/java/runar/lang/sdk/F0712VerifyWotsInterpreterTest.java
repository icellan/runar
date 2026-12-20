package runar.lang.sdk;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import runar.compiler.Cli;

/**
 * F-0712: the Java SDK ANF interpreter computes {@code verifyWOTS} for real.
 *
 * <p>It used to throw {@link UnsupportedOperationException} ("not
 * implementable off-chain in the Java SDK"), so {@code RunarContract.call}
 * refused every stateful method that verifies a WOTS+ signature (NEW-006 fails
 * closed), even with explicit state updates.
 *
 * <p>ORACLE. The vectors are NOT signed by Java: they are the TypeScript-signed
 * file {@code packages/runar-py/tests/vectors/wots_ts_signed.json}, whose
 * verdicts {@code f0886-wots-cross-tier-vector.test.ts} proves by spending the
 * compiled {@code verifyWOTS} script on @bsv/sdk Spend. The abort-vs-false
 * split (a wrong-length signature or a key shorter than 32 bytes ABORTS the
 * script; a well-formed forgery or another 64-byte key answers false) is the
 * one measured on Spend by
 * {@code packages/runar-sdk/src/__tests__/f0712-verify-wots-interpreter.test.ts}.
 *
 * <p>Proves: the interpreter accepts the two valid TS signatures, answers false
 * for the four well-formed forgeries and a wrong key, aborts on the truncated
 * signature and on a too-short key, lands the verdict in state, fails a strict
 * {@code assert(verifyWOTS(..))} on a forgery, and {@code RunarContract.call}
 * on the StatefulWOTSGate example now succeeds (with and without explicit
 * state) with count = 1. Does not prove: script acceptance of the Java-built
 * transaction (Java ships no ScriptVM).
 */
class F0712VerifyWotsInterpreterTest {

    private static final String PROBE = """
        {
          "contractName": "WotsProbe",
          "properties": [{ "name": "ok", "type": "boolean", "readonly": false }],
          "methods": [
            {
              "name": "m",
              "isPublic": true,
              "params": [
                { "name": "msg", "type": "ByteString" },
                { "name": "sig", "type": "ByteString" },
                { "name": "pk", "type": "ByteString" }
              ],
              "body": [
                { "name": "a", "value": { "kind": "load_param", "name": "msg" } },
                { "name": "b", "value": { "kind": "load_param", "name": "sig" } },
                { "name": "c", "value": { "kind": "load_param", "name": "pk" } },
                { "name": "v", "value": { "kind": "call", "func": "verifyWOTS", "args": ["a", "b", "c"] } },
                %s
              ]
            }
          ]
        }
        """;

    private static Map<String, Object> program(String tail) {
        return AnfInterpreter.loadAnf("{\"anf\":" + String.format(PROBE, tail) + "}");
    }

    private static final String TO_STATE =
        "{ \"name\": \"u\", \"value\": { \"kind\": \"update_prop\", \"name\": \"ok\", \"value\": \"v\" } }";
    private static final String ASSERT =
        "{ \"name\": \"x\", \"value\": { \"kind\": \"assert\", \"value\": \"v\" } }";

    private static Map<String, Object> vectors() throws Exception {
        return Json.asObject(Json.parse(Files.readString(Path.of("../runar-py/tests/vectors/wots_ts_signed.json"))));
    }

    private static Map<String, Object> args(String msg, String sig, String pk) {
        Map<String, Object> a = new HashMap<>();
        a.put("msg", msg);
        a.put("sig", sig);
        a.put("pk", pk);
        return a;
    }

    private static Object verdict(String msg, String sig, String pk) {
        Map<String, Object> s = new HashMap<>();
        s.put("ok", Boolean.FALSE);
        return AnfInterpreter.computeNewStateAndDataOutputs(program(TO_STATE), "m", s, args(msg, sig, pk), List.of())
            .newState.get("ok");
    }

    @SuppressWarnings("unchecked")
    @Test
    void tsSignedVectorsGiveTheScriptVerdict() throws Exception {
        Map<String, Object> v = vectors();
        String pk = (String) v.get("pk");
        int checked = 0;
        for (Object o : (List<Object>) v.get("cases")) {
            Map<String, Object> c = (Map<String, Object>) o;
            String name = (String) c.get("name");
            String msg = (String) c.get("msg");
            String sig = (String) c.get("sig");
            boolean expected = (Boolean) c.get("expected");
            if (sig.length() / 2 != 2144) {
                // The script aborts at OP_SIZE <2144> OP_EQUALVERIFY (R-135).
                Exception e = assertThrows(AnfInterpreter.InterpreterException.class, () -> verdict(msg, sig, pk), name);
                assertTrue(e.getMessage().contains("verifyWOTS: signature is " + sig.length() / 2
                    + " bytes, not 2144, the script aborts here"), e.getMessage());
            } else {
                assertEquals(expected, verdict(msg, sig, pk), name);
            }
            checked++;
        }
        assertEquals(7, checked);
    }

    @SuppressWarnings("unchecked")
    @Test
    void wrongAndShortKeys() throws Exception {
        Map<String, Object> v = vectors();
        Map<String, Object> valid = (Map<String, Object>) ((List<Object>) v.get("cases")).get(0);
        String msg = (String) valid.get("msg");
        String sig = (String) valid.get("sig");
        String pk = (String) v.get("pk");
        assertEquals(Boolean.TRUE, verdict(msg, sig, pk));
        // Another 64-byte key: OP_EQUAL answers false.
        assertEquals(Boolean.FALSE, verdict(msg, sig, pk.substring(0, 64) + "00".repeat(32)));
        // Shorter than the 32-byte OP_SPLIT: the script aborts.
        Exception e = assertThrows(AnfInterpreter.InterpreterException.class, () -> verdict(msg, sig, pk.substring(0, 32)));
        assertTrue(e.getMessage().contains("shorter than the 32-byte pubSeed split, the script aborts here"), e.getMessage());
    }

    @SuppressWarnings("unchecked")
    @Test
    void strictAssertFailsOnForgery() throws Exception {
        Map<String, Object> v = vectors();
        List<Object> cases = (List<Object>) v.get("cases");
        Map<String, Object> valid = (Map<String, Object>) cases.get(0);
        Map<String, Object> flipped = (Map<String, Object>) cases.get(2);
        String pk = (String) v.get("pk");
        Map<String, Object> s = new HashMap<>();
        s.put("ok", Boolean.FALSE);
        assertDoesNotThrow(() -> AnfInterpreter.executeStrict(program(ASSERT), "m", s,
            args((String) valid.get("msg"), (String) valid.get("sig"), pk), List.of()));
        assertThrows(AnfInterpreter.AssertionFailureException.class, () -> AnfInterpreter.executeStrict(program(ASSERT), "m", s,
            args((String) flipped.get("msg"), (String) flipped.get("sig"), pk), List.of()));
    }

    // --- End to end: RunarContract.call on the StatefulWOTSGate example. ---

    private static final LocalSigner SIGNER = new LocalSigner("11".repeat(32));

    private static RunarArtifact compileGate() throws Exception {
        Path dir = Files.createTempDirectory("f0712-wots-java");
        Path src = dir.resolve("StatefulWOTSGate.runar.ts");
        Path out = dir.resolve("artifact.json");
        try {
            Files.writeString(src, Files.readString(
                Path.of("../../examples/ts/stateful-wots-gate/StatefulWOTSGate.runar.ts")));
            ByteArrayOutputStream stderr = new ByteArrayOutputStream();
            int exit = new Cli(
                new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8),
                new PrintStream(stderr, true, StandardCharsets.UTF_8)
            ).run(new String[] {"--source", src.toString(), "--emit-artifact", out.toString()});
            assertEquals(0, exit, stderr.toString(StandardCharsets.UTF_8));
            return RunarArtifact.fromJson(Files.readString(out));
        } finally {
            Files.deleteIfExists(out);
            Files.deleteIfExists(src);
            Files.deleteIfExists(dir);
        }
    }

    @SuppressWarnings("unchecked")
    private static List<Object> gateArgs() throws Exception {
        Map<String, Object> v = vectors();
        Map<String, Object> valid = (Map<String, Object>) ((List<Object>) v.get("cases")).get(0);
        return List.of(valid.get("msg"), valid.get("sig"), v.get("pk"));
    }

    private static RunarContract deployGate(MockProvider provider) throws Exception {
        provider.addUtxo(SIGNER.address(),
            new UTXO("aa".repeat(32), 0, 5_000_000L, ScriptUtils.buildP2PKHScript(SIGNER.address())));
        RunarContract contract = new RunarContract(compileGate(), List.of(BigInteger.ZERO));
        contract.deploy(provider, SIGNER, 50_000L, SIGNER.address());
        return contract;
    }

    @Test
    void statefulWotsCallSucceeds() throws Exception {
        MockProvider provider = new MockProvider();
        RunarContract contract = deployGate(provider);
        contract.call("advance", gateArgs(), null, provider, SIGNER);
        assertEquals(BigInteger.ONE, contract.state("count"));
    }

    @Test
    void statefulWotsCallWithExplicitStateSucceeds() throws Exception {
        MockProvider provider = new MockProvider();
        RunarContract contract = deployGate(provider);
        contract.call("advance", gateArgs(), Map.of("count", BigInteger.ONE), provider, SIGNER);
        assertEquals(BigInteger.ONE, contract.state("count"));
    }
}
