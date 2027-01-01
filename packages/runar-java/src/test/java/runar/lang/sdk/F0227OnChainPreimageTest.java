package runar.lang.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

/**
 * F-0227: {@code executeOnChainAuthoritative} over compiled stateful methods,
 * from the cross-SDK vectors in {@code conformance/sdk-preimage} (made and
 * validated with {@code @bsv/sdk} {@code Spend} by the TypeScript suite).
 *
 * <p>Proves: the preimage of a real terminal spend is accepted, with the state
 * unchanged; one that hashes to the given sighash but carries another state,
 * sighash type, field or script is refused, and so is any preimage without the
 * artifact; a method with a continuation is refused.
 */
class F0227OnChainPreimageTest {

    private static Object revive(Object v) {
        if (v instanceof String s && s.matches("-?\\d+n")) return new BigInteger(s.substring(0, s.length() - 1));
        if (v instanceof List<?> l) {
            List<Object> out = new ArrayList<>();
            for (Object o : l) out.add(revive(o));
            return out;
        }
        if (v instanceof Map<?, ?> m) {
            Map<String, Object> out = new LinkedHashMap<>();
            m.forEach((k, x) -> out.put((String) k, revive(x)));
            return out;
        }
        return v;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object v) {
        return (Map<String, Object>) v;
    }

    @TestFactory
    @SuppressWarnings("unchecked")
    List<DynamicTest> vectors() throws Exception {
        Map<String, Object> vectors = Json.asObject(Json.parse(
            Files.readString(Path.of("../../conformance/sdk-preimage/vectors.json"))));
        List<DynamicTest> tests = new ArrayList<>();
        tests.addAll(replay(vectors));
        tests.addAll(replay(map(vectors.get("stateless"))));
        tests.addAll(replay(map(vectors.get("asm"))));
        return tests;
    }

    @SuppressWarnings("unchecked")
    private static List<DynamicTest> replay(Map<String, Object> doc) {
        Map<String, Object> anf = map(doc.get("anf"));
        List<Object> ctorArgs = (List<Object>) revive(doc.get("constructorArgs"));
        List<DynamicTest> tests = new ArrayList<>();
        for (Object o : (List<Object>) doc.get("cases")) {
            Map<String, Object> c = map(o);
            String method = (String) c.get("method");
            String refused = (String) c.get("refused");
            Map<String, Object> artifactJson = new LinkedHashMap<>(map(doc.get("artifact")));
            if (c.containsKey("scriptCodeParams")) artifactJson.put("scriptCodeParams", c.get("scriptCodeParams"));
            RunarArtifact artifact = RunarArtifact.fromJson(JsonWriter.write(artifactJson));
            tests.add(DynamicTest.dynamicTest(method + ": " + c.get("name") + " -> " + refused, () -> {
                Map<String, Object> state = map(revive(c.get("state")));
                Map<String, Object> args = map(revive(c.get("args")));
                AnfInterpreter.OnChainCryptoContext ctx =
                    AnfInterpreter.OnChainCryptoContext.fromHex((String) c.get("sighash")).withArtifact(artifact);
                if (refused == null) {
                    assertEquals(state, AnfInterpreter.executeOnChainAuthoritative(
                        anf, method, state, args, ctorArgs, ctx).newState);
                    for (String name : List.of("txPreimage", "preimage")) {
                        args.computeIfPresent(name, (k, v) -> HexFormat.of().parseHex((String) v));
                    }
                    assertEquals(state, AnfInterpreter.executeOnChainAuthoritative(
                        anf, method, state, args, ctorArgs, ctx).newState);
                    RuntimeException e = assertThrows(AnfInterpreter.OnChainUnverifiableException.class, () ->
                        AnfInterpreter.executeOnChainAuthoritative(
                            anf, method, state, args, ctorArgs, ctx.withArtifact(null)));
                    assertTrue(e.getMessage().contains("the artifact is needed"), e.toString());
                    return;
                }
                RuntimeException e = assertThrows(RuntimeException.class, () ->
                    AnfInterpreter.executeOnChainAuthoritative(anf, method, state, args, ctorArgs, ctx));
                String want = switch (refused) {
                    case "assert" -> "assert failed";
                    case "abort" -> "abort";
                    case "state" -> "does not carry the state";
                    case "continuation" -> "cannot be rebuilt off-chain";
                    case "script" -> "is not the script of this contract";
                    case "build" -> "script cannot be built";
                    case "argument" -> "is not a SigHashPreimage argument of the method";
                    case "recompile" -> "compile the contract again with a current compiler";
                    case "digest" -> "covers another digest than the supplied sighash";
                    case "version" -> "needs a transaction with nVersion greater than 1";
                    case "asm" -> "asm() span of the method cannot be checked off-chain";
                    default -> throw new IllegalStateException("unknown verdict " + refused);
                };
                assertTrue(e.getMessage().contains(want), e.toString());
                assertEquals(!"abort".equals(refused), e instanceof AnfInterpreter.AssertionFailureException);
            }));
        }
        assertFalse(tests.isEmpty());
        return tests;
    }
}
