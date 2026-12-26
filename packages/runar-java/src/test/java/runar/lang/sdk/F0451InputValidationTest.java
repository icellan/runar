package runar.lang.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.SimpleJavaFileObject;
import javax.tools.ToolProvider;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import runar.lang.sdk.codegen.TypedContractGenerator;
import runar.lang.sdk.ordinals.TokenWallet;

/**
 * F-0451, Java side: artifact names in generated source, token discovery
 * without constructor slots, and a null argument (encoded as the text "null").
 */
class F0451InputValidationTest {

    private static String json(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n");
    }

    private static RunarArtifact artifact(String... n) {
        for (int i = 0; i < n.length; i++) n[i] = json(n[i]);
        return RunarArtifact.fromJson("""
            {"version": "runar-v0.1.0", "contractName": "%s",
             "abi": {"constructor": {"params": [{"name": "%s", "type": "bigint"}]},
                     "methods": [{"name": "%s", "params": [{"name": "%s", "type": "bigint"}], "isPublic": true}]},
             "script": "51",
             "stateFields": [{"name": "%s", "type": "bigint", "index": 0}]}
            """.formatted((Object[]) n));
    }

    @Test
    void theGeneratorRefusesANameThatIsNotAnIdentifier() {
        assertTrue(TypedContractGenerator.generate(artifact("Vault", "owner", "spend", "_x1", "count"))
            .contains("class VaultContract"));
        for (String bad : List.of("X {}\nclass Evil {}\nclass Y", "a\"); evil(\"", "a b", "", "a\n", "1a")) {
            for (int i = 0; i < 5; i++) {
                String[] names = {"Vault", "owner", "spend", "amount", "count"};
                names[i] = bad;
                RunarArtifact a = artifact(names);
                IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> TypedContractGenerator.generate(a), bad + " at " + i);
                assertTrue(e.getMessage().contains("not an identifier"), e.getMessage());
            }
        }
    }

    /** {@code $} is an identifier character in Rúnar (spec/grammar.md) and in Java. */
    @Test
    void theGeneratorWritesAWrapperThatCompilesForNamesWithADollar(@TempDir Path out) {
        String source = TypedContractGenerator.generate(artifact("$Vault", "$owner", "$spend", "a$", "$count"), "gen");
        JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
        JavaFileObject file = new SimpleJavaFileObject(
            URI.create("string:///gen/$VaultContract.java"), JavaFileObject.Kind.SOURCE) {
            @Override
            public CharSequence getCharContent(boolean ignoreEncodingErrors) {
                return source;
            }
        };
        assertTrue(javac.getTask(null, null, null, List.of("-proc:none", "-d", out.toString(),
            "-cp", System.getProperty("java.class.path")), null, List.of(file)).call(), source);
        assertTrue(Files.exists(out.resolve("gen/$VaultContract.class")));
    }

    private static int discover(String slots, String script, String code) {
        RunarArtifact a = RunarArtifact.fromJson("""
            {"version": "runar-v0.1.0", "contractName": "Token",
             "abi": {"constructor": {"params": []}, "methods": []},
             "script": "%s", %s,
             "stateFields": [{"name": "balance", "type": "bigint", "index": 0}]}
            """.formatted(script, slots));
        MockProvider provider = new MockProvider();
        MockSigner signer = new MockSigner();
        provider.addUtxo(signer.address(), new UTXO("aa".repeat(32), 0, 1000L, code + "6a0100"));
        return new TokenWallet(a, provider, signer).getUtxos().size();
    }

    @Test
    void theTokenWalletFindsAnInstanceWithoutConstructorSlots() {
        // codeSepIndex 1 is baked as OP_1 over the OP_0 placeholder.
        String sep = "\"codeSepIndexSlots\": [{\"byteOffset\": 2, \"codeSepIndex\": 1}]";
        assertEquals(1, discover(sep, "76a900ac", "76a951ac"));
        assertEquals(0, discover(sep, "76a900ac", "76a951ad"));
        // The deployed code part is 8 bytes long.
        String len = "\"codePartLenSlots\": [{\"byteOffset\": 3}]";
        assertEquals(1, discover(len, "76a90400000000ac", "76a90408000000ac"));
        assertEquals(0, discover(len, "76a90400000000ac", "76a90408000000ad"));
    }

    @Test
    void aNullArgHasNoEncoding() {
        assertThrows(IllegalArgumentException.class, () -> ContractScript.encodeConstructorArg(null, "Sha256"));
    }
}
