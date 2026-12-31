package runar.lang.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import runar.compiler.Cli;
import runar.lang.sdk.RunarArtifact.StateField;

/**
 * F-0182 (CL-BUG-125): a mutable state field's deploy-time value must come
 * from the constructor argument the compiler declares in
 * {@code stateFields[].ctorParamIndex}.
 *
 * <p>{@code stateFields[].index} is the declaration position among ALL
 * properties (initialized ones included), so it is not a constructor-argument
 * position once an initialized property precedes the field. Before the fix
 * this SDK read {@code constructorArgs[index]}: {@code readonly fee = 10n;
 * count; readonly limit} deployed with (1, 99) put count = 99 on chain, and
 * the Own contract below put the BACKUP key in the {@code owner} state slot.
 *
 * <p>What this proves: the Java compiler ({@code Cli}, composite-built into
 * this project) declares index / ctorParamIndex for the six shapes as the TS
 * and Go tiers do; {@link RunarContract}'s constructor seeds state, and so
 * the deployed locking script's state section, from ctorParamIndex (renamed,
 * crossed, initializer-overridden and FixedArray-preceded fields included);
 * an artifact whose field carries neither initialValue nor a valid
 * ctorParamIndex, or both, or a FixedArray field with no initialValue, is
 * refused; a non-integer ctorParamIndex is refused at load; and
 * {@code fromUtxo} still restores a legacy (no ctorParamIndex) artifact.
 *
 * <p>What it does not prove: that the owner key can spend and the backup key
 * cannot (Java has no script interpreter; the Go test executes that), the
 * other six SDKs, or a real node.
 */
class F0182StateCtorParamIndexTest {

    private static final String HEADER =
        "import { StatefulSmartContract, assert, checkSig, PubKey, Sig, FixedArray } from 'runar-lang';\n";

    private static final Map<String, String> SOURCES = Map.of(
        "Idx", """
            export class Idx extends StatefulSmartContract {
              readonly fee: bigint = 10n;
              count: bigint;
              readonly limit: bigint;
              constructor(count: bigint, limit: bigint) { super(count, limit); this.count = count; this.limit = limit; }
              public inc() { this.count = this.count + 1n; assert(this.count <= this.limit); }
            }
            """,
        "Own", """
            export class Own extends StatefulSmartContract {
              readonly tag: bigint = 7n;
              owner: PubKey;
              readonly backup: PubKey;
              n: bigint = 0n;
              constructor(owner: PubKey, backup: PubKey) { super(owner, backup); this.owner = owner; this.backup = backup; }
              public take(sig: Sig) { assert(checkSig(sig, this.owner)); this.n = this.n + 1n; }
            }
            """,
        "Ren", """
            export class Ren extends StatefulSmartContract {
              readonly fee: bigint = 10n;
              count: bigint;
              readonly limit: bigint;
              constructor(c: bigint, l: bigint) { super(c, l); this.count = c; this.limit = l; }
              public inc() { this.count = this.count + 1n; assert(this.count <= this.limit); }
            }
            """,
        "Crs", """
            export class Crs extends StatefulSmartContract {
              readonly limit: bigint;
              count: bigint;
              constructor(count: bigint, x: bigint) { super(count, x); this.limit = count; this.count = x; }
              public inc() { this.count = this.count + 1n; assert(this.count <= this.limit); }
            }
            """,
        "Dflt", """
            export class Dflt extends StatefulSmartContract {
              readonly fee: bigint = 10n;
              count: bigint = 5n;
              readonly limit: bigint;
              constructor(count: bigint, limit: bigint) { super(count, limit); this.count = count; this.limit = limit; }
              public inc() { this.count = this.count + 1n; assert(this.count <= this.limit); }
            }
            """,
        "Arr", """
            export class Arr extends StatefulSmartContract {
              slots: FixedArray<bigint, 2> = [0n, 0n];
              count: bigint;
              readonly limit: bigint;
              constructor(count: bigint, limit: bigint) { super(count, limit); this.count = count; this.limit = limit; }
              public inc() { this.count = this.count + 1n; this.slots[0] = this.count; assert(this.count <= this.limit); }
            }
            """);

    /** The hidden `_spentOutpointHash` state field, last, as deployed. */
    private static final String ZERO_32 = "00".repeat(32);
    private static final String COUNT_ONE_TAIL = "6a0100000000000000" + ZERO_32;
    private static final String KEY_A = "02" + "11".repeat(32);
    private static final String KEY_B = "03" + "22".repeat(32);
    private static final List<Object> ARGS_1_99 = List.of(1L, 99L);

    private static final Map<String, String> JSON_CACHE = new HashMap<>();

    /** Compiles a source with the Java compiler's CLI and returns the artifact JSON. */
    private static synchronized String artifactJson(String name) throws Exception {
        String cached = JSON_CACHE.get(name);
        if (cached != null) return cached;
        Path dir = Files.createTempDirectory("f0182-java");
        Path src = dir.resolve(name + ".runar.ts");
        Path out = dir.resolve("artifact.json");
        try {
            Files.writeString(src, HEADER + SOURCES.get(name));
            ByteArrayOutputStream stdout = new ByteArrayOutputStream();
            ByteArrayOutputStream stderr = new ByteArrayOutputStream();
            int exit = new Cli(
                new PrintStream(stdout, true, StandardCharsets.UTF_8),
                new PrintStream(stderr, true, StandardCharsets.UTF_8)
            ).run(new String[] {"--source", src.toString(), "--emit-artifact", out.toString()});
            assertEquals(0, exit, stderr.toString(StandardCharsets.UTF_8));
            String json = Files.readString(out);
            JSON_CACHE.put(name, json);
            return json;
        } finally {
            Files.deleteIfExists(out);
            Files.deleteIfExists(src);
            Files.deleteIfExists(dir);
        }
    }

    private static RunarArtifact artifact(String name) throws Exception {
        return RunarArtifact.fromJson(artifactJson(name));
    }

    /** The compiled artifact JSON with exactly one occurrence of {@code from} replaced. */
    private static RunarArtifact edited(String name, String from, String to) throws Exception {
        String json = artifactJson(name);
        int at = json.indexOf(from);
        assertTrue(at >= 0, name + " artifact has no '" + from + "'");
        assertEquals(at, json.lastIndexOf(from), name + " artifact has more than one '" + from + "'");
        return RunarArtifact.fromJson(json.replace(from, to));
    }

    @Test
    void compilerDeclaresIndexAndCtorParamIndex() throws Exception {
        // name -> field -> {index, ctorParamIndex (-1 = absent)}
        Map<String, Map<String, int[]>> want = Map.of(
            "Idx", Map.of("count", new int[] {1, 0}, "_spentOutpointHash", new int[] {3, -1}),
            "Own", Map.of("owner", new int[] {1, 0}, "n", new int[] {3, -1}, "_spentOutpointHash", new int[] {4, -1}),
            "Ren", Map.of("count", new int[] {1, 0}, "_spentOutpointHash", new int[] {3, -1}),
            "Crs", Map.of("count", new int[] {1, 1}, "_spentOutpointHash", new int[] {2, -1}),
            "Dflt", Map.of("count", new int[] {1, 0}, "_spentOutpointHash", new int[] {3, -1}),
            "Arr", Map.of("slots", new int[] {0, -1}, "count", new int[] {2, 0}, "_spentOutpointHash", new int[] {4, -1}));
        for (Map.Entry<String, Map<String, int[]>> e : want.entrySet()) {
            RunarArtifact a = artifact(e.getKey());
            assertEquals(e.getValue().size(), a.stateFields().size(), e.getKey() + " state field count");
            for (StateField f : a.stateFields()) {
                int[] w = e.getValue().get(f.name());
                int got = f.ctorParamIndex() == null ? -1 : f.ctorParamIndex();
                assertEquals(w[0], f.index(), e.getKey() + "." + f.name() + " index");
                assertEquals(w[1], got, e.getKey() + "." + f.name() + " ctorParamIndex");
            }
        }
    }

    @Test
    void seedsStateAndLockingScriptFromCtorParamIndex() throws Exception {
        record Case(String name, List<Object> args, String tail) {}
        List<Case> cases = List.of(
            new Case("Idx", ARGS_1_99, COUNT_ONE_TAIL),
            new Case("Ren", ARGS_1_99, COUNT_ONE_TAIL),
            // Crossed: parameter "count" seeds limit, parameter "x" seeds count.
            new Case("Crs", List.of(99L, 1L), COUNT_ONE_TAIL),
            new Case("Dflt", ARGS_1_99, COUNT_ONE_TAIL),
            // State order: slots[0], slots[1], count.
            new Case("Arr", ARGS_1_99, "6a" + "00".repeat(16) + "0100000000000000" + ZERO_32),
            // PubKey state is serialized raw; n = 0 follows it.
            new Case("Own", List.of(KEY_A, KEY_B), "6a" + KEY_A + "0000000000000000" + ZERO_32));
        for (Case c : cases) {
            String ls = new RunarContract(artifact(c.name()), c.args()).lockingScript();
            assertTrue(ls.endsWith(c.tail()),
                c.name() + ": locking script tail ..." + ls.substring(Math.max(0, ls.length() - c.tail().length()))
                    + ", want suffix " + c.tail());
        }
        RunarContract own = new RunarContract(artifact("Own"), List.of(KEY_A, KEY_B));
        assertEquals(KEY_A, own.state().get("owner"), "owner slot must hold the owner key, not the backup key");
    }

    private static void assertRefused(String want, org.junit.jupiter.api.function.Executable fn) {
        InvalidConstructorArgException ex = assertThrows(InvalidConstructorArgException.class, fn);
        assertTrue(ex.getMessage().contains(want), "message '" + ex.getMessage() + "' lacks '" + want + "'");
    }

    @Test
    void refusesUndeclaredOrMalformedSeed() throws Exception {
        RunarArtifact legacy = edited("Idx", ", \"ctorParamIndex\": 0", "");
        assertNull(legacy.stateFields().get(0).ctorParamIndex());
        assertRefused("RunarContract: state field 'count' of Idx has neither initialValue nor ctorParamIndex",
            () -> new RunarContract(legacy, ARGS_1_99));

        RunarArtifact neg = edited("Idx", "\"ctorParamIndex\": 0", "\"ctorParamIndex\": -1");
        assertRefused("has ctorParamIndex -1, which is not a constructor argument position (0..1)",
            () -> new RunarContract(neg, ARGS_1_99));
        RunarArtifact past = edited("Idx", "\"ctorParamIndex\": 0", "\"ctorParamIndex\": 2");
        assertRefused("has ctorParamIndex 2, which is not a constructor argument position (0..1)",
            () -> new RunarContract(past, ARGS_1_99));

        RunarArtifact both = edited("Idx", "\"ctorParamIndex\": 0", "\"ctorParamIndex\": 0, \"initialValue\": 0");
        assertRefused("state field 'count' of Idx carries both initialValue and ctorParamIndex",
            () -> new RunarContract(both, ARGS_1_99));

        String arrJson = artifactJson("Arr");
        String arrBothJson = arrJson.replaceFirst("\"index\": 0, \"initialValue\": \\[",
            "\"index\": 0, \"ctorParamIndex\": 0, \"initialValue\": [");
        assertTrue(!arrBothJson.equals(arrJson), "Arr slots field not found");
        RunarArtifact arrBoth = RunarArtifact.fromJson(arrBothJson);
        assertRefused("state field 'slots' of Arr carries both initialValue and ctorParamIndex",
            () -> new RunarContract(arrBoth, ARGS_1_99));

        int at = arrJson.indexOf(", \"initialValue\": [");
        assertTrue(at >= 0, "Arr slots initialValue not found");
        int end = arrJson.indexOf(']', at);
        RunarArtifact arr = RunarArtifact.fromJson(arrJson.substring(0, at) + arrJson.substring(end + 1));
        assertNull(arr.stateFields().get(0).initialValue());
        assertRefused("FixedArray state field 'slots' of Arr has no array initialValue",
            () -> new RunarContract(arr, ARGS_1_99));
    }

    @Test
    void refusesNonIntegerCtorParamIndexAtLoad() throws Exception {
        for (String bad : List.of("1.5", "1.0", "\"0\"", "true", "null")) {
            IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
                () -> edited("Idx", "\"ctorParamIndex\": 0", "\"ctorParamIndex\": " + bad),
                "ctorParamIndex " + bad + " loaded");
            assertTrue(ex.getMessage().contains("ctorParamIndex"), ex.getMessage());
        }
    }

    @Test
    void fromUtxoRestoresLegacyArtifact() throws Exception {
        String deployed = new RunarContract(artifact("Idx"), ARGS_1_99).lockingScript();
        RunarArtifact legacy = edited("Idx", ", \"ctorParamIndex\": 0", "");
        RunarContract c = RunarContract.fromUtxo(legacy, new UTXO("00".repeat(32), 0, 1000L, deployed));
        Object count = c.state().get("count");
        assertNotEquals(null, count);
        assertEquals(1L, ((Number) count).longValue());
    }
}
