package runar.lang.sdk;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Testing-gap remediation Phase A5 (Java tier): machine-checked gate on the
 * always-ack {@link MockProvider} escape hatches
 * ({@code MockProvider.alwaysAck}, {@code disableBroadcastValidation},
 * {@code enableBroadcastValidation(false)}).
 *
 * <p>A test file may only use one of those escape hatches if it has a matching
 * entry in {@code always_ack_allowlist.json}. Enforced in BOTH directions: it
 * fails on unlisted always-ack usage (someone quietly re-disabling the
 * fund-safety net) AND on stale entries (a file that no longer needs
 * always-ack, or that was deleted) — so the list can only shrink.
 *
 * <p>Mirrors {@code packages/runar-sdk/src/__tests__/always-ack-allowlist.test.ts},
 * {@code packages/runar-go/always_ack_allowlist_test.go},
 * {@code packages/runar-rs/tests/always_ack_allowlist.rs},
 * {@code packages/runar-py/tests/test_always_ack_allowlist.py},
 * {@code packages/runar-rb/spec/sdk/always_ack_allowlist_spec.rb} and
 * {@code packages/runar-zig/src/sdk_always_ack_allowlist_test.zig}.
 *
 * <p>Known gaps (F-0082). Helper tracking covers ONLY named methods called by
 * name, in the same file or in a file whose class name this file mentions.
 * These are NOT tracked, so a file that opts out through them is not flagged:
 * <ul>
 *   <li>fields: a JUnit base class whose {@code @BeforeEach} assigns an
 *       always-ack provider to a field that a subclass ({@code extends}) then
 *       uses; static provider fields ({@code AckConsts.P}) and
 *       {@code Supplier} fields ({@code AckLam.MK.get()});</li>
 *   <li>a helper inherited through an intermediate class that declares no
 *       methods of its own;</li>
 *   <li>reflection over every boolean field without naming one, reflection
 *       with a computed field name, and anonymous subclasses or hand-rolled
 *       providers that override {@code broadcast}.</li>
 *   <li>Unicode escapes (backslash, {@code u}, four hex digits) are not
 *       decoded: one spelling a newline inside a {@code //} comment ends the
 *       comment for the compiler, so the code after it on that line is not
 *       scanned, and one spelling a letter inside a hatch name (e.g. the
 *       {@code V} of {@code enableBroadcastValidation}) hides the name. (The
 *       escapes are not written out here because javac would decode them in
 *       this comment too.)</li>
 * </ul>
 * The lexer is hand-written. A string that meets a newline, or a text block
 * or block comment still open at the end of the file, means it lost sync, and
 * the file is flagged (fail closed).
 */
class AlwaysAckAllowlistTest {

    private static final String SELF = "src/test/java/runar/lang/sdk/AlwaysAckAllowlistTest.java";
    private static final Set<String> VALID_CATEGORIES =
        Set.of("structure-only", "negative-api", "fixture-shape", "pending-a3");

    /** Call-site patterns only — the DEFINITIONS live in {@code src/main}. */
    private static final Pattern ALWAYS_ACK = Pattern.compile(
        "MockProvider\\.alwaysAck\\(|\\.disableBroadcastValidation\\(\\)"
        + "|\\.enableBroadcastValidation\\(\\s*false\\s*\\)");

    /**
     * The package root, whether the suite runs from {@code packages/runar-java}
     * (Gradle's default) or from the repo root.
     */
    private static Path packageRoot() {
        Path here = Path.of("").toAbsolutePath();
        if (Files.exists(here.resolve("always_ack_allowlist.json"))) return here;
        Path nested = here.resolve("packages/runar-java");
        if (Files.exists(nested.resolve("always_ack_allowlist.json"))) return nested;
        throw new IllegalStateException("cannot locate always_ack_allowlist.json from " + here);
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> allowlist() throws IOException {
        Path p = packageRoot().resolve("always_ack_allowlist.json");
        Map<String, Object> root = (Map<String, Object>) Json.parse(Files.readString(p));
        return (List<Map<String, Object>>) root.get("entries");
    }

    private static Set<String> filesUsingAlwaysAck() throws IOException {
        return filesUsingAlwaysAck(packageRoot());
    }

    // F-0082: the regex alone missed whitespace, method references, static
    // imports, reflection by field name, src/main, non-literal arguments to
    // enableBroadcastValidation, and helpers defined in one file and called
    // from another. The token checks below catch those; ALWAYS_ACK stays so
    // the scan is a superset of what it was.
    private static final String PROVIDER = "src/main/java/runar/lang/sdk/MockProvider.java";
    private static final Set<String> HATCH_IDENTS =
        Set.of("alwaysAck", "disableBroadcastValidation", "validateBroadcasts");
    private static final String ENABLE = "enableBroadcastValidation";
    private static final Set<String> NOT_METHODS =
        Set.of("if", "for", "while", "switch", "catch", "synchronized", "return", "new", "try");

    /** MAX_ALLOWLIST_ENTRIES ratchet, as in the TS tier: lower it when an
     * entry is removed, never raise it to admit a new one. */
    private static final int MAX_ALLOWLIST_ENTRIES = 1;

    /** A token: kind 'i' identifier, 's' string literal, 'p' punctuation,
     * 'x' lexer desync (a string, text block or comment the lexer could not
     * close: the file is treated as opting out, fail closed). */
    private record Tok(char kind, String text) {
        boolean is(char k, String t) { return kind == k && text.equals(t); }
    }

    /** Identifiers, string literals and punctuation, with comments dropped. */
    private static List<Tok> lex(String src) {
        List<Tok> out = new ArrayList<>();
        int i = 0;
        int n = src.length();
        while (i < n) {
            char c = src.charAt(i);
            if (c == '/' && i + 1 < n && src.charAt(i + 1) == '/') {
                while (i < n && src.charAt(i) != '\n') i++;
            } else if (c == '/' && i + 1 < n && src.charAt(i + 1) == '*') {
                int close = src.indexOf("*/", i + 2);
                if (close < 0) out.add(new Tok('x', ""));
                i = close < 0 ? n : close + 2;
            } else if (src.startsWith("\"\"\"", i)) {
                // text block: up to the next unescaped triple quote
                StringBuilder sb = new StringBuilder();
                i += 3;
                while (i < n && !src.startsWith("\"\"\"", i)) {
                    if (src.charAt(i) == '\\' && i + 1 < n) sb.append(src.charAt(i++));
                    sb.append(src.charAt(i++));
                }
                out.add(i < n ? new Tok('s', sb.toString()) : new Tok('x', ""));
                i += 3;
            } else if (c == '"' || c == '\'') {
                StringBuilder sb = new StringBuilder();
                i++;
                while (i < n && src.charAt(i) != c && src.charAt(i) != '\n') {
                    if (src.charAt(i) == '\\' && i + 1 < n) sb.append(src.charAt(i++));
                    sb.append(src.charAt(i++));
                }
                out.add(i < n && src.charAt(i) == c ? new Tok('s', sb.toString()) : new Tok('x', ""));
                i++;
            } else if (Character.isJavaIdentifierStart(c)) {
                int start = i;
                while (i < n && Character.isJavaIdentifierPart(src.charAt(i))) i++;
                out.add(new Tok('i', src.substring(start, i)));
            } else {
                if (!Character.isWhitespace(c)) out.add(new Tok('p', String.valueOf(c)));
                i++;
            }
        }
        return out;
    }

    private static boolean at(List<Tok> toks, int i, char kind, String text) {
        return i >= 0 && i < toks.size() && toks.get(i).is(kind, text);
    }

    /** True when tokens [lo, hi) opt out of broadcast validation by themselves. */
    private static boolean directHit(List<Tok> toks, int lo, int hi) {
        for (int i = lo; i < hi; i++) {
            Tok t = toks.get(i);
            if (t.kind() == 'x') return true;
            if ((t.kind() == 'i' || t.kind() == 's') && HATCH_IDENTS.contains(t.text())) return true;
            if (t.kind() == 's' && t.text().equals(ENABLE)) return true;
            if (t.is('i', ENABLE) && !(at(toks, i + 1, 'p', "(") && at(toks, i + 2, 'i', "true")
                    && at(toks, i + 3, 'p', ")"))) return true;
        }
        return false;
    }

    /** Method spans: {@code name ( ... ) [throws ...] { body }} -> [lo, hi). */
    private static Map<String, int[]> methods(List<Tok> toks) {
        Map<String, int[]> out = new LinkedHashMap<>();
        for (int i = 0; i + 1 < toks.size(); i++) {
            Tok name = toks.get(i);
            if (name.kind() != 'i' || NOT_METHODS.contains(name.text()) || !at(toks, i + 1, 'p', "(")) continue;
            if (at(toks, i - 1, 'p', ".") || at(toks, i - 1, 'i', "new")) continue;
            int depth = 0;
            int j = i + 1;
            for (; j < toks.size(); j++) {
                if (at(toks, j, 'p', "(")) depth++;
                else if (at(toks, j, 'p', ")") && --depth == 0) break;
            }
            j++;
            while (j < toks.size() && (toks.get(j).kind() == 'i' || at(toks, j, 'p', ",")
                    || at(toks, j, 'p', "."))) j++;
            if (!at(toks, j, 'p', "{")) continue;
            int open = j;
            depth = 0;
            for (; j < toks.size(); j++) {
                if (at(toks, j, 'p', "{")) depth++;
                else if (at(toks, j, 'p', "}") && --depth == 0) break;
            }
            out.putIfAbsent(name.text(), new int[] {open, Math.min(j + 1, toks.size())});
        }
        return out;
    }

    private static boolean mentions(List<Tok> toks, int lo, int hi, Set<String> names) {
        for (int i = lo; i < hi; i++) {
            if (toks.get(i).kind() == 'i' && names.contains(toks.get(i).text())) return true;
        }
        return false;
    }

    private static Set<String> filesUsingAlwaysAck(Path root) throws IOException {
        Set<String> found = new LinkedHashSet<>();
        Map<String, List<Tok>> toks = new LinkedHashMap<>();
        Path srcDir = root.resolve("src");
        try (Stream<Path> walk = Files.walk(srcDir)) {
            for (Path p : walk.filter(Files::isRegularFile)
                              .filter(f -> f.toString().endsWith(".java")).sorted().toList()) {
                String rel = root.relativize(p).toString().replace('\\', '/');
                if (rel.equals(SELF) || rel.equals(PROVIDER)) continue;
                String body = Files.readString(p);
                if (ALWAYS_ACK.matcher(body).find()) found.add(rel);
                List<Tok> t = lex(body);
                if (directHit(t, 0, t.size())) found.add(rel);
                toks.put(rel, t);
            }
        }

        // Always-ack helper methods per file, closed over calls into another
        // such helper: in the same file, or in a class this file names.
        Map<String, Map<String, int[]>> methods = new LinkedHashMap<>();
        Map<String, Set<String>> ack = new LinkedHashMap<>();
        for (Map.Entry<String, List<Tok>> e : toks.entrySet()) {
            Map<String, int[]> m = methods(e.getValue());
            methods.put(e.getKey(), m);
            Set<String> a = new LinkedHashSet<>();
            m.forEach((name, span) -> { if (directHit(e.getValue(), span[0], span[1])) a.add(name); });
            ack.put(e.getKey(), a);
        }
        boolean changed = true;
        while (changed) {
            changed = false;
            for (Map.Entry<String, List<Tok>> e : toks.entrySet()) {
                String rel = e.getKey();
                List<Tok> t = e.getValue();
                Set<String> visible = new LinkedHashSet<>(ack.get(rel));
                for (Map.Entry<String, Set<String>> other : ack.entrySet()) {
                    String cls = other.getKey().replaceAll(".*/", "").replaceAll("\\.java$", "");
                    if (mentions(t, 0, t.size(), Set.of(cls))) visible.addAll(other.getValue());
                }
                for (Map.Entry<String, int[]> m : methods.get(rel).entrySet()) {
                    if (!ack.get(rel).contains(m.getKey())
                            && mentions(t, m.getValue()[0], m.getValue()[1], visible)) {
                        ack.get(rel).add(m.getKey());
                        changed = true;
                    }
                }
                if (!found.contains(rel) && !visible.isEmpty()) {
                    // a declaration of the same name is not a call
                    Set<String> calls = new LinkedHashSet<>(visible);
                    if (mentionsCall(t, calls)) {
                        found.add(rel);
                        changed = true;
                    }
                }
            }
        }
        return found;
    }

    private static boolean mentionsCall(List<Tok> toks, Set<String> names) {
        for (int i = 0; i < toks.size(); i++) {
            Tok t = toks.get(i);
            if (t.kind() == 'i' && names.contains(t.text())
                    && (at(toks, i + 1, 'p', "(") || at(toks, i - 1, 'p', ":"))
                    && !(i >= 1 && toks.get(i - 1).kind() == 'i' && !at(toks, i - 1, 'i', "return")
                         && !at(toks, i - 1, 'i', "new"))) return true;
        }
        return false;
    }

    @Test
    void everyEntryIsWellFormedAndNamesAnExistingFile() throws Exception {
        Path root = packageRoot();
        for (Map<String, Object> e : allowlist()) {
            String file = (String) e.get("file");
            String reason = (String) e.get("reason");
            String category = (String) e.get("category");
            assertTrue(file != null && !file.isBlank(), "allowlist entry with an empty file");
            assertTrue(reason != null && !reason.isBlank(),
                "allowlist entry " + file + " has no reason");
            assertTrue(VALID_CATEGORIES.contains(category),
                "allowlist entry " + file + " has invalid category " + category
                + " (want one of " + VALID_CATEGORIES + ")");
            assertTrue(Files.exists(root.resolve(file)),
                "always_ack_allowlist.json names " + file + ", which does not exist; "
                + "remove the entry");
        }
    }

    @Test
    void allowlistStaysUnderTheRatchetCeiling() throws Exception {
        int n = allowlist().size();
        assertTrue(n <= MAX_ALLOWLIST_ENTRIES,
            "always_ack_allowlist.json grew to " + n + " entries, above the ceiling of "
            + MAX_ALLOWLIST_ENTRIES + ". Lower the ceiling only when removing an entry; never "
            + "raise it to admit a new one.");
    }

    @Test
    void noStaleEntries() throws Exception {
        Set<String> usage = filesUsingAlwaysAck();
        List<String> stale = new ArrayList<>();
        for (Map<String, Object> e : allowlist()) {
            String file = (String) e.get("file");
            if (Files.exists(packageRoot().resolve(file)) && !usage.contains(file)) stale.add(file);
        }
        assertTrue(stale.isEmpty(),
            "always_ack_allowlist.json has entries for files that no longer use "
            + "MockProvider.alwaysAck / disableBroadcastValidation / "
            + "enableBroadcastValidation(false) — remove them (the allowlist must only "
            + "shrink): " + stale);
    }

    @Test
    void noUngovernedAlwaysAckUsage() throws Exception {
        Set<String> listed = new LinkedHashSet<>();
        for (Map<String, Object> e : allowlist()) listed.add((String) e.get("file"));
        List<String> unlisted = new ArrayList<>(filesUsingAlwaysAck());
        unlisted.removeAll(listed);
        assertFalse(!unlisted.isEmpty(),
            "Unlisted always-ack MockProvider usage: " + unlisted
            + ". Add an entry to always_ack_allowlist.json with a file, reason and category "
            + VALID_CATEGORIES + ", or fix the test to run under the default validating "
            + "provider instead.");
    }

    // F-0082: the scan used to be a regex over src/test/java. Each fixture
    // below opts out of broadcast validation without matching it. They are
    // written to a temp dir, never into src/, so they cannot trip the real
    // gate. The fixtures are only scanned, never compiled.
    private static final Map<String, String> BYPASS_FIXTURES = new LinkedHashMap<>();
    private static final Map<String, String> CLEAN_FIXTURES = new LinkedHashMap<>();

    static {
        String t = "src/test/java/x/";
        // whitespace, method references, static imports
        BYPASS_FIXTURES.put(t + "Spaced.java", "class Spaced { void t() { var p = MockProvider . alwaysAck (); } }\n");
        BYPASS_FIXTURES.put(t + "MethodRef.java",
            "class MethodRef { java.util.function.Supplier<MockProvider> s = MockProvider::alwaysAck; }\n");
        BYPASS_FIXTURES.put(t + "StaticImport.java",
            "import static runar.lang.sdk.MockProvider.alwaysAck;\nclass StaticImport { void t() { var p = alwaysAck(); } }\n");
        BYPASS_FIXTURES.put(t + "DisableRef.java",
            "class DisableRef { java.util.function.Consumer<MockProvider> c = MockProvider::disableBroadcastValidation; }\n");
        // enableBroadcastValidation with anything but a literal true
        BYPASS_FIXTURES.put(t + "EnableVar.java",
            "class EnableVar { void t(MockProvider p) { boolean off = false; p.enableBroadcastValidation(off); } }\n");
        // reflection on the private field, by name
        BYPASS_FIXTURES.put(t + "Reflect.java",
            "class Reflect { void t(MockProvider p) throws Exception {\n"
            + "  var f = MockProvider.class.getDeclaredField(\"validateBroadcasts\");\n"
            + "  f.setAccessible(true); f.setBoolean(p, false); } }\n");
        // subclassing: an unqualified call to the inherited method
        BYPASS_FIXTURES.put(t + "Subclass.java",
            "class Subclass extends MockProvider { Subclass() { super(); disableBroadcastValidation(); } }\n");
        // src/main is scanned too, not only src/test
        BYPASS_FIXTURES.put("src/main/java/x/Factory.java",
            "class Factory { static MockProvider make() { return MockProvider.alwaysAck(); } }\n");
        // a helper defined in one file and called from another
        // (CL-GAP-263's setupContractAndDeploy shape) ...
        BYPASS_FIXTURES.put(t + "AckHelper.java",
            "class AckHelper { static final int ANSWER = 42;\n"
            + "  static MockProvider makeProvider() { MockProvider p = new MockProvider(); p.disableBroadcastValidation(); return p; } }\n");
        BYPASS_FIXTURES.put(t + "UsesHelper.java",
            "class UsesHelper { void t() { var p = AckHelper.makeProvider(); } }\n");
        // ... and through a second hop
        BYPASS_FIXTURES.put(t + "Relay.java",
            "class Relay { static MockProvider relay() { return AckHelper.makeProvider(); } }\n");
        BYPASS_FIXTURES.put(t + "UsesRelay.java",
            "class UsesRelay { void t() { var p = Relay.relay(); } }\n");
        // F-0082 r2: lexer desync. A text block holding an odd number of
        // quotes used to leave a string open that swallowed the rest of the
        // file, so a bypass placed AFTER it was never seen.
        BYPASS_FIXTURES.put(t + "TextBlockThenBypass.java",
            "class TextBlockThenBypass { void t(MockProvider p, boolean off) {\n"
            + "  String s = \"\"\"\n    a \" b\n    \"\"\";\n"
            + "  p.enableBroadcastValidation(off); } }\n");
        // ... and a string the lexer cannot close on its line (Java strings
        // never span lines) is a desync: the file is flagged, not passed.
        BYPASS_FIXTURES.put(t + "Unterminated.java",
            "class Unterminated { String s = \"never closed;\n }\n");

        // Negative controls: none of these opt out, so none may be flagged.
        CLEAN_FIXTURES.put(t + "Clean.java",
            "// alwaysAck and disableBroadcastValidation named only in a comment\n"
            + "/* validateBroadcasts in a block comment */\n"
            + "class Clean { void t() { MockProvider p = new MockProvider(); p.enableBroadcastValidation(true); } }\n");
        CLEAN_FIXTURES.put(t + "UsesCleanName.java",
            "class UsesCleanName { int x = AckHelper.ANSWER; }\n");
        CLEAN_FIXTURES.put(t + "CleanTextBlock.java",
            "class CleanTextBlock { char q = '\"'; String s = \"\"\"\n    one \"quoted\" \\\"\"\" word\n    \"\"\";\n"
            + "  void t(MockProvider p) { p.enableBroadcastValidation(true); } }\n");
    }

    @Test
    void scanFlagsEveryBypassShapeAndNoCleanFile(@TempDir Path root) throws Exception {
        Map<String, String> all = new LinkedHashMap<>(BYPASS_FIXTURES);
        all.putAll(CLEAN_FIXTURES);
        for (Map.Entry<String, String> e : all.entrySet()) {
            Path p = root.resolve(e.getKey());
            Files.createDirectories(p.getParent());
            Files.writeString(p, e.getValue());
        }
        Set<String> found = filesUsingAlwaysAck(root);
        List<String> missed = new ArrayList<>(BYPASS_FIXTURES.keySet());
        missed.removeAll(found);
        assertTrue(missed.isEmpty(), "always-ack bypass shapes the gate does not flag: " + missed);
        List<String> falseHits = new ArrayList<>(CLEAN_FIXTURES.keySet());
        falseHits.retainAll(found);
        assertTrue(falseHits.isEmpty(), "clean files the gate wrongly flags: " + falseHits);
    }
}
