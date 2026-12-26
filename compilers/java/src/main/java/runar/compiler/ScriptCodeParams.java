package runar.compiler;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import runar.compiler.ir.anf.AnfBinding;
import runar.compiler.ir.anf.AnfMethod;
import runar.compiler.ir.anf.AnfParam;
import runar.compiler.ir.anf.AnfProgram;
import runar.compiler.ir.anf.ArrayLiteral;
import runar.compiler.ir.anf.BinOp;
import runar.compiler.ir.anf.BytesConst;
import runar.compiler.ir.anf.Call;
import runar.compiler.ir.anf.CheckPreimage;
import runar.compiler.ir.anf.If;
import runar.compiler.ir.anf.LoadConst;
import runar.compiler.ir.anf.LoadParam;
import runar.compiler.ir.anf.Loop;
import runar.compiler.ir.anf.MethodCall;
import runar.compiler.ir.anf.RawScript;
import runar.compiler.ir.anf.UnaryOp;

/**
 * F-0204 / F-0250: the artifact's {@code scriptCodeParams}, computed from the
 * final ANF exactly as the TS reference
 * ({@code packages/runar-ir-schema/src/script-code-params.ts}, which documents
 * the rules) does.
 */
final class ScriptCodeParams {
    /** No OP_CODESEPARATOR ran before the check. */
    private static final int WHOLE = -1;
    /** Checked against more than one part of the script. */
    private static final int UNDECIDED = -2;

    /**
     * Which part of the locking script the Sig or SigHashPreimage param {@code
     * param} of public method {@code method} is checked against: {@code
     * separator} is the position in {@code codeSeparatorIndices} of the last
     * OP_CODESEPARATOR executed before the check, {@link #WHOLE} or {@link
     * #UNDECIDED}. Field order is the wire key order.
     */
    record Entry(String method, String param, int separator) {}

    private final AnfProgram program;
    private final Map<String, AnfMethod> helpers = new HashMap<>();
    private final Map<String, Boolean> scanMemo = new HashMap<>();
    private boolean rawSeparator;
    /** Separators written so far, in script order. */
    private int emitted;
    /** One separator at the start of the script serves every method. */
    private boolean prologue;
    private Map<String, Set<Integer>> sites = new HashMap<>();
    private List<Set<String>> preimages = new ArrayList<>();

    private ScriptCodeParams(AnfProgram program) {
        this.program = program;
        for (AnfMethod m : program.methods()) {
            if (!m.isPublic() && !m.name().equals("constructor")) helpers.put(m.name(), m);
        }
    }

    /** Empty = the artifact leaves the field out. */
    static List<Entry> compute(AnfProgram program, int codeSeparatorCount) {
        if (codeSeparatorCount == 0) return List.of();
        ScriptCodeParams w = new ScriptCodeParams(program);
        for (AnfMethod m : program.methods()) w.hasCheck(m.body());
        if (w.rawSeparator) return List.of();
        boolean stateful = "StatefulSmartContract".equals(program.parentClass());
        List<Entry> entries = w.run();
        if (w.emitted != codeSeparatorCount) {
            if (!stateful || codeSeparatorCount != 1) return List.of();
            w.prologue = true;
            entries = w.run();
        }
        if (stateful) {
            List<String> names = new ArrayList<>();
            for (AnfMethod m : program.methods()) if (isEntryPoint(m)) names.add(m.name());
            boolean same = true;
            for (Entry e : entries) {
                int i = names.indexOf(e.method());
                same &= e.separator() == (i < codeSeparatorCount ? i : 0);
            }
            if (same) return List.of();
        }
        return entries;
    }

    private static boolean isEntryPoint(AnfMethod m) {
        return m.isPublic() && !m.name().equals("constructor");
    }

    private static Set<String> of(Map<String, Set<String>> env, String name) {
        return env.getOrDefault(name, Set.of());
    }

    private static void merge(Map<String, Set<String>> env, Map<String, Set<String>> other) {
        other.forEach((k, t) -> env.merge(k, t, ScriptCodeParams::union));
    }

    private static Set<String> union(Set<String> a, Set<String> b) {
        Set<String> out = new HashSet<>(a);
        out.addAll(b);
        return out;
    }

    /**
     * Whether a body (helpers included) contains a check_preimage; also notes a
     * raw_script that holds the byte 0xab.
     */
    private boolean hasCheck(List<AnfBinding> body) {
        boolean found = false;
        if (body == null) return false;
        for (AnfBinding b : body) {
            var v = b.value();
            if (v instanceof CheckPreimage) {
                found = true;
            } else if (v instanceof RawScript r) {
                for (int i = 0; i + 2 <= r.bytes().length(); i += 2) {
                    if (r.bytes().substring(i, i + 2).equalsIgnoreCase("ab")) rawSeparator = true;
                }
            } else if (v instanceof If i) {
                found |= hasCheck(i.thenBranch());
                found |= hasCheck(i.elseBranch());
            } else if (v instanceof Loop l) {
                found |= hasCheck(l.body());
            } else if (v instanceof MethodCall mc && helpers.containsKey(mc.method())) {
                if (!scanMemo.containsKey(mc.method())) {
                    scanMemo.put(mc.method(), false); // recursion is rejected by the validator
                    scanMemo.put(mc.method(), hasCheck(helpers.get(mc.method()).body()));
                }
                found |= scanMemo.get(mc.method());
            }
        }
        return found;
    }

    private void check(Set<String> params, int state) {
        for (String p : params) sites.computeIfAbsent(p, k -> new HashSet<>()).add(state);
    }

    /** Walks one body; returns the separator in force after it. */
    private int walk(List<AnfBinding> body, Map<String, Set<String>> env, int at) {
        int state = at;
        if (body == null) return state;
        for (AnfBinding b : body) {
            var v = b.value();
            Set<String> out = Set.of();
            if (v instanceof LoadConst lc) {
                if (lc.value() instanceof BytesConst bc && bc.hex() != null && bc.hex().startsWith("@ref:")) {
                    out = of(env, bc.hex().substring(5));
                }
            } else if (v instanceof LoadParam lp) {
                out = of(env, "param " + lp.name());
            } else if (v instanceof ArrayLiteral a) {
                for (String e : a.elements()) out = union(out, of(env, e));
            } else if (v instanceof BinOp o) {
                out = union(of(env, o.left()), of(env, o.right()));
            } else if (v instanceof UnaryOp o) {
                out = of(env, o.operand());
            } else if (v instanceof Call c) {
                List<String> args = c.args() == null ? List.of() : c.args();
                if (c.func().equals("checkSig") || c.func().equals("checkMultiSig")) {
                    if (!args.isEmpty()) check(of(env, args.get(0)), state);
                } else {
                    for (String a : args) out = union(out, of(env, a));
                }
            } else if (v instanceof CheckPreimage cp) {
                if (!prologue) state = emitted++;
                preimages.add(of(env, cp.preimage()));
                check(of(env, cp.preimage()), state);
            } else if (v instanceof MethodCall mc) {
                AnfMethod helper = helpers.get(mc.method());
                if (helper != null) {
                    Map<String, Set<String>> inner = new HashMap<>();
                    for (int i = 0; i < helper.params().size() && i < mc.args().size(); i++) {
                        inner.put("param " + helper.params().get(i).name(), of(env, mc.args().get(i)));
                    }
                    state = walk(helper.body(), inner, state);
                    out = lastOf(helper.body(), inner);
                }
            } else if (v instanceof If i) {
                Map<String, Set<String>> elseEnv = new HashMap<>(env);
                int thenState = walk(i.thenBranch(), env, state);
                int elseState = walk(i.elseBranch(), elseEnv, state);
                merge(env, elseEnv);
                out = union(lastOf(i.thenBranch(), env), lastOf(i.elseBranch(), env));
                state = thenState == elseState ? thenState : UNDECIDED;
            } else if (v instanceof Loop l) {
                if (hasCheck(l.body())) {
                    for (int i = 0; i < l.count(); i++) state = walk(l.body(), env, state);
                } else if (l.count() > 0) {
                    // No separator inside: repeat only until the aliases settle.
                    for (int size = -1; ; ) {
                        Map<String, Set<String>> before = new HashMap<>(env);
                        walk(l.body(), env, state);
                        merge(env, before);
                        int total = 0;
                        for (Set<String> t : env.values()) total += t.size();
                        if (total == size) break;
                        size = total;
                    }
                }
            }
            env.put(b.name(), out);
        }
        return state;
    }

    private static Set<String> lastOf(List<AnfBinding> body, Map<String, Set<String>> env) {
        return body == null || body.isEmpty() ? Set.of() : of(env, body.get(body.size() - 1).name());
    }

    private List<Entry> run() {
        emitted = 0;
        List<Entry> entries = new ArrayList<>();
        for (AnfMethod m : program.methods()) {
            if (!isEntryPoint(m)) continue;
            sites = new HashMap<>();
            preimages = new ArrayList<>();
            Map<String, Set<String>> env = new HashMap<>();
            Map<String, String> typeOf = new LinkedHashMap<>();
            for (AnfParam p : m.params()) {
                env.put("param " + p.name(), Set.of(p.name()));
                typeOf.put(p.name(), p.type());
            }
            walk(m.body(), env, prologue ? 0 : WHOLE);
            boolean supplied = true;
            for (Set<String> t : preimages) {
                supplied &= t.size() == 1 && "SigHashPreimage".equals(typeOf.get(t.iterator().next()));
            }
            if (!supplied) continue;
            typeOf.forEach((name, type) -> {
                Set<Integer> seen = sites.get(name);
                if (seen == null || !("Sig".equals(type) || "SigHashPreimage".equals(type))) return;
                entries.add(new Entry(m.name(), name, seen.size() == 1 ? seen.iterator().next() : UNDECIDED));
            });
        }
        return entries;
    }
}
