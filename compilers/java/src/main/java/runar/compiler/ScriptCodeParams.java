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
    /** Checked against more than one part of the script, whatever path a spend takes. */
    private static final int UNDECIDED = -2;
    /** In a value's param set: on another path the value holds none of these params. */
    private static final String MAYBE = "?";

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

    private Map<String, String> typeOf = new LinkedHashMap<>();
    /** The checks every path so far has made. */
    private Set<Check> must = new HashSet<>();

    /** A param of type {@code type}, or the param itself ({@code type} null), checked at a separator. */
    private record Check(String type, String param, int state) {}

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
        Set<String> names = new HashSet<>(env.keySet());
        names.addAll(other.keySet());
        for (String k : names) env.put(k, join(of(env, k), of(other, k)));
    }

    /** What a value holds after two paths meet. */
    private static Set<String> join(Set<String> a, Set<String> b) {
        return a.isEmpty() == b.isEmpty() ? union(a, b) : union(union(a, b), Set.of(MAYBE));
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
        if (params.contains(MAYBE) || state == UNDECIDED) return;
        for (String p : params) {
            must.add(new Check(typeOf.get(p), null, state));
            if (params.size() == 1) must.add(new Check(null, p, state));
        }
    }

    /** Whether every path checks this param, or this type, at two parts. */
    private boolean conflicts(String type, String param) {
        return must.stream()
            .filter(c -> java.util.Objects.equals(c.type(), type) && java.util.Objects.equals(c.param(), param))
            .count() > 1;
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
                Set<Check> before = must;
                must = new HashSet<>(before);
                int thenState = walk(i.thenBranch(), env, state);
                Set<Check> afterThen = must;
                must = new HashSet<>(before);
                int elseState = walk(i.elseBranch(), elseEnv, state);
                must.retainAll(afterThen);
                out = join(lastOf(i.thenBranch(), env), lastOf(i.elseBranch(), elseEnv));
                merge(env, elseEnv);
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
            typeOf = new LinkedHashMap<>();
            must = new HashSet<>();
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
            Map<String, Set<Integer>> partsOf = Map.of("Sig", new HashSet<>(), "SigHashPreimage", new HashSet<>());
            List<Entry> own = new ArrayList<>();
            boolean branchDependent = false;
            for (var param : typeOf.entrySet()) {
                Set<Integer> seen = sites.get(param.getKey());
                if (seen == null || !partsOf.containsKey(param.getValue())) continue;
                int separator = seen.size() == 1 ? seen.iterator().next() : UNDECIDED;
                branchDependent |= seen.contains(UNDECIDED)
                    || (seen.size() > 1 && !conflicts(null, param.getKey()));
                partsOf.get(param.getValue()).add(separator);
                own.add(new Entry(m.name(), param.getKey(), separator));
            }
            for (var parts : partsOf.entrySet()) {
                branchDependent |= parts.getValue().size() > 1 && !conflicts(parts.getKey(), null);
            }
            if (!branchDependent) entries.addAll(own);
        }
        return entries;
    }
}
