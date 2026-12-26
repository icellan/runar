package runar.compiler.passes;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import runar.compiler.ir.anf.AddDataOutput;
import runar.compiler.ir.anf.AddOutput;
import runar.compiler.ir.anf.AddRawOutput;
import runar.compiler.ir.anf.AnfBinding;
import runar.compiler.ir.anf.AnfMethod;
import runar.compiler.ir.anf.AnfParam;
import runar.compiler.ir.anf.AnfProperty;
import runar.compiler.ir.anf.AnfValue;
import runar.compiler.ir.anf.ArrayLiteral;
import runar.compiler.ir.anf.Assert;
import runar.compiler.ir.anf.BinOp;
import runar.compiler.ir.anf.BytesConst;
import runar.compiler.ir.anf.Call;
import runar.compiler.ir.anf.CheckPreimage;
import runar.compiler.ir.anf.DeserializeState;
import runar.compiler.ir.anf.If;
import runar.compiler.ir.anf.LoadConst;
import runar.compiler.ir.anf.Loop;
import runar.compiler.ir.anf.MethodCall;
import runar.compiler.ir.anf.UnaryOp;
import runar.compiler.ir.anf.UpdateProp;

/**
 * F-0164 (part A): {@code --ir} operands must name an earlier binding on their
 * path, and property names must be unique.
 *
 * <p>Port of {@code packages/runar-compiler/src/ir/ir-ref-scope.ts} (shared
 * rule and diagnostics, 7 tiers); read its header for the full spec. In short:
 * S1 no two properties share a name; S2 every operand ref (StackLower's
 * collectRefs minus {@code load_param.name} and the {@code method_call}
 * object, which S4 covers; an empty
 * {@code add_output} preimage is exempt) names a binding made EARLIER in the
 * same block or an enclosing one, an enclosing loop's iterVar, or a parameter
 * (always in scope; F-0164 R2 stays OPEN, see ir-ref-scope.ts). Arm and
 * loop-body bindings do not escape. S2 runs in {@code Cli.compileIr} after
 * {@code AnfLoader.parse} (so the parser's fragment unit tests still parse);
 * S1 runs after stack lowering.
 */
public final class IrRefScope {

    private IrRefScope() {}

    public static String duplicatePropertyMessage(String prop) {
        return "IR validation: property '" + prop + "' is declared more than once; "
            + "properties are resolved by name, so one declaration would stand in for the other";
    }

    public static String undefinedRefMessage(String method, String binding, String ref) {
        return "IR validation: method '" + method + "': binding '" + binding + "' reads '" + ref
            + "', which no earlier binding on its path defines; "
            + "an operand must name a binding made before it in the same or an enclosing block (a parameter is read through load_param)";
    }

    private static List<String> operands(AnfValue v) {
        List<String> r = new ArrayList<>();
        if (v instanceof LoadConst lc) {
            if (lc.value() instanceof BytesConst bc && bc.hex() != null && bc.hex().startsWith("@ref:")) {
                r.add(bc.hex().substring(5));
            }
        } else if (v instanceof AddOutput ao) {
            r.add(ao.satoshis());
            if (ao.stateValues() != null) r.addAll(ao.stateValues());
            if (ao.preimage() != null && !ao.preimage().isEmpty()) r.add(ao.preimage());
        } else if (v instanceof AddRawOutput ar) {
            r.add(ar.satoshis());
            r.add(ar.scriptBytes());
        } else if (v instanceof AddDataOutput ad) {
            r.add(ad.satoshis());
            r.add(ad.scriptBytes());
        } else if (v instanceof BinOp bo) {
            r.add(bo.left());
            r.add(bo.right());
        } else if (v instanceof UnaryOp uo) {
            r.add(uo.operand());
        } else if (v instanceof Call c) {
            if (c.args() != null) r.addAll(c.args());
        } else if (v instanceof MethodCall mc) {
            if (mc.args() != null) r.addAll(mc.args());
        } else if (v instanceof If iv) {
            r.add(iv.cond());
        } else if (v instanceof Assert a) {
            r.add(a.value());
        } else if (v instanceof UpdateProp up) {
            r.add(up.value());
        } else if (v instanceof CheckPreimage cp) {
            r.add(cp.preimage());
        } else if (v instanceof DeserializeState ds) {
            r.add(ds.preimage());
        } else if (v instanceof ArrayLiteral al) {
            if (al.elements() != null) r.addAll(al.elements());
        }
        return r;
    }

    private static void checkBlock(List<AnfBinding> bindings, Set<String> outer, String method) {
        if (bindings == null) return;
        Set<String> scope = new HashSet<>(outer);
        for (AnfBinding b : bindings) {
            for (String ref : operands(b.value())) {
                if (ref == null || !scope.contains(ref)) {
                    throw new RuntimeException(undefinedRefMessage(method, b.name(), String.valueOf(ref)));
                }
            }
            if (b.value() instanceof If iv) {
                checkBlock(iv.thenBranch(), scope, method);
                checkBlock(iv.elseBranch(), scope, method);
            } else if (b.value() instanceof Loop l) {
                Set<String> inner = new HashSet<>(scope);
                inner.add(l.iterVar());
                checkBlock(l.body(), inner, method);
            }
            scope.add(b.name());
        }
    }

    /**
     * S1. Run after stack lowering ({@code Cli.lowerChecked}), so a refusal
     * lowering raises (an unknown builtin such as bn254MultiPairing3) keeps
     * its own message.
     */
    public static void checkUniquePropertyNames(List<AnfProperty> props) {
        Set<String> seen = new HashSet<>();
        for (AnfProperty p : props) {
            if (!seen.add(p.name())) throw new RuntimeException(duplicatePropertyMessage(p.name()));
        }
    }

    public static String helperParamPropertyMessage(String method, String param) {
        return "IR validation: method '" + method + "': parameter '" + param + "' has the name of a property; "
            + "stack lowering resolves this." + param + " by name and would read the argument, "
            + "so the frontends bind it as '" + param + "@local'";
    }

    /**
     * S3 (F-0409): a private method's parameter may not share a property's
     * name. Inlining pushes the argument under the parameter's name and
     * load_prop / load_param resolve by name, so {@code this.<p>} inside the
     * helper read the argument. Every frontend binds such a parameter as
     * {@code <p>@local} (N-016); this is that rule on the {@code --ir}
     * boundary. The constructor is exempt. Run by {@code Cli.compileIr}
     * right before S2.
     */
    public static void checkHelperParamNames(List<AnfProperty> props, List<AnfMethod> methods) {
        Set<String> names = new HashSet<>();
        for (AnfProperty p : props) names.add(p.name());
        for (AnfMethod m : methods) {
            if (m.isPublic() || "constructor".equals(m.name()) || m.params() == null) continue;
            for (AnfParam p : m.params()) {
                if (names.contains(p.name())) {
                    throw new RuntimeException(helperParamPropertyMessage(m.name(), p.name()));
                }
            }
        }
    }

    public static String localPropertyMessage(String method, String what, String name) {
        return "IR validation: method '" + method + "': " + what + " '" + name + "' has the name of a property; "
            + "stack lowering resolves this." + name + " by name and would read the " + what
            + ", so the frontends bind it as '" + name + "@local'";
    }

    /**
     * S3 for bindings (F-0987): no binding or loop variable of a method may have a
     * property's name. Its slot would answer {@code load_prop}, and the state continuation,
     * in place of the property. Every frontend spells such a local {@code <p>@local}.
     * Runs after stack lowering, so a refusal lowering raises keeps its own message.
     */
    public static void checkLocalNames(List<AnfProperty> props, List<AnfMethod> methods) {
        Set<String> names = new HashSet<>();
        for (AnfProperty p : props) names.add(p.name());
        for (AnfMethod m : methods) {
            if (!"constructor".equals(m.name())) checkLocalNames(m.body(), names, m.name());
        }
    }

    private static void checkLocalNames(List<AnfBinding> bindings, Set<String> props, String method) {
        if (bindings == null) return;
        for (AnfBinding b : bindings) {
            if (props.contains(b.name())) throw new RuntimeException(localPropertyMessage(method, "binding", b.name()));
            if (b.value() instanceof If iv) {
                checkLocalNames(iv.thenBranch(), props, method);
                checkLocalNames(iv.elseBranch(), props, method);
            } else if (b.value() instanceof Loop l) {
                if (props.contains(l.iterVar())) {
                    throw new RuntimeException(localPropertyMessage(method, "loop variable", l.iterVar()));
                }
                checkLocalNames(l.body(), props, method);
            }
        }
    }

    public static String ifResultsMessage(String method, String binding, String prop) {
        return "IR validation: method '" + method + "': if '" + binding + "' has an arm that writes this." + prop
            + ", but its results do not list '" + prop
            + "'; stack lowering keeps only the listed values, so the write would be lost";
    }

    /**
     * For S5: the properties a call to each method writes, itself or through the methods
     * it calls. The value says whether every such write sits in an `if` with results or
     * without an else arm: lowering then replaces the property's slot at the end of that
     * `if`, so the write is not a slot the calling arm leaves behind.
     */
    private static Map<String, Map<String, Boolean>> calledWrites(List<AnfMethod> methods) {
        Map<String, Map<String, Boolean>> writes = new HashMap<>();
        for (AnfMethod m : methods) writes.put(m.name(), new HashMap<>());
        for (boolean changed = true; changed; ) {
            changed = false;
            for (AnfMethod m : methods) {
                Map<String, Boolean> into = writes.get(m.name());
                List<Write> found = new ArrayList<>();
                scanWrites(m.body(), false, writes, found);
                for (Write w : found) {
                    Boolean was = into.get(w.prop());
                    if (was != null && (w.inPlace() || !was)) continue;
                    into.put(w.prop(), w.inPlace());
                    changed = true;
                }
            }
        }
        return writes;
    }

    /**
     * A write of {@code prop}; {@code inPlace} is its calledWrites value, or null for one
     * the bindings under check make themselves.
     */
    private record Write(String prop, Boolean inPlace) {}

    /** Appends every write the bindings make, with its calledWrites value. */
    private static void scanWrites(
        List<AnfBinding> bindings, boolean inPlace, Map<String, Map<String, Boolean>> called, List<Write> out) {
        if (bindings == null) return;
        for (AnfBinding b : bindings) {
            if (b.value() instanceof UpdateProp up) {
                out.add(new Write(up.name(), inPlace));
            } else if (b.value() instanceof MethodCall mc) {
                called.getOrDefault(mc.method(), Map.of())
                    .forEach((prop, kept) -> out.add(new Write(prop, inPlace || kept)));
            } else if (b.value() instanceof Loop l) {
                scanWrites(l.body(), inPlace, called, out);
            } else if (b.value() instanceof If iv) {
                boolean kept = inPlace || noElse(iv) || listed(iv);
                scanWrites(iv.thenBranch(), kept, called, out);
                scanWrites(iv.elseBranch(), kept, called, out);
            }
        }
    }

    private static boolean listed(If iv) {
        return iv.results() != null && !iv.results().isEmpty();
    }

    private static boolean noElse(If iv) {
        return iv.elseBranch() == null || iv.elseBranch().isEmpty();
    }

    /**
     * S5: the `results` of an `if` must list every property its arms write, nested `if`
     * arms, loop bodies and the private methods the arms call included. Stack lowering
     * trims each arm to the listed results, so an unlisted write was dropped and the state
     * continuation committed to the old value. Without a list, both arms of an `if` with an
     * else arm must write the property themselves, not in a nested block or a called method;
     * a called method may also write it where lowering replaces the slot (see calledWrites),
     * which is how the frontends emit a ternary that calls one. Without an else arm lowering
     * keeps the old values by name. The frontends build the list from the same walk. The
     * constructor is exempt.
     * Runs after stack lowering, so a refusal lowering raises keeps its own message.
     */
    public static void checkIfResults(List<AnfProperty> properties, List<AnfMethod> methods) {
        Map<String, Map<String, Boolean>> called = calledWrites(methods);
        for (AnfMethod m : methods) {
            if (!"constructor".equals(m.name())) writesIn(m.body(), m.name(), properties, called);
        }
    }

    /** Whether one of the bindings itself, not one nested in it, writes {@code prop}. */
    private static boolean writes(List<AnfBinding> bindings, String prop) {
        return bindings != null
            && bindings.stream().anyMatch(b -> b.value() instanceof UpdateProp up && up.name().equals(prop));
    }

    /** Every write the bindings make, in program order. Also checks each {@code if} in them. */
    private static List<Write> writesIn(
        List<AnfBinding> bindings, String method, List<AnfProperty> properties, Map<String, Map<String, Boolean>> called) {
        List<Write> written = new ArrayList<>();
        if (bindings == null) return written;
        for (AnfBinding b : bindings) {
            if (b.value() instanceof UpdateProp up) {
                written.add(new Write(up.name(), null));
            } else if (b.value() instanceof MethodCall mc) {
                Map<String, Boolean> callee = called.getOrDefault(mc.method(), Map.of());
                for (AnfProperty p : properties) {
                    if (callee.containsKey(p.name())) written.add(new Write(p.name(), callee.get(p.name())));
                }
            } else if (b.value() instanceof Loop l) {
                written.addAll(writesIn(l.body(), method, properties, called));
            } else if (b.value() instanceof If iv) {
                List<Write> inArms = writesIn(iv.thenBranch(), method, properties, called);
                inArms.addAll(writesIn(iv.elseBranch(), method, properties, called));
                for (Write w : inArms) {
                    boolean kept;
                    if (listed(iv)) kept = iv.results().contains(w.prop());
                    else if (noElse(iv)) kept = true;
                    else if (w.inPlace() != null) kept = w.inPlace();
                    else kept = writes(iv.thenBranch(), w.prop()) && writes(iv.elseBranch(), w.prop());
                    if (!kept) throw new RuntimeException(ifResultsMessage(method, b.name(), w.prop()));
                }
                written.addAll(inArms);
            }
        }
        return written;
    }

    public static String methodCallObjectMessage(String method, String binding, String object) {
        return "IR validation: method '" + method + "': method_call '" + binding + "' has object '" + object
            + "', which is not bound to @this only; stack lowering drops the value of that name before the call";
    }

    /**
     * S4 (F-0987): a method_call's object must be bound to {@literal @}this, and to nothing
     * else, in its method. The object has no runtime value, so lowering drops the slot
     * of that name before it inlines the call. A value of that name was dropped, and a
     * later read then found an older one. A private method that does not bind the name
     * dropped its caller's value. An object that names nothing in the whole program
     * matches no slot and still compiles (F-0159, F-0164), unless it is empty or starts
     * with `_`, as unnamed and implicit slots do. The constructor is exempt.
     * One value of the name is allowed: a binding in the other arm of an `if` around the
     * call, when the call is the first one after an {@literal @}this load in its own block. The
     * frontends number both arms from the same temporary, and the drop then takes that load.
     * Run again on the optimized program, which has bindings the EC optimizer named.
     */
    public static void checkMethodCallObjects(List<AnfProperty> props, List<AnfMethod> methods) {
        Set<String> taken = new HashSet<>();
        for (AnfProperty p : props) taken.add(p.name());
        List<String[]> offenders = new ArrayList<>();
        for (AnfMethod m : methods) {
            if (!"constructor".equals(m.name())) methodCallOffenders(m, taken, offenders);
        }
        for (String[] o : offenders) {
            if (o[2] == null || o[2].isEmpty() || o[2].startsWith("_") || taken.contains(o[2])) {
                throw new RuntimeException(methodCallObjectMessage(o[0], o[1], o[2]));
            }
        }
    }

    /** Adds the method's names to {@code taken}, and its calls whose object is not {@literal @}this only to {@code out}. */
    private static void methodCallOffenders(AnfMethod m, Set<String> taken, List<String[]> out) {
        MethodNames names = new MethodNames();
        if (m.params() != null) for (AnfParam p : m.params()) names.addValue(p.name(), List.of());
        names.collect(m.body(), List.of());
        taken.addAll(names.values.keySet());
        taken.addAll(names.thisRefs);
        for (ObjectUse c : names.calls) {
            boolean ok = names.thisRefs.contains(c.object());
            for (List<Integer> at : names.values.getOrDefault(c.object(), List.of())) {
                ok = ok && c.ownLoad() && at.stream().anyMatch(a -> c.arms().contains(-a));
            }
            if (!ok) out.add(new String[] {m.name(), c.binding(), c.object()});
        }
    }

    /** A method_call; {@code ownLoad}: it is the first call after an {@literal @}this load of its object in its block. */
    private record ObjectUse(String binding, String object, List<Integer> arms, boolean ownLoad) {}

    private static final class MethodNames {
        /** Where each value is bound: n / -n for the then / else arm of the n-th {@code if}. */
        final Map<String, List<List<Integer>>> values = new HashMap<>();
        final Set<String> thisRefs = new HashSet<>();
        final List<ObjectUse> calls = new ArrayList<>();
        private int ifs = 0;

        void addValue(String name, List<Integer> arms) {
            values.computeIfAbsent(name, k -> new ArrayList<>()).add(arms);
        }

        void collect(List<AnfBinding> bindings, List<Integer> arms) {
            if (bindings == null) return;
            Set<String> loads = new HashSet<>(); // loads of this block that no call used yet
            for (AnfBinding b : bindings) {
                if (b.value() instanceof MethodCall mc) {
                    calls.add(new ObjectUse(b.name(), mc.object(), arms, loads.remove(mc.object())));
                } else if (b.value() instanceof If iv) {
                    int arm = ++ifs;
                    if (iv.results() != null) for (String r : iv.results()) addValue(r, arms);
                    collect(iv.thenBranch(), inArm(arms, arm));
                    collect(iv.elseBranch(), inArm(arms, -arm));
                } else if (b.value() instanceof Loop l) {
                    addValue(l.iterVar(), arms);
                    collect(l.body(), arms);
                }
                if (b.value() instanceof LoadConst lc && lc.value() instanceof BytesConst bc && "@this".equals(bc.hex())) {
                    thisRefs.add(b.name());
                    loads.add(b.name());
                } else {
                    addValue(b.name(), arms);
                    loads.remove(b.name());
                }
            }
        }

        private static List<Integer> inArm(List<Integer> arms, int arm) {
            List<Integer> r = new ArrayList<>(arms);
            r.add(arm);
            return r;
        }
    }

    /**
     * S2, methods in program order; the first refusal wins. Run by
     * {@code Cli.compileIr} right after {@code AnfLoader.parse} (whose last
     * rule is D25), not inside the parser.
     */
    public static void checkRefScope(List<AnfMethod> methods) {
        for (AnfMethod m : methods) {
            Set<String> seed = new HashSet<>();
            if (m.params() != null) {
                for (AnfParam p : m.params()) seed.add(p.name());
            }
            checkBlock(m.body(), seed, m.name());
        }
    }
}
