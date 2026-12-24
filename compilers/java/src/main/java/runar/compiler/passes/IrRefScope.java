package runar.compiler.passes;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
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
 * object, which lowering drops only when a slot of that name exists; an empty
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
     * right before S2, followed by S3 for bindings.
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
        for (AnfMethod m : methods) {
            if (!"constructor".equals(m.name())) checkLocalNames(m.body(), names, m.name());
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
     */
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
