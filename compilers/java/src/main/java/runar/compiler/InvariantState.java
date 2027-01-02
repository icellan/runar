package runar.compiler;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import runar.compiler.ir.anf.AddOutput;
import runar.compiler.ir.anf.AnfBinding;
import runar.compiler.ir.anf.AnfMethod;
import runar.compiler.ir.anf.AnfParam;
import runar.compiler.ir.anf.AnfProgram;
import runar.compiler.ir.anf.AnfProperty;
import runar.compiler.ir.anf.AnfValue;
import runar.compiler.ir.anf.BytesConst;
import runar.compiler.ir.anf.If;
import runar.compiler.ir.anf.LoadConst;
import runar.compiler.ir.anf.LoadProp;
import runar.compiler.ir.anf.Loop;
import runar.compiler.ir.anf.MethodCall;
import runar.compiler.ir.anf.RawScript;
import runar.compiler.ir.anf.UpdateProp;

/**
 * #244: which state properties a public method may change, computed from the
 * final ANF exactly as the TS reference ({@code
 * packages/runar-compiler/src/artifact/invariant-state.ts}, which documents the
 * rules) does.
 */
final class InvariantState {
    private static final String REF = "@ref:";

    private final List<String> state = new ArrayList<>();
    private final Map<String, AnfMethod> methods = new HashMap<>();
    private final Set<String> seen = new HashSet<>();
    private final Set<String> changing = new HashSet<>();

    private InvariantState() {}

    /**
     * The state properties a public method may change. A property not in the
     * result keeps its value in every continuation the contract builds.
     */
    static Set<String> changingProps(AnfProgram program) {
        InvariantState walk = new InvariantState();
        for (AnfProperty p : program.properties()) if (!p.readonly()) walk.state.add(p.name());
        for (AnfMethod m : program.methods()) walk.methods.put(m.name(), m);
        for (AnfMethod m : program.methods()) {
            if (m.isPublic() && !"constructor".equals(m.name())) walk.visit(m);
        }
        return walk.changing;
    }

    private void visit(AnfMethod method) {
        if (!seen.add(method.name())) return;

        // A null value: bound more than once, or not by a binding.
        Map<String, AnfValue> defs = new HashMap<>();
        List<AnfValue> values = new ArrayList<>();
        for (AnfParam p : method.params()) define(defs, p.name(), null);
        collect(method.body(), defs, values);

        for (AnfValue value : values) {
            if (value instanceof UpdateProp u) {
                changing.add(u.name());
            } else if (value instanceof AddOutput o) {
                if (o.stateValues().size() != state.size()) {
                    changing.addAll(state);
                    continue;
                }
                for (int i = 0; i < state.size(); i++) {
                    if (!state.get(i).equals(propOf(defs, o.stateValues().get(i)))) changing.add(state.get(i));
                }
            } else if (value instanceof MethodCall c) {
                AnfMethod callee = methods.get(c.method());
                if (callee != null) visit(callee);
                else changing.addAll(state);
            } else if (value instanceof RawScript) {
                changing.addAll(state);
            }
        }
    }

    private static void define(Map<String, AnfValue> defs, String name, AnfValue value) {
        defs.put(name, defs.containsKey(name) ? null : value);
    }

    private static void collect(List<AnfBinding> body, Map<String, AnfValue> defs, List<AnfValue> values) {
        if (body == null) return;
        for (AnfBinding b : body) {
            define(defs, b.name(), b.value());
            values.add(b.value());
            if (b.value() instanceof If i) {
                collect(i.thenBranch(), defs, values);
                collect(i.elseBranch(), defs, values);
            } else if (b.value() instanceof Loop l) {
                define(defs, l.iterVar(), null);
                collect(l.body(), defs, values);
            }
        }
    }

    /** The property whose value {@code name} holds, or null if that is not certain. */
    private static String propOf(Map<String, AnfValue> defs, String name) {
        for (int hops = 0; hops <= defs.size(); hops++) {
            AnfValue def = defs.get(name);
            if (def instanceof LoadProp p) return p.name();
            if (!(def instanceof LoadConst lc && lc.value() instanceof BytesConst bc
                    && bc.hex() != null && bc.hex().startsWith(REF))) {
                return null;
            }
            name = bc.hex().substring(REF.length());
        }
        return null;
    }
}
