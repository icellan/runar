package runar.compiler.passes;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import runar.compiler.ir.anf.AnfBinding;
import runar.compiler.ir.anf.AnfMethod;
import runar.compiler.ir.anf.AnfValue;
import runar.compiler.ir.anf.If;
import runar.compiler.ir.anf.Loop;
import runar.compiler.ir.anf.MethodCall;

/**
 * F-0173 (CL-BUG-078): a {@code method_call} must name a private method.
 *
 * <p>Stack lowering used to resolve a {@code method_call} that names no
 * private method as the BUILTIN of that name, as if the node were a
 * {@code call}. Every IR rule that guards a builtin (F-286 Rabin key
 * provenance, D14 extractors, D26 locktime pin, arity, {@code super} only in
 * the constructor) is keyed on kind {@code call}, so the {@code method_call}
 * spelling compiled past all of them to the same bytes (a spender-supplied
 * Rabin modulus forged any signature). The lowerer now refuses that
 * fall-through itself (the source path reaches it through
 * {@code this.<publicName>(...)}); this gate refuses it earlier on IR input,
 * at any depth, in every method, naming the method. No name is exempt:
 * {@code this.getStateScript()} lowers to the {@code get_state_script} kind,
 * never to a {@code method_call}. Shared diagnostic, 7 tiers.
 */
public final class MethodCallTargets {

    private MethodCallTargets() {}

    public static String message(String target) {
        return "method_call '" + target + "' does not name a private method of this contract; "
            + "a builtin is a 'call', where the IR rules that guard it apply";
    }

    public static String errorMessage(String method, String target) {
        return "IR validation: method '" + method + "': " + message(target);
    }

    private static String firstBad(List<AnfBinding> bindings, Set<String> privates) {
        if (bindings == null) return null;
        for (AnfBinding b : bindings) {
            AnfValue v = b.value();
            if (v instanceof MethodCall mc) {
                if (!privates.contains(mc.method())) {
                    return String.valueOf(mc.method());
                }
            } else if (v instanceof If iff) {
                String hit = firstBad(iff.thenBranch(), privates);
                if (hit == null) hit = firstBad(iff.elseBranch(), privates);
                if (hit != null) return hit;
            } else if (v instanceof Loop loop) {
                String hit = firstBad(loop.body(), privates);
                if (hit != null) return hit;
            }
        }
        return null;
    }

    public static void check(List<AnfMethod> methods) {
        Set<String> privates = new HashSet<>();
        for (AnfMethod m : methods) {
            if (!m.isPublic() && !"constructor".equals(m.name())) privates.add(m.name());
        }
        for (AnfMethod m : methods) {
            String hit = firstBad(m.body(), privates);
            if (hit != null) throw new RuntimeException(errorMessage(m.name(), hit));
        }
    }
}
