package runar.compiler.passes;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import runar.compiler.ir.anf.AddDataOutput;
import runar.compiler.ir.anf.AddOutput;
import runar.compiler.ir.anf.AddRawOutput;
import runar.compiler.ir.anf.AnfBinding;
import runar.compiler.ir.anf.AnfMethod;
import runar.compiler.ir.anf.AnfValue;
import runar.compiler.ir.anf.Call;
import runar.compiler.ir.anf.If;
import runar.compiler.ir.anf.LoadParam;
import runar.compiler.ir.anf.Loop;
import runar.compiler.ir.anf.MethodCall;

/**
 * F-0128: the {@code @sighash} field-usage rules ({@link SighashValidate},
 * issue #123) on the {@code --ir} path.
 *
 * <p>IR input skips the validator, so a public method declaring a relaxed
 * {@code sigHashType} compiled even when it read a preimage field that mode
 * zeroes or bound outputs that mode does not commit to. The rules are
 * re-derived on the ANF in the source rule order, with diagnostics shared
 * verbatim by all seven tiers (TS reference:
 * packages/runar-compiler/src/passes/ir-sighash-usage.ts, which documents the
 * ANF reading of each source usage and what the ANF cannot carry).
 *
 * <p>Per public method that declares a sigHashType, walking its body at every
 * depth and into each private method a {@code method_call} reaches:
 * <pre>
 *   hashPrevouts read    call extractHashPrevouts
 *   hashSequence read    call extractHashSequence
 *   hashOutputs read     call extractOutputHash / extractOutputs
 *   prevout-script bind  load_param _prevOutScript_&lt;digits&gt;
 *   output assertion     load_param _serialisedOutputs
 *   state / data outputs add_output, add_raw_output / add_data_output, counted
 *                        in the public method's own body only (a delegated
 *                        output intrinsic keeps N-055's diagnostic)
 *   state continuation   StatefulSmartContract and StatefulScaffold.hasContinuation
 * </pre>
 */
public final class IrSighashUsage {

    private static final Pattern PREVOUT_SCRIPT_WITNESS = Pattern.compile("_prevOutScript_[0-9]+");

    private IrSighashUsage() {}

    private static final class Scan {
        final List<String> hashPrevouts = new ArrayList<>();
        final List<String> hashSequence = new ArrayList<>();
        final List<String> hashOutputs = new ArrayList<>();
        int prevoutScript;
        int outputAsserts;
        int stateOutputs;
        int dataOutputs;
    }

    private static void walk(List<AnfBinding> bindings, boolean inHelper, Map<String, AnfMethod> privates,
                             Set<String> visiting, Scan scan) {
        if (bindings == null) return;
        for (AnfBinding b : bindings) {
            AnfValue v = b.value();
            if (v instanceof Call c) {
                String f = c.func();
                if ("extractHashPrevouts".equals(f)) scan.hashPrevouts.add(f);
                else if ("extractHashSequence".equals(f)) scan.hashSequence.add(f);
                else if ("extractOutputHash".equals(f) || "extractOutputs".equals(f)) scan.hashOutputs.add(f);
            } else if (v instanceof LoadParam lp) {
                String name = lp.name() == null ? "" : lp.name();
                if (PREVOUT_SCRIPT_WITNESS.matcher(name).matches()) scan.prevoutScript++;
                if ("_serialisedOutputs".equals(name)) scan.outputAsserts++;
            } else if (v instanceof AddOutput || v instanceof AddRawOutput) {
                if (!inHelper) scan.stateOutputs++;
            } else if (v instanceof AddDataOutput) {
                if (!inHelper) scan.dataOutputs++;
            } else if (v instanceof MethodCall mc) {
                AnfMethod target = privates.get(mc.method());
                if (target != null && visiting.add(target.name())) {
                    walk(target.body(), true, privates, visiting, scan);
                    visiting.remove(target.name());
                }
            } else if (v instanceof If iff) {
                walk(iff.thenBranch(), inHelper, privates, visiting, scan);
                walk(iff.elseBranch(), inHelper, privates, visiting, scan);
            } else if (v instanceof Loop lo) {
                walk(lo.body(), inHelper, privates, visiting, scan);
            }
        }
    }

    private static Scan scanMethod(List<AnfMethod> methods, AnfMethod method) {
        Map<String, AnfMethod> privates = new HashMap<>();
        for (AnfMethod m : methods) {
            if (!m.isPublic() && !"constructor".equals(m.name())) privates.putIfAbsent(m.name(), m);
        }
        Scan scan = new Scan();
        walk(method.body(), false, privates, new HashSet<>(), scan);
        return scan;
    }

    private static String methodViolation(List<AnfMethod> methods, AnfMethod method, boolean stateful) {
        Integer declared = method.sighashType();
        if (declared == null) return null;
        int mode = declared;
        int base = mode & 0x1f;
        boolean acp = (mode & 0x80) != 0;
        String p = "IR validation: method '" + method.name() + "' declares sigHashType " + mode;
        Scan scan = scanMethod(methods, method);
        boolean needsContinuation = stateful && StatefulScaffold.hasContinuation(methods, method);

        if (acp) {
            if (!scan.hashPrevouts.isEmpty()) {
                return p + ": '" + scan.hashPrevouts.get(0)
                    + "' reads hashPrevouts, which ANYONECANPAY zeroes; the covenant cannot constrain the input set";
            }
            if (scan.prevoutScript > 0) {
                return p + ": 'extractPrevOutputScript' binds a companion input's prevout script, but ANYONECANPAY"
                    + " zeroes hashPrevouts, so the input set is unconstrained";
            }
        }
        if (!(base == 0x01 && !acp) && !scan.hashSequence.isEmpty()) {
            return p + ": '" + scan.hashSequence.get(0)
                + "' reads hashSequence, which every mode other than SIGHASH_ALL zeroes";
        }
        if (base == 0x02) {
            if (needsContinuation) {
                return p + ": the method binds a state continuation through hashOutputs, but NONE commits to no outputs";
            }
            if (!scan.hashOutputs.isEmpty()) {
                return p + ": '" + scan.hashOutputs.get(0) + "' reads hashOutputs, which NONE zeroes";
            }
            if (scan.outputAsserts > 0) {
                return p + ": 'requireOutputP2PKH' asserts an output, but NONE commits to no outputs";
            }
            int n = scan.stateOutputs + scan.dataOutputs;
            if (n > 0) {
                return p + ": the method emits " + n + " output(s), but NONE commits to no outputs";
            }
        }
        if (base == 0x03) {
            if (scan.outputAsserts > 0) {
                return p + ": 'requireOutputP2PKH' asserts an output at a fixed index, but SINGLE commits only to"
                    + " the output at this input's index";
            }
            boolean mutateOnly = needsContinuation && scan.stateOutputs == 0 && scan.dataOutputs == 0;
            int stateOutputs = scan.stateOutputs > 0 ? scan.stateOutputs : (needsContinuation ? 1 : 0);
            int committed = stateOutputs + scan.dataOutputs;
            if (!mutateOnly && committed > 1) {
                return p + ": SINGLE commits only to the output at this input's index, but the method binds "
                    + committed + " outputs";
            }
        }
        return null;
    }

    /**
     * Throw the first {@code @sighash} field-usage violation, public methods in
     * declaration order. {@code parentClass} is the declared or inferred one.
     */
    public static void check(List<AnfMethod> methods, String parentClass) {
        boolean stateful = "StatefulSmartContract".equals(parentClass);
        for (AnfMethod m : methods) {
            if (!m.isPublic() || "constructor".equals(m.name())) continue;
            String err = methodViolation(methods, m, stateful);
            if (err != null) throw new RuntimeException(err);
        }
    }
}
