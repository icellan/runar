package runar.compiler.passes;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import runar.compiler.ir.anf.AddDataOutput;
import runar.compiler.ir.anf.AddOutput;
import runar.compiler.ir.anf.AddRawOutput;
import runar.compiler.ir.anf.AnfBinding;
import runar.compiler.ir.anf.AnfMethod;
import runar.compiler.ir.anf.AnfParam;
import runar.compiler.ir.anf.AnfProperty;
import runar.compiler.ir.anf.AnfValue;
import runar.compiler.ir.anf.Assert;
import runar.compiler.ir.anf.BigIntConst;
import runar.compiler.ir.anf.BinOp;
import runar.compiler.ir.anf.BytesConst;
import runar.compiler.ir.anf.Call;
import runar.compiler.ir.anf.CheckPreimage;
import runar.compiler.ir.anf.DeserializeState;
import runar.compiler.ir.anf.GetStateScript;
import runar.compiler.ir.anf.If;
import runar.compiler.ir.anf.LoadConst;
import runar.compiler.ir.anf.LoadParam;
import runar.compiler.ir.anf.LoadProp;
import runar.compiler.ir.anf.Loop;
import runar.compiler.ir.anf.MethodCall;
import runar.compiler.ir.anf.UpdateProp;

/**
 * N-101: the scaffolding StatefulSmartContract lowering injects, re-derived for
 * {@code --ir} input.
 *
 * <p>{@code --ir} skips the frontend, so a program labelled (or, per N-087,
 * inferred) StatefulSmartContract could omit or fake the scaffolding ANF
 * lowering injects into every public method and compile to an anyone-can-spend
 * script: F-107's attack body compiled to {@code 76767b8777}. For each public
 * method this re-derives what the frontend would inject (the TypeScript
 * reference is packages/runar-compiler/src/passes/stateful-scaffold.ts):
 * the prologue ({@code assert(checkPreimage(txPreimage))}, the sighash-type
 * assert and, when the contract has mutable properties, deserialize_state),
 * free user code, then, when the method mutates state or declares outputs,
 * the continuation (the {@code _newAmount} floor in the single-output form,
 * the change output and the hashOutputs comparison over every output in
 * order). It refuses the program, with the diagnostics all seven tiers share
 * (conformance/negatives/ir-stateful-scaffold-cases.json), when (1) the
 * auto-injected parameters, (2) the prologue or (3) the continuation differ,
 * or (4) a scaffolding binding, or an output the continuation commits to, is
 * bound more than once or shares a property or parameter name, or (5) a name
 * the method or a private method it reaches uses can take or drop one of those
 * values.
 */
public final class StatefulScaffold {

    private static final int SIGHASH_DEFAULT = 0x41;

    private StatefulScaffold() {}

    private static final class Emitter {
        final Set<String> taken;
        final int[] counter;
        final List<AnfBinding> out = new ArrayList<>();

        Emitter(Set<String> taken, int[] counter) {
            this.taken = taken;
            this.counter = counter;
        }

        String emit(AnfValue v) {
            String name;
            do {
                name = "$scaffold" + counter[0]++;
            } while (taken.contains(name));
            out.add(new AnfBinding(name, v, null));
            return name;
        }

        Emitter sub() {
            return new Emitter(taken, counter);
        }
    }

    private static void prologue(Emitter e, int sighashMode, boolean hasMutableState) {
        String pre = e.emit(new LoadParam("txPreimage"));
        String check = e.emit(new CheckPreimage(pre, sighashMode == SIGHASH_DEFAULT ? null : sighashMode));
        e.emit(new Assert(check));
        String p2 = e.emit(new LoadParam("txPreimage"));
        String typ = e.emit(new Call("extractSigHashType", List.of(p2)));
        String want = e.emit(new LoadConst(new BigIntConst(BigInteger.valueOf(sighashMode))));
        e.emit(new Assert(e.emit(new BinOp("===", typ, want, null))));
        if (hasMutableState) {
            String p3 = e.emit(new LoadParam("txPreimage"));
            e.emit(new DeserializeState(p3));
        }
    }

    /**
     * N-038: whether a method's continuation commits (and its ABI takes) the
     * change output. Under a SIGHASH_SINGLE base BIP-143 commits hashOutputs to
     * hash256(output[inputIndex]) only, so the change output is not committed
     * and the method takes no {@code _changePKH} / {@code _changeAmount}.
     */
    public static boolean includesChange(boolean needsChange, Integer sighashType) {
        int mode = sighashType == null ? SIGHASH_DEFAULT : sighashType;
        return needsChange && (mode & 0x1f) != 0x03;
    }

    /**
     * Whether a public stateful method produces a continuation (mutates state
     * or declares outputs, at any depth and through private method calls). The
     * artifact's {@code isTerminal} is its negation.
     */
    public static boolean hasContinuation(List<AnfMethod> methods, AnfMethod method) {
        return shape(methods, method)[0];
    }

    /** D25: {@code sha256(extractOutpoint(txPreimage))} (stateful-scaffold.ts {@code emitOutpointBinding}). */
    private static String outpointBinding(Emitter e) {
        String pre = e.emit(new LoadParam("txPreimage"));
        String outpoint = e.emit(new Call("extractOutpoint", List.of(pre)));
        return e.emit(new Call("sha256", List.of(outpoint)));
    }

    private static void continuation(Emitter e, boolean needsChange, boolean includesChange, List<String> stateRefs,
            List<String> dataRefs, boolean bindsOutpoint) {
        if (!needsChange) return;
        if (stateRefs.isEmpty()) {
            String p = e.emit(new LoadParam("txPreimage"));
            String amount = e.emit(new Call("extractAmount", List.of(p)));
            String na = e.emit(new LoadParam("_newAmount"));
            e.emit(new Assert(e.emit(new BinOp(">=", na, amount, null))));
        }
        // N-038: no change segment under a SIGHASH_SINGLE base.
        String change = null;
        if (includesChange) {
            String pkh = e.emit(new LoadParam("_changePKH"));
            String amt = e.emit(new LoadParam("_changeAmount"));
            String zero = e.emit(new LoadConst(new BigIntConst(BigInteger.ZERO)));
            String nonZero = e.emit(new BinOp("!==", amt, zero, null));
            Emitter thenE = e.sub();
            thenE.emit(new Call("buildChangeOutput", List.of(pkh, amt)));
            Emitter elseE = e.sub();
            elseE.emit(new LoadConst(new BytesConst("")));
            change = e.emit(new If(nonZero, thenE.out, elseE.out));
        }
        String acc;
        if (!stateRefs.isEmpty()) {
            acc = stateRefs.get(0);
            for (String r : stateRefs.subList(1, stateRefs.size())) acc = e.emit(new Call("cat", List.of(acc, r)));
        } else {
            // D25: a 'bind' contract's auto-continuation records the spent outpoint.
            if (bindsOutpoint) {
                String h = outpointBinding(e);
                e.emit(new UpdateProp(ContinuationBinding.TWIN_BINDING_FIELD, h));
            }
            String script = e.emit(new GetStateScript());
            String p = e.emit(new LoadParam("txPreimage"));
            String na = e.emit(new LoadParam("_newAmount"));
            acc = e.emit(new Call("computeStateOutput", List.of(p, script, na)));
        }
        for (String r : dataRefs) acc = e.emit(new Call("cat", List.of(acc, r)));
        if (change != null) acc = e.emit(new Call("cat", List.of(acc, change)));
        String hash = e.emit(new Call("hash256", List.of(acc)));
        String p = e.emit(new LoadParam("txPreimage"));
        String outHash = e.emit(new Call("extractOutputHash", List.of(p)));
        String eq = e.emit(new BinOp("===", hash, outHash, "bytes"));
        e.emit(new Assert(eq, true));
    }

    private static List<List<AnfBinding>> nested(AnfValue v) {
        List<List<AnfBinding>> out = new ArrayList<>();
        if (v instanceof If iff) {
            if (iff.thenBranch() != null) out.add(iff.thenBranch());
            if (iff.elseBranch() != null) out.add(iff.elseBranch());
        } else if (v instanceof Loop loop && loop.body() != null) {
            out.add(loop.body());
        }
        return out;
    }

    private static boolean isStateOutput(AnfValue v) {
        return v instanceof AddOutput || v instanceof AddRawOutput;
    }

    private static boolean contains(List<AnfBinding> bindings, boolean state) {
        for (AnfBinding b : bindings) {
            if (state ? isStateOutput(b.value()) : b.value() instanceof AddDataOutput) return true;
            for (List<AnfBinding> n : nested(b.value())) if (contains(n, state)) return true;
        }
        return false;
    }

    /**
     * F-0987: the kind of the first output intrinsic inside a loop body, at any
     * depth, or null. The continuation commits to top-level and if-arm outputs
     * only, so this is the source validator's R-127 rule, re-derived for
     * {@code --ir}. (An output reached through a method_call is refused by
     * stack lowering.)
     */
    private static String loopBodyOutput(List<AnfBinding> bindings, boolean inLoop) {
        for (AnfBinding b : bindings) {
            AnfValue v = b.value();
            if (inLoop && (isStateOutput(v) || v instanceof AddDataOutput)) return v.kind();
            for (List<AnfBinding> n : nested(v)) {
                String hit = loopBodyOutput(n, inLoop || v instanceof Loop);
                if (hit != null) return hit;
            }
        }
        return null;
    }

    /**
     * F-0987 sibling: the first {@code if} arm, at any depth, whose value does not commit to its
     * outputs. The continuation commits to an output-carrying {@code if} through the value
     * of the arm that ran, so ANF lowering ends each arm with the left-to-right cat of
     * its outputs (state, then data; a nested output-carrying {@code if} counts once), or
     * with empty bytes when it has none. Any other last binding leaves an output
     * uncommitted. A name in that chain must be bound once in the arm and must not be
     * a property, a parameter or any name made before the arm: a reader of that name
     * would otherwise take the output in its place. Names made inside an earlier {@code if}
     * or loop count, because lowering can leave their slots (`results`, loop bodies).
     * Returns {arm, name of the if}, or null.
     */
    private static String[] uncommittedArm(List<AnfBinding> bindings, Set<String> inScope) {
        Set<String> taken = new HashSet<>(inScope);
        for (AnfBinding b : bindings) {
            if (b.value() instanceof If iff && (contains(List.of(b), true) || contains(List.of(b), false))) {
                if (!armCommitsItsOutputs(iff.thenBranch(), taken)) return new String[] {"then", b.name()};
                if (!armCommitsItsOutputs(iff.elseBranch(), taken)) return new String[] {"else", b.name()};
            }
            for (List<AnfBinding> n : nested(b.value())) {
                String[] hit = uncommittedArm(n, taken);
                if (hit != null) return hit;
            }
            Map<String, Integer> made = new HashMap<>();
            collectNames(List.of(b), made);
            taken.addAll(made.keySet());
        }
        return null;
    }

    private static boolean armCommitsItsOutputs(List<AnfBinding> arm, Set<String> taken) {
        if (arm == null || arm.isEmpty()) return false;
        List<AnfBinding> outputs = new ArrayList<>();
        List<AnfBinding> data = new ArrayList<>();
        for (AnfBinding b : arm) {
            if (contains(List.of(b), true)) outputs.add(b);
            else if (contains(List.of(b), false)) data.add(b);
        }
        outputs.addAll(data);
        AnfBinding last = arm.get(arm.size() - 1);
        if (outputs.isEmpty()) {
            return last.value() instanceof LoadConst lc && lc.value() instanceof BytesConst bc && bc.hex().isEmpty();
        }
        List<AnfBinding> chain = arm.subList(arm.size() - (outputs.size() - 1), arm.size());
        String acc = outputs.get(0).name();
        for (int i = 0; i < chain.size(); i++) {
            if (!(chain.get(i).value() instanceof Call c) || !"cat".equals(c.func())
                    || !List.of(acc, outputs.get(i + 1).name()).equals(c.args())) {
                return false;
            }
            acc = chain.get(i).name();
        }
        if (!last.name().equals(acc)) return false;
        Map<String, Integer> counts = new HashMap<>();
        collectNames(arm, counts);
        List<AnfBinding> checked = new ArrayList<>(outputs);
        checked.addAll(chain);
        for (AnfBinding b : checked) {
            Map<String, Integer> inner = new HashMap<>();
            for (List<AnfBinding> n : nested(b.value())) collectNames(n, inner);
            if (counts.getOrDefault(b.name(), 0) - inner.getOrDefault(b.name(), 0) != 1 || taken.contains(b.name())) return false;
        }
        return true;
    }

    /**
     * The frontend's side-effect summary, read off the IR (update_prop is a
     * state mutation, add_output / add_raw_output a state output,
     * add_data_output a data output) at any depth and through method_calls to
     * private methods. Returns {needsChange, needsNewAmount}.
     */
    private static boolean[] shape(List<AnfMethod> methods, AnfMethod method) {
        Map<String, AnfMethod> privates = new HashMap<>();
        for (AnfMethod m : methods) {
            if (!m.isPublic() && !"constructor".equals(m.name())) privates.put(m.name(), m);
        }
        boolean[] fx = new boolean[3];
        Set<String> visited = new HashSet<>();
        walkEffects(method.body(), privates, visited, fx);
        boolean mutates = fx[0], state = fx[1], data = fx[2];
        return new boolean[] {mutates || state || data, (mutates || data) && !state};
    }

    private static void walkEffects(List<AnfBinding> bindings, Map<String, AnfMethod> privates, Set<String> visited, boolean[] fx) {
        for (AnfBinding b : bindings) {
            AnfValue v = b.value();
            if (v instanceof UpdateProp) fx[0] = true;
            else if (isStateOutput(v)) fx[1] = true;
            else if (v instanceof AddDataOutput) fx[2] = true;
            else if (v instanceof MethodCall mc) {
                AnfMethod target = privates.get(mc.method());
                if (target != null && visited.add(target.name())) walkEffects(target.body(), privates, visited, fx);
            }
            for (List<AnfBinding> n : nested(v)) walkEffects(n, privates, visited, fx);
        }
    }

    private static String describe(AnfValue v) {
        if (v instanceof LoadParam lp) return "load_param " + lp.name();
        if (v instanceof LoadConst lc) {
            if (lc.value() instanceof BytesConst bc) return "load_const \"" + bc.hex() + "\"";
            if (lc.value() instanceof BigIntConst bi) return "load_const " + bi.value();
        }
        if (v instanceof Call c) return "call " + c.func();
        if (v instanceof BinOp op) return "bin_op " + op.op();
        return v.kind();
    }

    private static String normType(String t) {
        return t == null || t.isEmpty() ? null : t;
    }

    private static final class Matcher {
        final Map<String, String> map = new HashMap<>();
        final Set<String> mapped = new HashSet<>();

        boolean ref(String e, String a) {
            return map.containsKey(e) ? Objects.equals(map.get(e), a) : Objects.equals(e, a);
        }

        boolean binding(AnfBinding exp, AnfBinding act) {
            AnfValue e = exp.value();
            AnfValue a = act.value();
            boolean ok;
            if (e instanceof LoadParam el && a instanceof LoadParam al) {
                ok = el.name().equals(al.name());
            } else if (e instanceof LoadConst ec && a instanceof LoadConst ac) {
                if (ec.value() instanceof BigIntConst eb) {
                    ok = ac.value() instanceof BigIntConst ab && eb.value().equals(ab.value());
                } else {
                    ok = ac.value() instanceof BytesConst ab && ((BytesConst) ec.value()).hex().equals(ab.hex());
                }
            } else if (e instanceof CheckPreimage ec && a instanceof CheckPreimage ac) {
                int ef = ec.sighashFlag() == null || ec.sighashFlag() == 0 ? SIGHASH_DEFAULT : ec.sighashFlag();
                int af = ac.sighashFlag() == null || ac.sighashFlag() == 0 ? SIGHASH_DEFAULT : ac.sighashFlag();
                ok = ref(ec.preimage(), ac.preimage()) && ef == af;
            } else if (e instanceof Assert ea && a instanceof Assert aa) {
                ok = ref(ea.value(), aa.value());
            } else if (e instanceof Call ec && a instanceof Call ac) {
                List<String> aargs = ac.args() == null ? List.of() : ac.args();
                ok = ec.func().equals(ac.func()) && ec.args().size() == aargs.size();
                for (int i = 0; ok && i < aargs.size(); i++) ok = ref(ec.args().get(i), aargs.get(i));
            } else if (e instanceof BinOp eb && a instanceof BinOp ab) {
                ok = eb.op().equals(ab.op()) && ref(eb.left(), ab.left()) && ref(eb.right(), ab.right())
                    && Objects.equals(normType(eb.resultType()), normType(ab.resultType()));
            } else if (e instanceof DeserializeState ed && a instanceof DeserializeState ad) {
                ok = ref(ed.preimage(), ad.preimage());
            } else if (e instanceof UpdateProp eu && a instanceof UpdateProp au) {
                ok = eu.name().equals(au.name()) && ref(eu.value(), au.value());
            } else if (e instanceof GetStateScript && a instanceof GetStateScript) {
                ok = true;
            } else if (e instanceof If ei && a instanceof If ai) {
                List<AnfBinding> at = ai.thenBranch() == null ? List.of() : ai.thenBranch();
                List<AnfBinding> ae = ai.elseBranch() == null ? List.of() : ai.elseBranch();
                ok = ref(ei.cond(), ai.cond()) && (ai.results() == null || ai.results().isEmpty())
                    && sequence(ei.thenBranch(), at) == -1 && sequence(ei.elseBranch(), ae) == -1;
            } else {
                ok = false;
            }
            if (!ok || mapped.contains(act.name())) return false;
            map.put(exp.name(), act.name());
            mapped.add(act.name());
            return true;
        }

        /** Index of the first binding that differs (a missing one included), or -1. */
        int sequence(List<AnfBinding> exp, List<AnfBinding> act) {
            for (int i = 0; i < exp.size(); i++) {
                if (i >= act.size() || !binding(exp.get(i), act.get(i))) return i;
            }
            return act.size() == exp.size() ? -1 : exp.size();
        }
    }

    private static void collectNames(List<AnfBinding> bindings, Map<String, Integer> counts) {
        for (AnfBinding b : bindings) {
            counts.merge(b.name(), 1, Integer::sum);
            if (b.value() instanceof If iff && iff.results() != null) {
                for (String r : iff.results()) counts.merge(r, 1, Integer::sum);
            }
            if (b.value() instanceof Loop loop && loop.iterVar() != null && !loop.iterVar().isEmpty()) {
                counts.merge(loop.iterVar(), 1, Integer::sum);
            }
            for (List<AnfBinding> n : nested(b.value())) collectNames(n, counts);
        }
    }

    /** The private methods {@code method} reaches through method_calls, each once, in call order. */
    private static List<AnfMethod> reachedMethods(List<AnfMethod> methods, AnfMethod method) {
        Map<String, AnfMethod> privates = new HashMap<>();
        for (AnfMethod m : methods) {
            if (!m.isPublic() && !"constructor".equals(m.name())) privates.put(m.name(), m);
        }
        Map<String, AnfMethod> reached = new LinkedHashMap<>();
        walkReached(method.body(), privates, reached);
        return new ArrayList<>(reached.values());
    }

    private static void walkReached(List<AnfBinding> bindings, Map<String, AnfMethod> privates, Map<String, AnfMethod> reached) {
        for (AnfBinding b : bindings) {
            if (b.value() instanceof MethodCall mc) {
                AnfMethod target = privates.get(mc.method());
                if (target != null && reached.putIfAbsent(target.name(), target) == null) {
                    walkReached(target.body(), privates, reached);
                }
            }
            for (List<AnfBinding> n : nested(b.value())) walkReached(n, privates, reached);
        }
    }

    /** Every output, and every binding that concatenates the outputs of an if arm. */
    private static void collectOutputNames(List<AnfBinding> bindings, boolean inArm, Set<String> names) {
        int outputs = 0;
        for (AnfBinding b : bindings) {
            if (contains(List.of(b), true) || contains(List.of(b), false)) {
                outputs++;
                names.add(b.name());
            }
        }
        if (inArm && outputs > 1) {
            for (AnfBinding b : bindings.subList(bindings.size() - (outputs - 1), bindings.size())) names.add(b.name());
        }
        for (AnfBinding b : bindings) {
            for (List<AnfBinding> n : nested(b.value())) collectOutputNames(n, b.value() instanceof If, names);
        }
    }

    /**
     * F-0987: the first place, in the method or a private method it reaches, that
     * could make stack lowering take another value for a committed one, or drop it.
     * Lowering finds every value by name on one stack, and inlines private methods
     * onto it. So a committed name must be plain (a hidden caller slot is called
     * {@code <name>#...}, an implicit one starts with {@code _}), and no parameter, loop
     * variable, {@code if} result or load_param / load_prop may use it. A method_call
     * drops the slot its object names, so that object must be an {@literal @}this binding.
     * A private method's own bindings may share a committed name, as the frontends'
     * {@code t<N>} do: lowering hides the caller's slot during the call (X-0004).
     */
    private static String slotCaptureProblem(AnfMethod method, List<AnfMethod> reached, Set<String> committed) {
        for (String n : committed) {
            if (!n.matches("[A-Za-z][A-Za-z0-9_]*")) {
                return "commits to '" + n + "', a name that is not a letter followed by letters, digits or underscores";
            }
        }
        List<AnfMethod> all = new ArrayList<>();
        all.add(method);
        all.addAll(reached);
        for (AnfMethod m : all) {
            Set<String> values = new HashSet<>();
            if (m.params() != null) {
                for (AnfParam p : m.params()) {
                    String hit = captures(m, committed, "a parameter", p.name());
                    if (hit != null) return hit;
                    values.add(p.name());
                }
            }
            Set<String> thisRefs = new HashSet<>();
            classifyNames(m.body(), values, thisRefs);
            thisRefs.removeAll(values);
            String hit = findCapture(m, m.body(), committed, thisRefs);
            if (hit != null) return hit;
        }
        return null;
    }

    private static String captures(AnfMethod m, Set<String> committed, String what, String name) {
        int hash = name == null ? -1 : name.indexOf('#');
        if (!committed.contains(hash < 0 ? name : name.substring(0, hash))) return null;
        return "uses '" + name + "' as " + what + " in '" + m.name() + "', but an output or an injected binding has"
            + " that name: values are found by name, so one could stand in for the other";
    }

    private static void classifyNames(List<AnfBinding> bindings, Set<String> values, Set<String> thisRefs) {
        for (AnfBinding b : bindings) {
            boolean isThis = b.value() instanceof LoadConst lc && lc.value() instanceof BytesConst bc && "@this".equals(bc.hex());
            (isThis ? thisRefs : values).add(b.name());
            if (b.value() instanceof Loop loop) values.add(loop.iterVar());
            if (b.value() instanceof If iff && iff.results() != null) values.addAll(iff.results());
            for (List<AnfBinding> n : nested(b.value())) classifyNames(n, values, thisRefs);
        }
    }

    private static String findCapture(AnfMethod m, List<AnfBinding> bindings, Set<String> committed, Set<String> thisRefs) {
        for (AnfBinding b : bindings) {
            String hit = null;
            if (b.value() instanceof Loop loop) {
                hit = captures(m, committed, "a loop variable", loop.iterVar());
            } else if (b.value() instanceof If iff && iff.results() != null) {
                for (String r : iff.results()) {
                    if (hit == null) hit = captures(m, committed, "an if result", r);
                }
            } else if (b.value() instanceof LoadParam lp) {
                hit = captures(m, committed, "a load_param name", lp.name());
            } else if (b.value() instanceof LoadProp lp) {
                hit = captures(m, committed, "a load_prop name", lp.name());
            } else if (b.value() instanceof MethodCall mc && !thisRefs.contains(mc.object())) {
                hit = "has a method_call in '" + m.name() + "' on object '" + mc.object()
                    + "', which is not bound to @this only: the call drops the value of that name";
            }
            if (hit != null) return hit;
            for (List<AnfBinding> n : nested(b.value())) {
                hit = findCapture(m, n, committed, thisRefs);
                if (hit != null) return hit;
            }
        }
        return null;
    }

    private static RuntimeException scaffold(String method, String detail) {
        return new RuntimeException("IR validation: stateful method '" + method
            + "' does not carry the scaffolding StatefulSmartContract lowering injects: " + detail);
    }

    private static void preorder(List<AnfBinding> bindings, List<AnfBinding> out) {
        for (AnfBinding b : bindings) {
            out.add(b);
            for (List<AnfBinding> n : nested(b.value())) preorder(n, out);
        }
    }

    static void check(List<AnfProperty> props, List<AnfMethod> methods) {
        boolean hasMutable = props.stream().anyMatch(p -> !p.readonly());
        Set<String> propNames = new HashSet<>();
        for (AnfProperty p : props) propNames.add(p.name());
        boolean bindsOutpoint = propNames.contains(ContinuationBinding.TWIN_BINDING_FIELD);

        for (AnfMethod m : methods) {
            if (!m.isPublic() || "constructor".equals(m.name())) continue;
            // (0) F-0987: no output the continuation cannot commit to.
            String loopOutput = loopBodyOutput(m.body(), false);
            if (loopOutput != null) {
                throw new RuntimeException("IR validation: stateful method '" + m.name() + "' declares " + loopOutput
                    + " inside a loop body: a loop body lowers into its own scope, so the state continuation never"
                    + " commits to that output");
            }
            Set<String> inScope = new HashSet<>(propNames);
            for (AnfParam p : m.params()) inScope.add(p.name());
            String[] arm = uncommittedArm(m.body(), inScope);
            if (arm != null) {
                throw new RuntimeException("IR validation: stateful method '" + m.name() + "' declares outputs in an if"
                    + " arm whose value does not commit to them: the " + arm[0] + " arm of '" + arm[1] + "' must end with"
                    + " the concatenation of its outputs (state outputs, then data outputs), or with empty bytes when it"
                    + " declares none; each name in that chain must be bound once, and be used by no property, parameter"
                    + " or earlier binding");
            }
            boolean[] shape = shape(methods, m);
            boolean needsChange = shape[0];
            boolean needsNewAmount = shape[1];
            boolean includesChange = includesChange(needsChange, m.sighashType());

            // (1) the parameters, contiguous and once each.
            List<String[]> required = new ArrayList<>();
            if (includesChange) {
                required.add(new String[] {"_changePKH", "Ripemd160"});
                required.add(new String[] {"_changeAmount", "bigint"});
            }
            if (needsNewAmount) required.add(new String[] {"_newAmount", "bigint"});
            required.add(new String[] {"txPreimage", "SigHashPreimage"});
            List<AnfParam> params = m.params();
            int start = -1;
            for (int i = 0; i < params.size(); i++) {
                if (params.get(i).name().equals(required.get(0)[0])) {
                    start = i;
                    break;
                }
            }
            boolean paramsOk = start >= 0;
            for (int i = 0; paramsOk && i < required.size(); i++) {
                String[] r = required.get(i);
                int count = 0;
                for (AnfParam p : params) if (p.name().equals(r[0])) count++;
                paramsOk = start + i < params.size() && params.get(start + i).name().equals(r[0])
                    && r[1].equals(params.get(start + i).type()) && count == 1;
            }
            if (!paramsOk) {
                List<String> listed = new ArrayList<>();
                for (String[] r : required) listed.add(r[0] + ": " + r[1]);
                throw new RuntimeException("IR validation: stateful method '" + m.name()
                    + "' must declare the auto-injected parameters (" + String.join(", ", listed)
                    + ") contiguously and once each, as StatefulSmartContract lowering does");
            }

            Map<String, Integer> counts = new HashMap<>();
            collectNames(m.body(), counts);
            int[] counter = {0};
            Matcher match = new Matcher();

            // (2) the prologue.
            Emitter pro = new Emitter(counts.keySet(), counter);
            prologue(pro, m.sighashType() == null ? SIGHASH_DEFAULT : m.sighashType(), hasMutable);
            List<AnfBinding> body = m.body();
            List<AnfBinding> head = body.subList(0, Math.min(pro.out.size(), body.size()));
            int pi = match.sequence(pro.out, head);
            if (pi != -1) throw scaffold(m.name(), "prologue binding " + pi + " must be " + describe(pro.out.get(pi).value()));

            // (3) the continuation, over the outputs the method's own top-level
            // bindings declare (an `if` counts once, as a state output when
            // either arm holds one, else as a data output), in order.
            List<AnfBinding> rest = body.subList(pro.out.size(), body.size());
            List<AnfBinding> stateOut = new ArrayList<>();
            List<AnfBinding> dataOut = new ArrayList<>();
            for (AnfBinding b : rest) {
                AnfValue v = b.value();
                if (isStateOutput(v)) {
                    stateOut.add(b);
                } else if (v instanceof AddDataOutput) {
                    dataOut.add(b);
                } else if (v instanceof If) {
                    if (nested(v).stream().anyMatch(n -> contains(n, true))) stateOut.add(b);
                    else if (nested(v).stream().anyMatch(n -> contains(n, false))) dataOut.add(b);
                }
            }
            List<String> stateRefs = new ArrayList<>();
            for (AnfBinding b : stateOut) stateRefs.add(b.name());
            List<String> dataRefs = new ArrayList<>();
            for (AnfBinding b : dataOut) dataRefs.add(b.name());
            Emitter tail = new Emitter(counts.keySet(), counter);
            continuation(tail, needsChange, includesChange, stateRefs, dataRefs, bindsOutpoint);
            int offset = rest.size() - tail.out.size();
            for (int i = 0; i < tail.out.size(); i++) {
                if (offset + i < 0 || !match.binding(tail.out.get(i), rest.get(offset + i))) {
                    throw scaffold(m.name(), "continuation binding " + i + " must be " + describe(tail.out.get(i).value()));
                }
            }

            // (4) unique, unshadowed names for what the scaffolding binds or
            // commits to. A binding's own arms may reuse its name (an
            // output-carrying `if` is named after its arm's last binding).
            Set<String> paramNames = new HashSet<>();
            for (AnfParam p : params) paramNames.add(p.name());
            List<AnfBinding> checked = new ArrayList<>();
            preorder(head, checked);
            if (offset >= 0) preorder(rest.subList(offset, rest.size()), checked);
            checked.addAll(stateOut);
            checked.addAll(dataOut);
            for (AnfBinding b : checked) {
                Map<String, Integer> inner = new HashMap<>();
                for (List<AnfBinding> n : nested(b.value())) collectNames(n, inner);
                int outside = counts.getOrDefault(b.name(), 0) - inner.getOrDefault(b.name(), 0);
                if (outside != 1 || propNames.contains(b.name()) || paramNames.contains(b.name())) {
                    throw new RuntimeException("IR validation: stateful method '" + m.name() + "' must bind '"
                        + b.name() + "' exactly once, under a name no property or parameter uses: the injected"
                        + " scaffolding binds it or the continuation commits to it");
                }
            }

            // (5) nothing else the method lowers can take or drop those values.
            Set<String> committed = new LinkedHashSet<>();
            for (AnfBinding b : checked) committed.add(b.name());
            collectOutputNames(m.body(), false, committed);
            String problem = slotCaptureProblem(m, reachedMethods(methods, m), committed);
            if (problem != null) {
                throw new RuntimeException("IR validation: stateful method '" + m.name() + "' " + problem);
            }
        }
    }

    // ---------------------------------------------------------------------
    // D25: the --ir check of the contract-level continuation binding
    // ---------------------------------------------------------------------

    /** D25: the shared --ir diagnostic for a continuation that is not bound to its input. */
    public static String irUnboundContinuationMessage(String detail) {
        return "IR validation: StatefulSmartContract continuation is not bound to its input (twin-input theft): "
            + detail;
    }

    private static boolean isZeroHash(runar.compiler.ir.anf.ConstValue v) {
        return v instanceof BytesConst b && "00".repeat(32).equals(b.hex());
    }

    /**
     * D25 ({@code assertIrContinuationBinding}): an {@code --ir} program must
     * carry the binding the frontend would give it. Without the hidden
     * {@code _spentOutpointHash} field, a program with an auto-continuation
     * method must commit every continuation under a SINGLE base, from
     * auto-continuation methods only. With the field, it must be the LAST
     * property, mutable, {@code Sha256}, zero at deploy, and every
     * {@code add_output} must carry {@code sha256(extractOutpoint(txPreimage))}
     * as its last state value (the auto-continuation's write is checked with
     * the rest of the continuation by {@link #check}).
     */
    static void checkContinuationBinding(List<AnfProperty> props, List<AnfMethod> methods) {
        String field = ContinuationBinding.TWIN_BINDING_FIELD;
        boolean bindsOutpoint = props.stream().anyMatch(p -> field.equals(p.name()));
        if (bindsOutpoint) {
            AnfProperty last = props.get(props.size() - 1);
            if (!field.equals(last.name()) || last.readonly() || !"Sha256".equals(last.type())
                    || !isZeroHash(last.initialValue())) {
                throw new RuntimeException(irUnboundContinuationMessage("'" + field
                    + "' must be the last property, mutable, of type Sha256, with initial value 32 zero bytes"));
            }
            for (AnfMethod m : methods) {
                Map<String, AnfValue> byName = new HashMap<>();
                List<AnfBinding> all = new ArrayList<>();
                preorder(m.body(), all);
                for (AnfBinding b : all) byName.put(b.name(), b.value());
                for (AnfBinding b : all) {
                    if (!(b.value() instanceof AddOutput ao)) continue;
                    List<String> sv = ao.stateValues() == null ? List.of() : ao.stateValues();
                    String pre = callArg(byName, callArg(byName, sv.isEmpty() ? null : sv.get(sv.size() - 1), "sha256"),
                        "extractOutpoint");
                    AnfValue v = pre == null ? null : byName.get(pre);
                    if (!(v instanceof LoadParam lp) || !"txPreimage".equals(lp.name())) {
                        throw new RuntimeException(irUnboundContinuationMessage("method '" + m.name()
                            + "': every add_output must carry sha256(extractOutpoint(txPreimage)) as its last state value"));
                    }
                }
            }
            return;
        }
        List<AnfMethod> continuing = new ArrayList<>();
        boolean anyAuto = false;
        for (AnfMethod m : methods) {
            if (!m.isPublic() || "constructor".equals(m.name())) continue;
            boolean[] sh = shape(methods, m);
            if (!sh[0]) continue;
            continuing.add(m);
            anyAuto |= sh[1];
        }
        if (!anyAuto) return;
        for (AnfMethod m : continuing) {
            int mode = m.sighashType() == null ? SIGHASH_DEFAULT : m.sighashType();
            boolean single = (mode & 0x1f) == 0x03;
            if (!shape(methods, m)[1] || !single) {
                throw new RuntimeException(irUnboundContinuationMessage("method '" + m.name()
                    + "': a program with an auto-continuation method and no '" + field
                    + "' field must commit every continuation under a SIGHASH_SINGLE base, from auto-continuation"
                    + " methods only"));
            }
        }
    }

    /** The single argument of {@code r} when it is a one-arg call of {@code func}, else null. */
    private static String callArg(Map<String, AnfValue> byName, String r, String func) {
        AnfValue v = r == null ? null : byName.get(r);
        return v instanceof Call c && c.func().equals(func) && c.args() != null && c.args().size() == 1
            ? c.args().get(0) : null;
    }
}
