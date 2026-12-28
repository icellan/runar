package runar.compiler.passes;

import java.util.ArrayDeque;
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
import runar.compiler.ir.anf.If;
import runar.compiler.ir.anf.Loop;
import runar.compiler.ir.anf.MethodCall;
import runar.compiler.ir.anf.UpdateProp;
import runar.compiler.ir.ast.ArrayLiteralExpr;
import runar.compiler.ir.ast.AssignmentStatement;
import runar.compiler.ir.ast.BinaryExpr;
import runar.compiler.ir.ast.CallExpr;
import runar.compiler.ir.ast.DecrementExpr;
import runar.compiler.ir.ast.ContractNode;
import runar.compiler.ir.ast.Expression;
import runar.compiler.ir.ast.ExpressionStatement;
import runar.compiler.ir.ast.ForStatement;
import runar.compiler.ir.ast.Identifier;
import runar.compiler.ir.ast.IfStatement;
import runar.compiler.ir.ast.IncrementExpr;
import runar.compiler.ir.ast.IndexAccessExpr;
import runar.compiler.ir.ast.MemberExpr;
import runar.compiler.ir.ast.MethodNode;
import runar.compiler.ir.ast.ParentClass;
import runar.compiler.ir.ast.PropertyAccessExpr;
import runar.compiler.ir.ast.PropertyNode;
import runar.compiler.ir.ast.ReturnStatement;
import runar.compiler.ir.ast.Statement;
import runar.compiler.ir.ast.TernaryExpr;
import runar.compiler.ir.ast.UnaryExpr;
import runar.compiler.ir.ast.VariableDeclStatement;
import runar.compiler.ir.ast.Visibility;

/**
 * #199 (warning) and D18 (error): where a StatefulSmartContract's satoshis can
 * go. Port of {@code packages/runar-compiler/src/passes/continuation-rules.ts}
 * (see its header for the full rationale). Both rules read the transitive
 * continuation predicates {@link AnfLower} injects the continuation from
 * ({@code methodMutatesState}, {@code methodHasAddOutput} = addOutput OR
 * addRawOutput, {@code methodHasAddDataOutput}). AnfLower is wire-format gated
 * and its AST descent helpers are private, so D18's per-path analysis
 * ({@link SourcePaths}) lives here, with {@code exprHasAddOutput}'s callee
 * matching restricted to addOutput.
 */
public final class ContinuationRules {

    private ContinuationRules() {}

    /** #199: the shared warning text. */
    public static String releaseTrapMessage(String contract) {
        return "contract '" + contract + "' has no terminal method and no public method that calls "
            + "addOutput/addRawOutput; its satoshis can never leave instances of '" + contract + "'";
    }

    /** D18: the shared error text. */
    public static String droppedContinuationMessage(String method) {
        return "method '" + method + "' writes contract state on a path that reaches no addOutput(): a method "
            + "that declares its own outputs (addOutput/addRawOutput) gets no auto-injected continuation, "
            + "so on that path the state write would be lost and the contract's satoshis would leave with "
            + "the spend. Add this.addOutput(satoshis, ...) on every path that writes state, or stop "
            + "writing state on a path meant to end the contract";
    }

    /** D27: the shared error text (D18's sibling, same family). */
    public static String deadStateWriteMessage(String method) {
        return "method '" + method + "' writes contract state after the last addOutput() on a path: a method that declares its own "
            + "outputs (addOutput/addRawOutput) commits only the values passed to its addOutput() calls, so on that path the "
            + "write never reaches the chain and a caller that tracks the final state builds a continuation the script "
            + "refuses. Pass the new value to addOutput(...) instead, or remove the write";
    }

    /** F-0163: the shared error text. */
    public static String unboundOutputMessage(String method) {
        return "method '" + method + "' declares a raw or data output on a path that reaches no addOutput(): such an output does "
            + "not name the input it pays for, so two UTXOs of the contract spent in one transaction would both be satisfied "
            + "by ONE output and the other input's value would leave as anyone's change (twin-input theft). Pay out in a "
            + "method under @sighash SINGLE|FORKID whose only output carries the full input value, or end the contract in a "
            + "method that declares no outputs and checks a signature. Calling addOutput() on the path fixes it only in a "
            + "contract that also has a method with a compiler-made continuation";
    }

    /** F-0163: the shared error text for a SINGLE method whose output another method can also claim. */
    public static String aliasedOutputMessage(String method, String sibling) {
        return "method '" + method + "' pays out under SIGHASH_SINGLE, but method '" + sibling + "' declares a raw or data output under "
            + "another sighash mode: two UTXOs of the contract spent in one transaction, one through each method, would both "
            + "be satisfied by ONE such output and the other input's value would leave as anyone's change (twin-input theft). "
            + "Put every method that declares a raw or data output under @sighash SINGLE|FORKID, or end the contract in a "
            + "method that declares no outputs and checks a signature";
    }

    /** Whether a method's sighash mode (null = the default) has a SIGHASH_SINGLE base. */
    private static boolean isSingle(Integer mode) {
        return mode != null && (mode & SighashDirective.BASE_TYPE_MASK) == SighashDirective.BASE_SINGLE;
    }

    /** D18 / D27 / F-0163 verdict of a method, in that order of precedence. */
    enum Verdict { NONE, DROPPED, DEAD_WRITE, UNBOUND_OUTPUT, ALIASED_OUTPUT }

    static Verdict verdict(int states) {
        if (dropped(states)) return Verdict.DROPPED;
        if (deadWrite(states)) return Verdict.DEAD_WRITE;
        return Verdict.NONE;
    }

    /**
     * D18 + D27, per path, in a method that declares a state output somewhere
     * (any addOutput / addRawOutput, so it gets no auto-continuation): DROPPED
     * when some path writes state without reaching an addOutput, else
     * DEAD_WRITE when some path writes state after its last addOutput; else
     * (F-0163) UNBOUND_OUTPUT when some path declares a raw or data output and
     * reaches no addOutput, or, in a SIGHASH_SINGLE method, ALIASED_OUTPUT when
     * there is an {@link #aliasingMethod}.
     */
    static Verdict continuationVerdict(MethodNode m, ContractNode contract) {
        if (!AnfLower.methodHasAddOutput(m, contract)) return Verdict.NONE;
        SourcePaths p = new SourcePaths(contract, false);
        p.prepare(m.body());
        Verdict v = verdict(p.exits(m.body()));
        if (v != Verdict.NONE) return v;
        SourcePaths u = new SourcePaths(contract, true);
        u.prepare(m.body());
        if (!dropped(u.exits(m.body()))) return Verdict.NONE;
        if (!isSingle(m.sighashType())) return Verdict.UNBOUND_OUTPUT;
        return aliasingMethod(contract) != null ? Verdict.ALIASED_OUTPUT : Verdict.NONE;
    }

    /**
     * F-0163: the first public method that declares a raw or data output without
     * a SIGHASH_SINGLE base, or null. Its input commits to the whole output list,
     * which can include a SINGLE method's output.
     */
    static String aliasingMethod(ContractNode contract) {
        SourcePaths u = new SourcePaths(contract, true);
        for (MethodNode m : contract.methods()) {
            if (m.visibility() != Visibility.PUBLIC || isSingle(m.sighashType())) continue;
            u.prepare(m.body());
            if (declaresUnbound(u.exits(m.body()))) return m.name();
        }
        return null;
    }

    // ------------------------------------------------------------------
    // Path states
    // ------------------------------------------------------------------
    //
    // A path state is three bits, W (state written), A (addOutput reached)
    // and D (state written since the path's last addOutput; D27); a set of the
    // eight possible states is an 8-bit mask (bit x set iff state x is live).
    // A write sets W|D, an addOutput sets A and clears D. Every call in an
    // expression runs; if unions its arms; a loop unions skipping it; a
    // private helper call composes the caller's states with the helper's exit
    // states (fallthrough + return) by then(): an addOutput in the helper
    // clears the caller's D.

    static final int W = 1;
    static final int A = 2;
    static final int D = 4;
    /** The single fresh path {0}. */
    static final int ZERO = 1;

    /** A state write on every live path: W|D. */
    static int write(int states) {
        int out = 0;
        for (int x = 0; x < 8; x++) if ((states >> x & 1) != 0) out |= 1 << (x | W | D);
        return out;
    }

    /** An addOutput on every live path: A set, D cleared. */
    static int addOutput(int states) {
        int out = 0;
        for (int x = 0; x < 8; x++) if ((states >> x & 1) != 0) out |= 1 << ((x | A) & ~D);
        return out;
    }

    /** A callee's exit state y run after the caller's x. */
    private static int then(int x, int y) {
        return ((x | y) & ~D) | ((y & A) != 0 ? (y & D) : ((x | y) & D));
    }

    /** {then(x, y) : x in states, y in exits}. */
    static int compose(int states, int exits) {
        int out = 0;
        for (int x = 0; x < 8; x++) {
            if ((states >> x & 1) == 0) continue;
            for (int y = 0; y < 8; y++) if ((exits >> y & 1) != 0) out |= 1 << then(x, y);
        }
        return out;
    }

    /** Some path wrote state (W) and reached no addOutput (not A). */
    static boolean dropped(int states) {
        for (int x = 0; x < 8; x++) if ((states >> x & 1) != 0 && (x & W) != 0 && (x & A) == 0) return true;
        return false;
    }

    /** F-0163 walk ({@code unbound}): some path declares a raw or data output (W). */
    static boolean declaresUnbound(int states) {
        for (int x = 0; x < 8; x++) if ((states >> x & 1) != 0 && (x & W) != 0) return true;
        return false;
    }

    /** D27: some path reached an addOutput (A) and wrote state after its last one (D). */
    static boolean deadWrite(int states) {
        for (int x = 0; x < 8; x++) if ((states >> x & 1) != 0 && (x & A) != 0 && (x & D) != 0) return true;
        return false;
    }

    /** Port of continuation-rules.ts SourcePaths over this tier's AST. */
    private static final class SourcePaths {
        private record Flow(int live, int returned) {}

        private final ContractNode contract;
        /**
         * F-0163: W marks a raw or data output instead of a state write, so
         * {@code dropped} reads "such an output, and no addOutput".
         */
        private final boolean unbound;
        private final Set<String> mutable = new HashSet<>();
        private final Map<String, Integer> exits = new HashMap<>();
        /** Non-null while collecting the helpers a body calls whose exits are unknown. */
        private List<MethodNode> missing;

        SourcePaths(ContractNode contract, boolean unbound) {
            this.contract = contract;
            this.unbound = unbound;
            for (PropertyNode p : contract.properties()) if (!p.readonly()) mutable.add(p.name());
        }

        /** Exit states (fallthrough and return) of a body entered with a fresh path. */
        int exits(List<Statement> body) {
            Flow f = stmts(body, ZERO);
            return f.live() | f.returned();
        }

        /**
         * Compute the exits of every helper reachable from {@code body},
         * bottom-up by an explicit post-order over the call graph (N-264: no
         * host recursion across helper chains). A helper on the open path (a
         * cycle; the validator refuses recursion) stays unresolved and
         * contributes {0}.
         */
        void prepare(List<Statement> body) {
            record Frame(MethodNode helper, List<Statement> body) {}
            Set<String> open = new HashSet<>();
            ArrayDeque<Frame> stack = new ArrayDeque<>();
            stack.push(new Frame(null, body));
            while (!stack.isEmpty()) {
                Frame top = stack.peek();
                MethodNode next = null;
                for (MethodNode m : unresolved(top.body())) {
                    if (!open.contains(m.name())) {
                        next = m;
                        break;
                    }
                }
                if (next != null) {
                    open.add(next.name());
                    stack.push(new Frame(next, next.body()));
                } else {
                    stack.pop();
                    if (top.helper() != null) {
                        exits.put(top.helper().name(), exits(top.helper().body()));
                        open.remove(top.helper().name());
                    }
                }
            }
        }

        private List<MethodNode> unresolved(List<Statement> body) {
            missing = new ArrayList<>();
            try {
                exits(body);
                return missing;
            } finally {
                missing = null;
            }
        }

        private Flow stmts(List<Statement> list, int states) {
            int live = states;
            int returned = 0;
            if (list == null) return new Flow(live, 0);
            for (Statement st : list) {
                if (live == 0) break;
                Flow f = stmt(st, live);
                returned |= f.returned();
                live = f.live();
            }
            return new Flow(live, returned);
        }

        private Flow stmt(Statement st, int states) {
            if (st instanceof AssignmentStatement a) {
                int s = expr(a.value(), expr(a.target(), states));
                if (writesMutable(a.target())) s = write(s);
                return new Flow(s, 0);
            }
            if (st instanceof ExpressionStatement es) return new Flow(expr(es.expression(), states), 0);
            if (st instanceof VariableDeclStatement vd) return new Flow(expr(vd.init(), states), 0);
            if (st instanceof ReturnStatement r) {
                return new Flow(0, r.value() != null ? expr(r.value(), states) : states);
            }
            if (st instanceof IfStatement i) {
                int c = expr(i.condition(), states);
                Flow t = stmts(i.thenBody(), c);
                Flow e = i.elseBody() != null ? stmts(i.elseBody(), c) : new Flow(c, 0);
                return new Flow(t.live() | e.live(), t.returned() | e.returned());
            }
            if (st instanceof ForStatement f) {
                Flow init = f.init() != null ? stmt(f.init(), states) : new Flow(states, 0);
                int c = expr(f.condition(), init.live());
                Flow body = stmts(f.body(), c);
                Flow upd = f.update() != null ? stmt(f.update(), body.live()) : new Flow(body.live(), 0);
                return new Flow(c | upd.live(), init.returned() | body.returned() | upd.returned());
            }
            return new Flow(states, 0);
        }

        private boolean writesMutable(Expression target) {
            if (unbound) return false;
            Expression t = target;
            while (t instanceof IndexAccessExpr ia) t = ia.object();
            return t instanceof PropertyAccessExpr pa && mutable.contains(pa.property());
        }

        /** Every call in {@code e} runs, in evaluation order. */
        private int expr(Expression e, int states) {
            if (e == null) return states;
            if (e instanceof IncrementExpr ie) {
                int s = expr(ie.operand(), states);
                return writesMutable(ie.operand()) ? write(s) : s;
            }
            if (e instanceof DecrementExpr de) {
                int s = expr(de.operand(), states);
                return writesMutable(de.operand()) ? write(s) : s;
            }
            if (e instanceof CallExpr call) {
                int s = states;
                if (call.callee() != null && !(call.callee() instanceof Identifier)) s = expr(call.callee(), s);
                for (Expression a : call.args()) s = expr(a, s);
                if (isOutputCallee(call.callee(), "addOutput")) return addOutput(s);
                if (unbound && (isOutputCallee(call.callee(), "addRawOutput")
                        || isOutputCallee(call.callee(), "addDataOutput"))) return write(s);
                MethodNode helper = AnfLower.lookupPrivateMethod(contract, calleeName(call.callee()));
                if (helper == null) return s;
                Integer ex = exits.get(helper.name());
                if (ex == null) {
                    if (missing != null) missing.add(helper);
                    ex = ZERO;
                }
                return compose(s, ex);
            }
            if (e instanceof BinaryExpr b) return expr(b.right(), expr(b.left(), states));
            if (e instanceof UnaryExpr u) return expr(u.operand(), states);
            if (e instanceof TernaryExpr t) {
                int c = expr(t.condition(), states);
                return expr(t.consequent(), c) | expr(t.alternate(), c);
            }
            if (e instanceof IndexAccessExpr ia) return expr(ia.index(), expr(ia.object(), states));
            if (e instanceof MemberExpr me) return expr(me.object(), states);
            if (e instanceof ArrayLiteralExpr al) {
                int s = states;
                for (Expression el : al.elements()) s = expr(el, s);
                return s;
            }
            return states;
        }

        /** {@code AnfLower.exprHasAddOutput}'s callee forms, for one intrinsic. */
        private static boolean isOutputCallee(Expression callee, String intrinsic) {
            if (callee instanceof PropertyAccessExpr pa && pa.property().equals(intrinsic)) return true;
            return callee instanceof MemberExpr me
                && me.object() instanceof Identifier id
                && "this".equals(id.name())
                && me.property().equals(intrinsic);
        }
    }

    /** #199: the contract-level warning text, or null when it does not apply. */
    static String releaseTrapWarning(ContractNode contract) {
        if (contract.parentClass() != ParentClass.STATEFUL_SMART_CONTRACT) return null;
        int publics = 0;
        for (MethodNode m : contract.methods()) {
            if (m.visibility() != Visibility.PUBLIC) continue;
            publics++;
            boolean stateOut = AnfLower.methodHasAddOutput(m, contract);
            boolean needsChange = mutatesState(m, contract) || stateOut
                || AnfLower.methodHasAddDataOutput(m, contract);
            if (!needsChange || stateOut) return null;
        }
        return publics == 0 ? null : releaseTrapMessage(contract.name());
    }

    // ------------------------------------------------------------------
    // State writes as the rules see them
    // ------------------------------------------------------------------

    /**
     * {@link AnfLower#methodMutatesState} OR a write to an element of a mutable
     * property ({@code this.arr[i] = v}, {@code this.arr[i]++},
     * {@code this.grid[i][j] = v}). Both rules run before FixedArray expansion
     * (pass 3b), where an element write is still an index_access target that
     * AnfLower's walk (built for the expanded contract) does not count.
     */
    static boolean mutatesState(MethodNode m, ContractNode contract) {
        return AnfLower.methodMutatesState(m, contract) || writesMutableElement(m, contract);
    }

    /** Port of side-effect-summary.ts {@code writesMutableProperty}, element form only. */
    private static boolean isMutableElement(Expression target, Set<String> mutable) {
        if (!(target instanceof IndexAccessExpr)) return false;
        Expression t = target;
        while (t instanceof IndexAccessExpr ia) t = ia.object();
        return t instanceof PropertyAccessExpr pa && mutable.contains(pa.property());
    }

    /**
     * Element-write walk; same descent as AnfLower.methodMutatesState (statement
     * and expression children, private callees queued for any CallExpr, ++/--
     * not descended into).
     */
    static boolean writesMutableElement(MethodNode m, ContractNode contract) {
        Set<String> mutable = new HashSet<>();
        for (PropertyNode p : contract.properties()) {
            if (!p.readonly()) mutable.add(p.name());
        }
        if (mutable.isEmpty()) return false;
        Set<String> visited = new HashSet<>();
        ArrayDeque<List<Statement>> pending = new ArrayDeque<>();
        for (List<Statement> next = m.body(); next != null; next = pending.poll()) {
            for (Statement s : next) if (elementStmt(s, mutable, contract, visited, pending)) return true;
        }
        return false;
    }

    private static boolean elementStmt(
            Statement s, Set<String> mutable, ContractNode c, Set<String> v, ArrayDeque<List<Statement>> q) {
        if (s instanceof AssignmentStatement a && isMutableElement(a.target(), mutable)) return true;
        for (Expression e : statementExpressions(s)) if (elementExpr(e, mutable, c, v, q)) return true;
        for (Statement inner : childStatements(s)) if (elementStmt(inner, mutable, c, v, q)) return true;
        return false;
    }

    private static boolean elementExpr(
            Expression e, Set<String> mutable, ContractNode c, Set<String> v, ArrayDeque<List<Statement>> q) {
        if (e == null) return false;
        // F-0177: when the operand is not itself a mutable element, descend
        // into it below: a call can hide in it.
        if (e instanceof IncrementExpr ie && isMutableElement(ie.operand(), mutable)) return true;
        if (e instanceof DecrementExpr de && isMutableElement(de.operand(), mutable)) return true;
        if (e instanceof CallExpr call) {
            MethodNode target = AnfLower.lookupPrivateMethod(c, calleeName(call.callee()));
            if (target != null && v.add(target.name())) q.add(target.body());
        }
        for (Expression child : childExpressions(e)) if (elementExpr(child, mutable, c, v, q)) return true;
        return false;
    }

    // ------------------------------------------------------------------
    // AST descent shared by the element-write walk
    // ------------------------------------------------------------------

    private static String calleeName(Expression callee) {
        if (callee instanceof PropertyAccessExpr pa) return pa.property();
        if (callee instanceof MemberExpr me) return me.property();
        if (callee instanceof Identifier id) return id.name();
        return null;
    }

    private static List<Statement> childStatements(Statement stmt) {
        List<Statement> out = new ArrayList<>();
        if (stmt instanceof IfStatement i) {
            out.addAll(i.thenBody());
            if (i.elseBody() != null) out.addAll(i.elseBody());
        } else if (stmt instanceof ForStatement f) {
            if (f.init() != null) out.add(f.init());
            if (f.update() != null) out.add(f.update());
            out.addAll(f.body());
        }
        return out;
    }

    private static List<Expression> statementExpressions(Statement stmt) {
        List<Expression> out = new ArrayList<>();
        if (stmt instanceof AssignmentStatement a) {
            if (a.target() != null) out.add(a.target());
            if (a.value() != null) out.add(a.value());
        } else if (stmt instanceof ExpressionStatement es) {
            if (es.expression() != null) out.add(es.expression());
        } else if (stmt instanceof IfStatement i) {
            if (i.condition() != null) out.add(i.condition());
        } else if (stmt instanceof ForStatement f) {
            if (f.condition() != null) out.add(f.condition());
        } else if (stmt instanceof ReturnStatement r) {
            if (r.value() != null) out.add(r.value());
        } else if (stmt instanceof VariableDeclStatement vd) {
            if (vd.init() != null) out.add(vd.init());
        }
        return out;
    }

    private static List<Expression> childExpressions(Expression expr) {
        List<Expression> out = new ArrayList<>();
        if (expr instanceof CallExpr c) {
            out.addAll(c.args());
            if (c.callee() != null && !(c.callee() instanceof Identifier)) out.add(c.callee());
        } else if (expr instanceof BinaryExpr b) {
            out.add(b.left());
            out.add(b.right());
        } else if (expr instanceof UnaryExpr u) {
            out.add(u.operand());
        } else if (expr instanceof IncrementExpr ie) {
            out.add(ie.operand());
        } else if (expr instanceof DecrementExpr de) {
            out.add(de.operand());
        } else if (expr instanceof TernaryExpr t) {
            out.add(t.condition());
            out.add(t.consequent());
            out.add(t.alternate());
        } else if (expr instanceof IndexAccessExpr ia) {
            out.add(ia.object());
            out.add(ia.index());
        } else if (expr instanceof MemberExpr me) {
            out.add(me.object());
        } else if (expr instanceof ArrayLiteralExpr al) {
            out.addAll(al.elements());
        }
        out.removeIf(java.util.Objects::isNull);
        return out;
    }

    // ------------------------------------------------------------------
    // D18 on the --ir path (port of assertIrNoDroppedContinuation)
    // ------------------------------------------------------------------

    /**
     * --ir skips typecheck, so the rule is re-derived from the ANF, per path:
     * a public method that declares an output (add_output / add_raw_output, at
     * any depth and through method_calls to private methods) and has a path
     * that reaches an update_prop but no add_output is refused with the source
     * path's text. F-0163 is a second walk. Called for StatefulSmartContract programs after the
     * N-101 scaffolding check.
     */
    static void checkIr(List<AnfMethod> methods) {
        Map<String, AnfMethod> privates = new HashMap<>();
        for (AnfMethod m : methods) {
            if (!m.isPublic() && !"constructor".equals(m.name())) privates.put(m.name(), m);
        }
        String aliasing = null; // F-0163: aliasingMethod, read off the IR
        for (AnfMethod m : methods) {
            if (m.isPublic() && !"constructor".equals(m.name()) && !isSingle(m.sighashType())
                    && declaresUnbound(irExits(m, privates, true))) {
                aliasing = m.name();
                break;
            }
        }
        for (AnfMethod m : methods) {
            if (!m.isPublic() || "constructor".equals(m.name())) continue;
            Verdict v = irContinuationVerdict(m, privates, aliasing);
            if (v == Verdict.DROPPED) {
                throw new RuntimeException("IR validation: " + droppedContinuationMessage(m.name()));
            }
            if (v == Verdict.DEAD_WRITE) {
                throw new RuntimeException("IR validation: " + deadStateWriteMessage(m.name()));
            }
            if (v == Verdict.UNBOUND_OUTPUT) {
                throw new RuntimeException("IR validation: " + unboundOutputMessage(m.name()));
            }
            if (v == Verdict.ALIASED_OUTPUT) {
                throw new RuntimeException("IR validation: " + aliasedOutputMessage(m.name(), aliasing));
            }
        }
    }

    private static Verdict irContinuationVerdict(AnfMethod method, Map<String, AnfMethod> privates, String aliasing) {
        if (!irDeclaresOutput(method, privates)) return Verdict.NONE;
        Verdict v = verdict(irExits(method, privates, false));
        if (v != Verdict.NONE || !dropped(irExits(method, privates, true))) return v;
        if (!isSingle(method.sighashType())) return Verdict.UNBOUND_OUTPUT;
        return aliasing != null ? Verdict.ALIASED_OUTPUT : Verdict.NONE;
    }

    private static int irExits(AnfMethod method, Map<String, AnfMethod> privates, boolean unbound) {
        return irRun(method.body(), ZERO, privates, irHelperExits(method, privates, unbound), unbound);
    }

    /** Any add_output / add_raw_output at any depth, through method_calls (explicit work list). */
    private static boolean irDeclaresOutput(AnfMethod method, Map<String, AnfMethod> privates) {
        Set<String> visited = new HashSet<>();
        ArrayDeque<List<AnfBinding>> work = new ArrayDeque<>();
        work.push(method.body());
        while (!work.isEmpty()) {
            for (AnfBinding b : work.pop()) {
                Object v = b.value();
                if (v instanceof AddOutput || v instanceof AddRawOutput) return true;
                if (v instanceof MethodCall mc) {
                    AnfMethod target = privates.get(mc.method());
                    if (target != null && visited.add(target.name())) work.push(target.body());
                }
                pushArms(v, work);
            }
        }
        return false;
    }

    private static void pushArms(Object v, ArrayDeque<List<AnfBinding>> work) {
        if (v instanceof If iff) {
            if (iff.thenBranch() != null) work.push(iff.thenBranch());
            if (iff.elseBranch() != null) work.push(iff.elseBranch());
        } else if (v instanceof Loop lp && lp.body() != null) {
            work.push(lp.body());
        }
    }

    /** The private methods a binding list calls, at any depth. */
    private static List<AnfMethod> irCallees(List<AnfBinding> body, Map<String, AnfMethod> privates) {
        List<AnfMethod> out = new ArrayList<>();
        ArrayDeque<List<AnfBinding>> work = new ArrayDeque<>();
        if (body != null) work.push(body);
        while (!work.isEmpty()) {
            for (AnfBinding b : work.pop()) {
                Object v = b.value();
                if (v instanceof MethodCall mc && privates.containsKey(mc.method())) out.add(privates.get(mc.method()));
                pushArms(v, work);
            }
        }
        return out;
    }

    /**
     * Exit states of every private method reachable from {@code method},
     * bottom-up by an explicit post-order (N-264: no host recursion across
     * helper chains). A helper on the open path (a cycle) stays unresolved and
     * contributes {0}.
     */
    private static Map<String, Integer> irHelperExits(
            AnfMethod method, Map<String, AnfMethod> privates, boolean unbound) {
        record Frame(AnfMethod helper, List<AnfMethod> todo) {}
        Map<String, Integer> exits = new HashMap<>();
        Set<String> open = new HashSet<>();
        ArrayDeque<Frame> stack = new ArrayDeque<>();
        stack.push(new Frame(null, irCallees(method.body(), privates)));
        while (!stack.isEmpty()) {
            Frame top = stack.peek();
            AnfMethod next = null;
            for (AnfMethod t : top.todo()) {
                if (!exits.containsKey(t.name()) && !open.contains(t.name())) {
                    next = t;
                    break;
                }
            }
            if (next != null) {
                open.add(next.name());
                stack.push(new Frame(next, irCallees(next.body(), privates)));
            } else {
                stack.pop();
                if (top.helper() != null) {
                    exits.put(top.helper().name(), irRun(top.helper().body(), ZERO, privates, exits, unbound));
                    open.remove(top.helper().name());
                }
            }
        }
        return exits;
    }

    private static int irRun(
            List<AnfBinding> bindings, int states, Map<String, AnfMethod> privates, Map<String, Integer> exits,
            boolean unbound) {
        int s = states;
        if (bindings == null) return s;
        for (AnfBinding b : bindings) {
            Object v = b.value();
            if (v instanceof UpdateProp) s = unbound ? s : write(s);
            else if (v instanceof AddRawOutput || v instanceof AddDataOutput) s = unbound ? write(s) : s;
            else if (v instanceof AddOutput) s = addOutput(s);
            else if (v instanceof MethodCall mc) {
                if (privates.containsKey(mc.method())) s = compose(s, exits.getOrDefault(mc.method(), ZERO));
            } else if (v instanceof If iff) {
                int t = iff.thenBranch() != null ? irRun(iff.thenBranch(), s, privates, exits, unbound) : s;
                int e = iff.elseBranch() != null ? irRun(iff.elseBranch(), s, privates, exits, unbound) : s;
                s = t | e;
            } else if (v instanceof Loop lp) {
                if (lp.body() != null) s |= irRun(lp.body(), s, privates, exits, unbound);
            }
        }
        return s;
    }
}
