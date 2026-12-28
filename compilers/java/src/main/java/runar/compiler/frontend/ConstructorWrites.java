package runar.compiler.frontend;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import runar.compiler.ir.ast.ArrayLiteralExpr;
import runar.compiler.ir.ast.AssignmentStatement;
import runar.compiler.ir.ast.BinaryExpr;
import runar.compiler.ir.ast.CallExpr;
import runar.compiler.ir.ast.ContractNode;
import runar.compiler.ir.ast.DecrementExpr;
import runar.compiler.ir.ast.Expression;
import runar.compiler.ir.ast.ExpressionStatement;
import runar.compiler.ir.ast.ForStatement;
import runar.compiler.ir.ast.Identifier;
import runar.compiler.ir.ast.IfStatement;
import runar.compiler.ir.ast.IncrementExpr;
import runar.compiler.ir.ast.IndexAccessExpr;
import runar.compiler.ir.ast.MemberExpr;
import runar.compiler.ir.ast.MethodNode;
import runar.compiler.ir.ast.ParamNode;
import runar.compiler.ir.ast.PropertyAccessExpr;
import runar.compiler.ir.ast.PropertyNode;
import runar.compiler.ir.ast.ReturnStatement;
import runar.compiler.ir.ast.SourceLocation;
import runar.compiler.ir.ast.Statement;
import runar.compiler.ir.ast.TernaryExpr;
import runar.compiler.ir.ast.UnaryExpr;
import runar.compiler.ir.ast.VariableDeclStatement;

/**
 * Statements in a constructor body, or in a {@code .runar.go} / {@code .runar.rs}
 * {@code init()}, that no compiled contract would carry.
 *
 * <p>The constructor body is not compiled into the locking script. One statement
 * in it sets a value: a top-level {@code this.p = x}, where {@code x} is a
 * constructor parameter, which gives {@code p} its deploy-time slot. Every other
 * write used to vanish without a word: {@code c: bigint = 0n} with
 * {@code this.c = 5n} in the constructor deployed 0, and
 * {@code if (c > 5n) { c = 5n; } this.c = c;} deployed the argument unclamped.
 *
 * <p>{@link #find} returns every such write, following calls to the contract's
 * own methods. A bare name counts as a write when it is a parameter or a property
 * ({@code .runar.sol} writes {@code c++} for {@code this.c++}) and no local of
 * that name is in scope. A property that has no initializer and is never assigned
 * a parameter is left out for its top-level writes: the "has no deploy-time
 * value" check already refuses it.
 *
 * <p>An output intrinsic ({@code this.addOutput(...)}) reached from the
 * constructor is reported too: the constructor adds no output.
 *
 * <p>An {@code assert} reached from the constructor is reported too: it does not
 * check the deployment arguments.
 *
 * <p>A call to any other built-in is reported too, whether or not its value is
 * used: {@code safediv(1n, k)} looks like a zero check and checks nothing.
 *
 * <p>The rule and the sentences are identical in all seven tiers.
 */
public final class ConstructorWrites {
    /** A statement in {@code init()} other than {@code property = value}. */
    public static final String INIT_STATEMENT_MESSAGE =
        "init() may contain only 'property = value' assignments to declared properties; "
            + "any other statement in it would be ignored";

    /**
     * An exported {@code Init()} without parameters in {@code .runar.go}. It lowers to the name
     * of the {@code init()} hook and would be consumed as one, not kept as a public method (F-0093).
     */
    public static final String INIT_EXPORTED_MESSAGE =
        "exported Init() is not the property-initializer hook: name it init() (unexported) to set "
            + "property defaults, or give it parameters to make it a public method";

    private static final Set<String> OUTPUT_INTRINSICS = Set.of("addOutput", "addRawOutput", "addDataOutput");

    public record Ignored(String message, SourceLocation loc) {}

    private record Call(String method, SourceLocation loc) {}

    private final Set<String> params = new HashSet<>();
    private final Set<String> initialized = new HashSet<>();
    private final Set<String> paramFed = new HashSet<>();
    private final Map<String, MethodNode> methods = new HashMap<>();
    private final List<Ignored> out = new ArrayList<>();
    private final Deque<Call> calls = new ArrayDeque<>();
    /** Set while a called method is walked: its writes are reported at the call. */
    private SourceLocation callLoc;

    private ConstructorWrites() {}

    private static String writeMessage(String name) {
        return "The constructor's write to '" + name + "' would be ignored: the constructor body is not compiled "
            + "into the locking script, and only a top-level assignment of a constructor parameter to a "
            + "property sets a value. Give the property a literal initializer, or pass the value as a "
            + "constructor argument.";
    }

    private static final String ASSERT_MESSAGE =
        "The constructor's assert would be ignored: the constructor body is not compiled into the locking script, so it d"
            + "oes not check the deployment arguments. Check them before deploying, or assert the condition in a public method.";

    private static String callMessage(String name) {
        return "The constructor's call to '" + name + "' would be ignored: the constructor body is not compiled "
            + "into the locking script, so the call has no effect. Compute or check the value before "
            + "deploying, or make the call in a public method.";
    }

    private static String outputMessage(String name) {
        return "The constructor's call to '" + name + "' would be ignored: the constructor body is not compiled "
            + "into the locking script, so it cannot add an output. Add the output in a public method.";
    }

    /** Every constructor statement that would be ignored. */
    public static List<Ignored> find(ContractNode contract) {
        ConstructorWrites f = new ConstructorWrites();
        List<Statement> body = contract.constructor().body();
        for (ParamNode p : contract.constructor().params()) f.params.add(p.name());
        for (MethodNode m : contract.methods()) f.methods.put(m.name(), m);
        Set<String> names = new HashSet<>(f.params);
        for (PropertyNode p : contract.properties()) {
            names.add(p.name());
            if (p.initializer() != null) f.initialized.add(p.name());
        }
        for (Statement s : body) {
            if (s instanceof AssignmentStatement a && a.target() instanceof PropertyAccessExpr pa
                && f.isParam(a.value(), f.params)) {
                f.paramFed.add(pa.property());
            }
        }

        f.block(body, names, true);
        Set<String> visited = new HashSet<>();
        while (!f.calls.isEmpty()) {
            Call call = f.calls.poll();
            if (!visited.add(call.method())) continue;
            f.callLoc = call.loc();
            f.block(f.methods.get(call.method()).body(), Set.of(), false);
        }
        return f.out;
    }

    /** {@code e} is a bare constructor parameter that no local shadows. */
    private boolean isParam(Expression e, Set<String> inScope) {
        return e instanceof Identifier id && params.contains(id.name()) && inScope.contains(id.name());
    }

    private void write(Expression target, Set<String> names, SourceLocation loc) {
        while (target instanceof IndexAccessExpr ia) target = ia.object();
        SourceLocation at = callLoc != null ? callLoc : loc;
        if (target instanceof PropertyAccessExpr pa) {
            out.add(new Ignored(writeMessage(pa.property()), at));
        } else if (target instanceof Identifier id && names.contains(id.name())) {
            out.add(new Ignored(writeMessage(id.name()), at));
        }
    }

    private void expr(Expression e, Set<String> names, SourceLocation loc) {
        if (e instanceof IncrementExpr inc) {
            write(inc.operand(), names, loc);
            expr(inc.operand(), names, loc);
        } else if (e instanceof DecrementExpr dec) {
            write(dec.operand(), names, loc);
            expr(dec.operand(), names, loc);
        } else if (e instanceof BinaryExpr b) {
            expr(b.left(), names, loc);
            expr(b.right(), names, loc);
        } else if (e instanceof UnaryExpr u) {
            expr(u.operand(), names, loc);
        } else if (e instanceof CallExpr c) {
            String name = c.callee() instanceof Identifier id ? id.name()
                : c.callee() instanceof PropertyAccessExpr pa ? pa.property()
                : c.callee() instanceof MemberExpr m ? m.property()
                : null;
            // A bare super(...) runs no method of the contract.
            boolean baseCall = c.callee() instanceof Identifier && "super".equals(name);
            if (!baseCall && methods.containsKey(name)) calls.add(new Call(name, callLoc != null ? callLoc : loc));
            boolean builtin = c.callee() instanceof Identifier
                ? !Set.of("super", "assert", "assertThat").contains(name)
                : "getStateScript".equals(name);
            if (builtin && !methods.containsKey(name)) {
                out.add(new Ignored(callMessage(name), callLoc != null ? callLoc : loc));
            }
            // This tier keeps the Java surface's assertThat(...) as its own callee.
            if (c.callee() instanceof Identifier && ("assert".equals(name) || "assertThat".equals(name))) {
                out.add(new Ignored(ASSERT_MESSAGE, callLoc != null ? callLoc : loc));
            }
            if (name != null && !(c.callee() instanceof Identifier) && OUTPUT_INTRINSICS.contains(name)) {
                out.add(new Ignored(outputMessage(name), callLoc != null ? callLoc : loc));
            }
            expr(c.callee(), names, loc);
            for (Expression a : c.args()) expr(a, names, loc);
        } else if (e instanceof MemberExpr m) {
            expr(m.object(), names, loc);
        } else if (e instanceof TernaryExpr t) {
            expr(t.condition(), names, loc);
            expr(t.consequent(), names, loc);
            expr(t.alternate(), names, loc);
        } else if (e instanceof IndexAccessExpr ia) {
            expr(ia.object(), names, loc);
            expr(ia.index(), names, loc);
        } else if (e instanceof ArrayLiteralExpr al) {
            for (Expression el : al.elements()) expr(el, names, loc);
        }
    }

    private void statement(Statement stmt, Set<String> names, boolean top) {
        if (stmt == null) return;
        SourceLocation loc = stmt.sourceLocation();
        if (stmt instanceof VariableDeclStatement d) {
            expr(d.init(), names, loc);
        } else if (stmt instanceof AssignmentStatement a) {
            boolean handled = top && a.target() instanceof PropertyAccessExpr pa
                && (isParam(a.value(), names)
                    || (!initialized.contains(pa.property()) && !paramFed.contains(pa.property())));
            if (!handled) write(a.target(), names, loc);
            // A call as the target (`abs(a) = 5n`) is refused by the type checker.
            if (!(a.target() instanceof CallExpr)) expr(a.target(), names, loc);
            expr(a.value(), names, loc);
        } else if (stmt instanceof IfStatement i) {
            expr(i.condition(), names, loc);
            block(i.thenBody(), names, false);
            block(i.elseBody(), names, false);
        } else if (stmt instanceof ForStatement f) {
            Set<String> inner = names;
            if (f.init() != null) {
                expr(f.init().init(), names, loc);
                inner = without(names, f.init().name());
            }
            expr(f.condition(), inner, loc);
            statement(f.update(), inner, false);
            block(f.body(), inner, false);
        } else if (stmt instanceof ReturnStatement r) {
            expr(r.value(), names, loc);
        } else if (stmt instanceof ExpressionStatement es) {
            expr(es.expression(), names, loc);
        }
    }

    private void block(List<Statement> stmts, Set<String> names, boolean top) {
        if (stmts == null) return;
        for (Statement stmt : stmts) {
            statement(stmt, names, top);
            if (stmt instanceof VariableDeclStatement d) names = without(names, d.name());
        }
    }

    private static Set<String> without(Set<String> names, String name) {
        if (!names.contains(name)) return names;
        Set<String> out = new HashSet<>(names);
        out.remove(name);
        return out;
    }
}
