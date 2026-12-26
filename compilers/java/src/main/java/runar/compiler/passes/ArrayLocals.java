package runar.compiler.passes;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BiConsumer;
import java.util.function.Predicate;
import runar.compiler.ir.ast.ArrayLiteralExpr;
import runar.compiler.ir.ast.AssignmentStatement;
import runar.compiler.ir.ast.Expression;
import runar.compiler.ir.ast.ExpressionStatement;
import runar.compiler.ir.ast.ForStatement;
import runar.compiler.ir.ast.Identifier;
import runar.compiler.ir.ast.IfStatement;
import runar.compiler.ir.ast.ReturnStatement;
import runar.compiler.ir.ast.Statement;
import runar.compiler.ir.ast.TernaryExpr;
import runar.compiler.ir.ast.VariableDeclStatement;

/**
 * How pass 4 must lower the array locals of one method body. Mirrors
 * {@code packages/runar-compiler/src/passes/array-locals.ts}.
 *
 * <p>A local array ({@code const k = [a, b]}, only ever read by
 * {@code checkMultiSig}) has no slot of its own: stack lowering keeps the NAMES
 * of its elements and resolves them where the array is read. Two source shapes
 * break that.
 *
 * <ul>
 *   <li>The array is reassigned in one arm of an {@code if} and read after it.
 *       There is no slot the arms could merge, so the read saw the array from
 *       before. Such an array is {@code scalar}: pass 4 binds each element as an
 *       ordinary local and rebuilds the array at every read.
 *   <li>An element is a local that is reassigned before the array is read. The
 *       read saw the new value. The element is copied when the array is built
 *       ({@code snapshots}).
 * </ul>
 *
 * <p>Every other array keeps the lowering, and the bytes, it always had.
 */
final class ArrayLocals {

    /**
     * @param scalar    source names of the arrays lowered element by element
     * @param snapshots array name to the locals copied when that array is built
     */
    record Plan(Set<String> scalar, Map<String, Set<String>> snapshots) {
        static final Plan EMPTY = new Plan(Set.of(), Map.of());
    }

    private enum BlockKind { LOOP, THEN, ELSE }

    /** One enclosing block of an event: a loop, or an arm of an {@code if}. */
    private record Block(int id, BlockKind kind) {}

    private enum EventKind { READ, DECL, ASSIGN }

    private record Event(EventKind kind, String name, int index, List<Block> path, Expression value) {}

    private record Site(Event event, List<Expression> sources) {}

    private final BiConsumer<Expression, Set<String>> readsOf;
    private final Predicate<List<Statement>> endsWithReturn;
    private final List<Event> events = new ArrayList<>();
    private int nextBlock;

    private ArrayLocals(BiConsumer<Expression, Set<String>> readsOf, Predicate<List<Statement>> endsWithReturn) {
        this.readsOf = readsOf;
        this.endsWithReturn = endsWithReturn;
    }

    /**
     * Plan one body. Names are matched by their source spelling, so a shadowing
     * declaration can only add an array to the plan, which costs bytes and never
     * correctness.
     *
     * @param boundParams the parameters pass 4 binds as locals (those an inlined
     *     helper reassigns); any other parameter is read through a fresh copy
     */
    static Plan plan(List<Statement> body, List<String> boundParams,
                     BiConsumer<Expression, Set<String>> readsOf, Predicate<List<Statement>> endsWithReturn) {
        ArrayLocals collector = new ArrayLocals(readsOf, endsWithReturn);
        collector.walk(body, List.of());
        return collector.plan(boundParams);
    }

    /**
     * Whether {@code b} can run after {@code a}: later in the text, or in a later
     * lap of a shared loop.
     */
    private static boolean mayFollow(Event a, Event b) {
        for (int i = 0; i < Math.min(a.path().size(), b.path().size()); i++) {
            Block pa = a.path().get(i);
            Block pb = b.path().get(i);
            if (pa.equals(pb)) {
                if (pa.kind() == BlockKind.LOOP) return true;
                continue;
            }
            if (pa.id() == pb.id()) return false; // the two arms of one `if`
            break;
        }
        return b.index() > a.index();
    }

    private void add(EventKind kind, String name, List<Block> path, Expression value) {
        events.add(new Event(kind, name, events.size(), path, value));
    }

    private void reads(Expression expr, List<Block> path) {
        Set<String> names = new HashSet<>();
        readsOf.accept(expr, names);
        for (String name : names) add(EventKind.READ, name, path, null);
    }

    private static List<Block> enter(List<Block> path, int id, BlockKind kind) {
        List<Block> inner = new ArrayList<>(path);
        inner.add(new Block(id, kind));
        return inner;
    }

    /** Record every read, declaration and assignment of a bare local, in source order. */
    private void walk(List<Statement> stmts, List<Block> path) {
        for (int i = 0; i < stmts.size(); i++) {
            Statement stmt = stmts.get(i);
            if (stmt instanceof VariableDeclStatement v) {
                reads(v.init(), path);
                add(EventKind.DECL, v.name(), path, v.init());
            } else if (stmt instanceof AssignmentStatement a) {
                reads(a.value(), path);
                if (a.target() instanceof Identifier id) {
                    add(EventKind.ASSIGN, id.name(), path, a.value());
                } else {
                    reads(a.target(), path);
                }
            } else if (stmt instanceof IfStatement s) {
                reads(s.condition(), path);
                int id = nextBlock++;
                walk(s.thenBody(), enter(path, id, BlockKind.THEN));
                List<Statement> otherwise = s.elseBody() == null ? List.of() : s.elseBody();
                // `lowerStatements` moves the statements after an early return
                // into the else arm.
                boolean absorbs = otherwise.isEmpty() && i + 1 < stmts.size() && endsWithReturn.test(s.thenBody());
                walk(absorbs ? stmts.subList(i + 1, stmts.size()) : otherwise, enter(path, id, BlockKind.ELSE));
                if (absorbs) return;
            } else if (stmt instanceof ForStatement f) {
                if (f.init() != null) reads(f.init().init(), path);
                List<Block> inner = enter(path, nextBlock++, BlockKind.LOOP);
                reads(f.condition(), inner);
                walk(f.body(), inner);
            } else if (stmt instanceof ReturnStatement r) {
                reads(r.value(), path);
            } else if (stmt instanceof ExpressionStatement e) {
                reads(e.expression(), path);
            }
        }
    }

    /** The array values an expression can evaluate to, looking through {@code ?:}. */
    private static List<Expression> sources(Expression expr) {
        if (expr instanceof TernaryExpr t) {
            List<Expression> out = new ArrayList<>(sources(t.consequent()));
            out.addAll(sources(t.alternate()));
            return out;
        }
        return expr instanceof ArrayLiteralExpr || expr instanceof Identifier ? List.of(expr) : List.of();
    }

    /** Repeat {@code step} until {@code set} stops growing. */
    private static void grow(Set<String> set, Runnable step) {
        int size;
        do {
            size = set.size();
            step.run();
        } while (set.size() != size);
    }

    private List<Event> of(EventKind kind) {
        return events.stream().filter(e -> e.kind() == kind).toList();
    }

    private Plan plan(List<String> boundParams) {
        List<Event> decls = of(EventKind.DECL);
        List<Event> assigns = of(EventKind.ASSIGN);
        List<Event> reads = of(EventKind.READ);
        List<Site> sites = new ArrayList<>();
        for (Event e : decls) sites.add(new Site(e, sources(e.value())));
        for (Event e : assigns) sites.add(new Site(e, sources(e.value())));

        // The locals that hold an array.
        Set<String> arrays = new HashSet<>();
        grow(arrays, () -> {
            for (Site s : sites) {
                if (s.sources().stream().anyMatch(v -> !(v instanceof Identifier id) || arrays.contains(id.name()))) {
                    arrays.add(s.event().name());
                }
            }
        });
        if (arrays.isEmpty()) return Plan.EMPTY;

        Plan plan = new Plan(new HashSet<>(), new HashMap<>());
        for (Event w : assigns) {
            if (!arrays.contains(w.name())) continue;
            // `k = c ? [..] : [..]` is an assignment in both arms of an `if`.
            boolean scalar = w.value() instanceof TernaryExpr;
            // Assigned in an arm, read outside that arm (or by its next lap).
            Block innermost = null;
            for (Block b : w.path()) {
                if (b.kind() != BlockKind.LOOP) innermost = b;
            }
            if (innermost != null) {
                Block arm = innermost;
                scalar |= declaredOutside(decls, w.name(), arm)
                    && reads.stream().anyMatch(r -> r.name().equals(w.name()) && mayFollow(w, r)
                        && (!r.path().contains(arm) || r.index() < w.index()));
            }
            // Built in one lap, read in the next before it is built again: the
            // names of its elements already mean the new lap's values.
            if (w.value() instanceof ArrayLiteralExpr) {
                scalar |= w.path().stream().anyMatch(b -> b.kind() == BlockKind.LOOP
                    && declaredOutside(decls, w.name(), b)
                    && reads.stream().anyMatch(r -> r.name().equals(w.name())
                        && r.index() < w.index() && r.path().contains(b)));
            }
            if (scalar) plan.scalar().add(w.name());
        }
        // The elements of an alias `k = j` are only known if `j` is scalar too.
        grow(plan.scalar(), () -> {
            for (Site s : sites) {
                if (!plan.scalar().contains(s.event().name())) continue;
                for (Expression v : s.sources()) {
                    if (v instanceof Identifier id && arrays.contains(id.name())) plan.scalar().add(id.name());
                }
            }
        });

        Set<String> localNames = new HashSet<>(boundParams);
        for (Event d : decls) localNames.add(d.name());
        for (Site s : sites) {
            Event e = s.event();
            if (!arrays.contains(e.name()) || plan.scalar().contains(e.name())) continue;
            // Every array that may share this one's elements.
            Set<String> sharing = new HashSet<>(Set.of(e.name()));
            grow(sharing, () -> {
                for (Site other : sites) {
                    if (other.sources().stream()
                        .anyMatch(v -> v instanceof Identifier id && sharing.contains(id.name()))) {
                        sharing.add(other.event().name());
                    }
                }
            });
            for (Expression v : s.sources()) {
                List<String> names = new ArrayList<>();
                if (v instanceof ArrayLiteralExpr literal) {
                    for (Expression x : literal.elements()) {
                        if (x instanceof Identifier id) names.add(id.name());
                    }
                } else if (v instanceof Identifier id && plan.scalar().contains(id.name())) {
                    names.add(id.name());
                }
                for (String name : names) {
                    if (localNames.contains(name) && assigns.stream().anyMatch(w -> w.name().equals(name)
                        && mayFollow(e, w)
                        && reads.stream().anyMatch(r -> sharing.contains(r.name()) && mayFollow(w, r)))) {
                        plan.snapshots().computeIfAbsent(e.name(), k -> new HashSet<>()).add(name);
                    }
                }
            }
        }
        return plan;
    }

    private static boolean declaredOutside(List<Event> decls, String name, Block block) {
        return decls.stream().anyMatch(d -> d.name().equals(name) && !d.path().contains(block));
    }
}
