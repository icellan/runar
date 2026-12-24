package runar.compiler.frontend;

import java.util.ArrayList;
import java.util.List;
import runar.compiler.ir.ast.ArrayLiteralExpr;
import runar.compiler.ir.ast.AssignmentStatement;
import runar.compiler.ir.ast.BinaryExpr;
import runar.compiler.ir.ast.CallExpr;
import runar.compiler.ir.ast.DecrementExpr;
import runar.compiler.ir.ast.Expression;
import runar.compiler.ir.ast.ExpressionStatement;
import runar.compiler.ir.ast.ForStatement;
import runar.compiler.ir.ast.Identifier;
import runar.compiler.ir.ast.IfStatement;
import runar.compiler.ir.ast.IncrementExpr;
import runar.compiler.ir.ast.IndexAccessExpr;
import runar.compiler.ir.ast.MemberExpr;
import runar.compiler.ir.ast.ReturnStatement;
import runar.compiler.ir.ast.SourceLocation;
import runar.compiler.ir.ast.Statement;
import runar.compiler.ir.ast.TernaryExpr;
import runar.compiler.ir.ast.UnaryExpr;
import runar.compiler.ir.ast.VariableDeclStatement;

/**
 * F-0028 — the loop variable is read-only inside the loop body.
 *
 * <p>The unrolled loop takes its trip count from the loop header alone and
 * binds the iterator to {@code start + k*step} at the top of every lap. A write
 * to the iterator in the body ({@code i = e}, {@code i += e}, {@code i++},
 * {@code --i}) therefore changes nothing about which laps run: the source's
 * skipped lap is still executed. With a signature or hash check in lap 0 and a
 * permissive arm in lap 1, that phantom lap makes the predicate spendable by
 * anyone (audit probe IterSkip).
 *
 * <p>{@link #find} returns the location of every such write. It is scope-aware,
 * because shadowing the iterator is legal and compiles (N-046): a declaration
 * of the iterator's name in a block hides it for the rest of that block (its
 * own initializer still sees the loop variable), and a nested {@code for}
 * declaring the same name hides it for that loop's condition, update and body.
 *
 * <p>Two callers: the validator (diagnostics) and
 * {@code AnfLower.lowerForStatement} (backstop, since lowering is callable
 * without validation). The rule and the sentence are identical in all seven
 * tiers.
 */
public final class LoopVarWrite {
    private LoopVarWrite() {}

    /** The one sentence every tier emits for a write to loop variable {@code name}. */
    public static String message(String name) {
        return "Cannot assign to '" + name + "' inside the loop body: the loop variable is read-only. "
            + "The unrolled loop binds it to start + k*step on every lap and takes its trip count "
            + "from the loop header alone, so a write to it in the body would not change which laps run";
    }

    /** Locations of every write to the loop variable {@code iter} in a loop {@code body}. */
    public static List<SourceLocation> find(List<Statement> body, String iter) {
        List<SourceLocation> out = new ArrayList<>();
        blockWrites(body, iter, out);
        return out;
    }

    private static boolean isIdentifierNamed(Expression e, String iter) {
        return e instanceof Identifier id && id.name().equals(iter);
    }

    private static void exprWrites(Expression e, String iter, SourceLocation loc, List<SourceLocation> out) {
        if (e == null) return;
        if (e instanceof IncrementExpr inc) {
            if (isIdentifierNamed(inc.operand(), iter)) out.add(loc);
            exprWrites(inc.operand(), iter, loc, out);
        } else if (e instanceof DecrementExpr dec) {
            if (isIdentifierNamed(dec.operand(), iter)) out.add(loc);
            exprWrites(dec.operand(), iter, loc, out);
        } else if (e instanceof BinaryExpr b) {
            exprWrites(b.left(), iter, loc, out);
            exprWrites(b.right(), iter, loc, out);
        } else if (e instanceof UnaryExpr u) {
            exprWrites(u.operand(), iter, loc, out);
        } else if (e instanceof CallExpr c) {
            exprWrites(c.callee(), iter, loc, out);
            for (Expression a : c.args()) exprWrites(a, iter, loc, out);
        } else if (e instanceof MemberExpr m) {
            exprWrites(m.object(), iter, loc, out);
        } else if (e instanceof TernaryExpr t) {
            exprWrites(t.condition(), iter, loc, out);
            exprWrites(t.consequent(), iter, loc, out);
            exprWrites(t.alternate(), iter, loc, out);
        } else if (e instanceof IndexAccessExpr ia) {
            exprWrites(ia.object(), iter, loc, out);
            exprWrites(ia.index(), iter, loc, out);
        } else if (e instanceof ArrayLiteralExpr al) {
            for (Expression el : al.elements()) exprWrites(el, iter, loc, out);
        }
    }

    private static void statementWrites(Statement stmt, String iter, List<SourceLocation> out) {
        if (stmt == null) return;
        SourceLocation loc = stmt.sourceLocation();
        if (stmt instanceof VariableDeclStatement d) {
            exprWrites(d.init(), iter, loc, out);
        } else if (stmt instanceof AssignmentStatement a) {
            if (isIdentifierNamed(a.target(), iter)) out.add(loc);
            exprWrites(a.target(), iter, loc, out);
            exprWrites(a.value(), iter, loc, out);
        } else if (stmt instanceof IfStatement i) {
            exprWrites(i.condition(), iter, loc, out);
            blockWrites(i.thenBody(), iter, out);
            blockWrites(i.elseBody(), iter, out);
        } else if (stmt instanceof ForStatement f) {
            if (f.init() != null) {
                exprWrites(f.init().init(), iter, loc, out);
                // A nested loop declaring the same name owns it from here on.
                if (f.init().name().equals(iter)) return;
            }
            exprWrites(f.condition(), iter, loc, out);
            statementWrites(f.update(), iter, out);
            blockWrites(f.body(), iter, out);
        } else if (stmt instanceof ReturnStatement r) {
            exprWrites(r.value(), iter, loc, out);
        } else if (stmt instanceof ExpressionStatement es) {
            exprWrites(es.expression(), iter, loc, out);
        }
    }

    private static void blockWrites(List<Statement> stmts, String iter, List<SourceLocation> out) {
        if (stmts == null) return;
        for (Statement stmt : stmts) {
            statementWrites(stmt, iter, out);
            // A declaration of the same name shadows the loop variable for the
            // rest of this block.
            if (stmt instanceof VariableDeclStatement d && d.name().equals(iter)) return;
        }
    }
}
