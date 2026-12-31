package runar.compiler.passes;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import runar.compiler.ir.ast.ArrayLiteralExpr;
import runar.compiler.ir.ast.AssignmentStatement;
import runar.compiler.ir.ast.BigIntLiteral;
import runar.compiler.ir.ast.ByteStringLiteral;
import runar.compiler.ir.ast.CallExpr;
import runar.compiler.ir.ast.ContractNode;
import runar.compiler.ir.ast.Expression;
import runar.compiler.ir.ast.ExpressionStatement;
import runar.compiler.ir.ast.ForStatement;
import runar.compiler.ir.ast.Identifier;
import runar.compiler.ir.ast.IfStatement;
import runar.compiler.ir.ast.IndexAccessExpr;
import runar.compiler.ir.ast.MethodNode;
import runar.compiler.ir.ast.PropertyAccessExpr;
import runar.compiler.ir.ast.ReturnStatement;
import runar.compiler.ir.ast.Statement;
import runar.compiler.ir.ast.TernaryExpr;
import runar.compiler.ir.ast.VariableDeclStatement;

/**
 * F-0935 (warning): a key listed twice in one {@code checkMultiSig} key list.
 *
 * <p>OP_CHECKMULTISIG treats every entry of the list as a separate key, so the
 * holder of a key listed twice can supply two of the required signatures. This
 * can be meant (a weighted signer), so it is a warning. Port of
 * packages/runar-compiler/src/passes/multisig-repeated-key.ts; see its header
 * for what the rule does not follow.
 */
final class MultiSigRepeatedKey {

    private final String method;
    private final List<String> out;
    /** Every array literal a local was given so far. */
    private final Map<String, LiteralSet> lists = new HashMap<>();
    /** The literals already checked in this method. */
    private final LiteralSet checked = new LiteralSet();

    /**
     * An ordered set of array literals, by identity: {@code k = k} or
     * {@code c ? k : k} must not grow it.
     */
    private static final class LiteralSet {
        final List<ArrayLiteralExpr> nodes = new ArrayList<>();
        private final Set<ArrayLiteralExpr> seen = Collections.newSetFromMap(new IdentityHashMap<>());

        boolean add(ArrayLiteralExpr literal) {
            boolean isNew = seen.add(literal);
            if (isNew) nodes.add(literal);
            return isNew;
        }
    }

    private MultiSigRepeatedKey(String method, List<String> out) {
        this.method = method;
        this.out = out;
    }

    /** F-0935: the shared warning text. */
    static String message(String method, String key) {
        return "checkMultiSig() in method '" + method + "' lists the key '" + key
            + "' more than once; each listing counts as a separate key, so the holder of that key can supply "
            + "more than one of the required signatures";
    }

    /** The F-0935 warning texts of a contract, in source order. */
    static List<String> warnings(ContractNode contract) {
        List<String> out = new ArrayList<>();
        for (MethodNode m : contract.methods()) new MultiSigRepeatedKey(m.name(), out).stmts(m.body());
        return out;
    }

    /** What names a key: {@code id} is equal for equal keys, {@code shown} goes in the text. */
    private record Key(String id, String shown) {}

    private static Key keyOf(Expression e) {
        if (e instanceof Identifier i) return new Key("local " + i.name(), i.name());
        if (e instanceof PropertyAccessExpr p) return new Key("this " + p.property(), p.property());
        if (e instanceof ByteStringLiteral b) {
            String v = b.value().toLowerCase(Locale.ROOT);
            return new Key("hex " + v, v);
        }
        if (e instanceof IndexAccessExpr ia && ia.index() instanceof BigIntLiteral n) {
            Key base = keyOf(ia.object());
            String at = "[" + n.value() + "]";
            return base == null ? null : new Key(base.id() + at, base.shown() + at);
        }
        return null;
    }

    private void collect(Expression e, LiteralSet into) {
        if (e instanceof ArrayLiteralExpr al) {
            into.add(al);
        } else if (e instanceof Identifier i) {
            LiteralSet from = lists.get(i.name());
            if (from != null && from != into) from.nodes.forEach(into::add);
        } else if (e instanceof TernaryExpr t) {
            collect(t.consequent(), into);
            collect(t.alternate(), into);
        }
    }

    private void give(String name, Expression value) {
        collect(value, lists.computeIfAbsent(name, n -> new LiteralSet()));
    }

    private void check(List<Expression> keys) {
        Set<String> seen = new HashSet<>();
        for (Expression k : keys) {
            Key key = keyOf(k);
            if (key == null || seen.add(key.id())) continue;
            String text = message(method, key.shown());
            if (!out.contains(text)) out.add(text);
        }
    }

    private void stmts(List<Statement> body) {
        for (Statement st : body) {
            if (st instanceof VariableDeclStatement vd) {
                expr(vd.init());
                give(vd.name(), vd.init());
            } else if (st instanceof AssignmentStatement a) {
                expr(a.value());
                if (a.target() instanceof Identifier target) give(target.name(), a.value());
            } else if (st instanceof IfStatement i) {
                expr(i.condition());
                stmts(i.thenBody());
                if (i.elseBody() != null) stmts(i.elseBody());
            } else if (st instanceof ForStatement f) {
                stmts(f.body());
            } else if (st instanceof ReturnStatement r) {
                expr(r.value());
            } else if (st instanceof ExpressionStatement es) {
                expr(es.expression());
            }
        }
    }

    private void expr(Expression e) {
        if (e == null) return;
        for (Expression child : ContinuationRules.childExpressions(e)) expr(child);
        if (e instanceof CallExpr call
                && call.callee() instanceof Identifier id
                && "checkMultiSig".equals(id.name())
                && call.args().size() == 2) {
            LiteralSet found = new LiteralSet();
            collect(call.args().get(1), found);
            for (ArrayLiteralExpr literal : found.nodes) if (checked.add(literal)) check(literal.elements());
        }
    }
}
