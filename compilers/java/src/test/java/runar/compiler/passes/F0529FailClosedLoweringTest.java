package runar.compiler.passes;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import runar.compiler.frontend.ParserDispatch;
import runar.compiler.ir.ast.AssignmentStatement;
import runar.compiler.ir.ast.BigIntLiteral;
import runar.compiler.ir.ast.ContractNode;
import runar.compiler.ir.ast.MethodNode;
import runar.compiler.ir.ast.Statement;
import runar.compiler.ir.ast.VariableDeclStatement;

/**
 * F-0529. ANF lowering answered an AST it cannot lower with silence: a missing
 * expression became the number 0, and an assignment to anything but a local or
 * a property became a read (the write was dropped). Each now throws.
 *
 * <p>Source never gets here: the parsers build no such node and the type checker
 * refuses a non-lvalue target (F-0034). A caller of the Java API can.
 *
 * <p>Proves: both shapes are refused by name, and the same AST without them
 * lowers. Does not prove: anything about {@code x++}
 * on a non-lvalue operand, which still drops the write here and is refused only
 * by the type checker.
 */
class F0529FailClosedLoweringTest {
    private static final BigIntLiteral SEVEN = new BigIntLiteral(BigInteger.valueOf(7));

    private static void lowerWith(Statement stmt) throws Exception {
        ContractNode c = ParserDispatch.parse("""
            import { SmartContract, assert } from 'runar-lang';
            class C extends SmartContract {
              constructor() { super(); }
              public unlock(x: bigint) { assert(x === 7n); }
            }
            """, "C.runar.ts");
        MethodNode m = c.methods().get(0);
        List<Statement> body = new ArrayList<>();
        body.add(stmt);
        body.addAll(m.body());
        MethodNode changed = new MethodNode(
            m.name(), m.params(), body, m.visibility(), m.sourceLocation(), m.sighashType());
        AnfLower.run(new ContractNode(
            c.name(), c.parentClass(), c.properties(), c.constructor(), List.of(changed), c.sourceFile()));
    }

    private static void refused(Statement stmt, String message) {
        IllegalStateException e = assertThrows(IllegalStateException.class, () -> lowerWith(stmt));
        assertTrue(e.getMessage().contains(message), e.getMessage());
    }

    @Test
    void anOrdinaryStatementLowers() {
        assertDoesNotThrow(() -> lowerWith(new VariableDeclStatement("a", null, SEVEN, null)));
    }

    @Test
    void aMissingExpressionIsRefused() {
        refused(new VariableDeclStatement("a", null, null, null), "cannot lower an expression");
    }

    @Test
    void anAssignmentToALiteralIsRefused() {
        refused(new AssignmentStatement(SEVEN, SEVEN, null), "cannot assign to a target");
    }
}
