package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;
import runar.compiler.ir.ast.ContractNode;
import runar.compiler.passes.Typecheck;
import runar.compiler.passes.Validate;

/**
 * F-0254: on .runar.rb a source-level {@code this} is an ordinary name. This
 * tier folded {@code this.x} into the contract property there, so it compiled
 * {@code this.count = v} while the Go tier refused it.
 *
 * <p>Proves: the write is refused on .runar.rb with the shared sentence, and a
 * scalar read is not. Does not prove: element uses or the other tiers (see
 * conformance/negatives/f0254-bare-this-target-parity.test.ts).
 */
class F0254BareThisTargetTest {

    private static final String RB = """
        require 'runar'

        class P < Runar::StatefulSmartContract
          prop :count, Bigint
          prop :arr, FixedArray[Bigint, 3], default: [0, 0, 0]

          def initialize(count)
            super(count)
            @count = count
          end

          runar_public
          def go
            STMT
          end
        end
        """;

    private static final String SENTENCE = "Invalid assignment target: only a local variable";

    private static List<String> errors(String stmt) throws Exception {
        ContractNode contract = ParserDispatch.parse(RB.replace("STMT", stmt), "P.runar.rb");
        Validate.run(contract);
        return Typecheck.collect(contract);
    }

    @Test
    void aWriteThroughThisIsRefused() throws Exception {
        for (String stmt : new String[] {"this.count = @count + 1", "this.count += 1"}) {
            List<String> errs = errors(stmt);
            assertTrue(errs.stream().anyMatch(e -> e.contains(SENTENCE)), stmt + ": " + errs);
        }
    }

    @Test
    void theInstanceVariableAndAScalarReadAreAccepted() throws Exception {
        for (String stmt : new String[] {"@count = @count + 1", "@count = this.count + 1"}) {
            List<String> errs = errors(stmt);
            assertTrue(errs.isEmpty(), stmt + ": " + errs);
        }
    }
}
