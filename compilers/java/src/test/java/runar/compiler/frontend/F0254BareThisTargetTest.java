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

    private static final String AFFINE_RB = """
        require 'runar'

        class A < Runar::SmartContract
          prop :sig, Sig, readonly: true
          prop :pk, PubKey, readonly: true

          def initialize(sig, pk)
            super(sig, pk)
            @sig = sig
            @pk = pk
          end

          runar_public a: PubKey
          def unlock(a)
            assert check_sig(FIRST, @pk)
            assert check_sig(SECOND, a)
          end
        end
        """;

    private static final String AFFINE_PY = """
        from runar import SmartContract, Sig, PubKey, public, assert_, check_sig


        class A(SmartContract):
            sig: Sig
            pk: PubKey

            def __init__(self, sig: Sig, pk: PubKey):
                super().__init__(sig, pk)
                self.sig = sig
                self.pk = pk

            @public
            def unlock(self, a: PubKey):
                assert_(check_sig(FIRST, self.pk))
                assert_(check_sig(SECOND, a))
        """;

    /** A Sig property may be consumed once, however each use is spelled. */
    @Test
    void aSigPropertyIsConsumedOnce() throws Exception {
        String[][] surfaces = {{"A.runar.rb", AFFINE_RB, "@sig"}, {"A.runar.py", AFFINE_PY, "self.sig"}};
        for (String[] s : surfaces) {
            String[][] uses = {{"this.sig", "this.sig"}, {s[2], "this.sig"}, {"this.sig", s[2]}};
            for (String[] use : uses) {
                ContractNode contract = ParserDispatch.parse(s[1].replace("FIRST", use[0]).replace("SECOND", use[1]), s[0]);
                Validate.run(contract);
                List<String> errs = Typecheck.collect(contract);
                assertTrue(errs.stream().anyMatch(e -> e.contains("affine value 'this.sig' has already been consumed")),
                    s[0] + " " + String.join(", ", use) + ": " + errs);
            }
        }
    }
}
