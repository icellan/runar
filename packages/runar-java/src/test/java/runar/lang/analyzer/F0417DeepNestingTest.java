package runar.lang.analyzer;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

/**
 * F-0417 (CL-BUG-103): collecting a path's opcodes recursed once per nested
 * OP_IF, so a hostile script of a few tens of kilobytes overflowed the stack.
 *
 * Proves: OP_IF OP_ELSE nested 20000 deep is analyzed, and the two paths that
 * differ in their first choice end at the right depths.
 */
class F0417DeepNestingTest {
    @Test
    void deeplyNestedBranchesDoNotOverflowTheStack() throws Exception {
        int n = 20_000;
        AnalysisResult r = Analyzer.analyzeScript("6367".repeat(n) + "51" + "68".repeat(n));
        assertEquals(256, r.paths.size());
        // Path 0 takes every ELSE and reaches OP_1; path 1 takes the first THEN.
        assertEquals(1, r.paths.get(0).stackDepthAtEnd);
        assertEquals(0, r.paths.get(1).stackDepthAtEnd);
    }
}
