package runar.lang.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * F-0450 (CL-BUG-302): StateSerializer flattened a grouped FixedArray value
 * without looking at its shape. {@code [[1,2,3],[4]]} in a 2x2 field has four
 * leaves, so it was written as {@code [[1,2],[3,4]]}, and extra leaves were
 * dropped.
 *
 * <p>Proves: a value whose length differs from the declared one at any depth is
 * refused, naming the element. Does NOT prove: that a well-shaped state is the
 * one the method expects.
 */
class F0450FixedArrayShapeTest {

    private static final List<RunarArtifact.StateField> FIELDS = List.of(new RunarArtifact.StateField(
        "grid", "FixedArray<FixedArray<bigint, 2>, 2>", 0, null,
        new RunarArtifact.FixedArrayMeta("FixedArray<bigint, 2>", 2,
            List.of("grid__0__0", "grid__0__1", "grid__1__0", "grid__1__1"))));

    private static BigInteger n(int v) {
        return BigInteger.valueOf(v);
    }

    private static void assertRefused(Object grid, String message) {
        Exception e = assertThrows(IllegalArgumentException.class,
            () -> StateSerializer.serialize(FIELDS, Map.of("grid", grid)));
        assertTrue(e.getMessage().contains(message), e.getMessage());
    }

    @Test
    void misshapedGridsAreRefused() {
        assertRefused(List.of(List.of(n(1), n(2), n(3)), List.of(n(4), n(5))), "'grid[0]' must have 2 elements, got 3");
        assertRefused(List.of(List.of(n(1), n(2), n(3)), List.of(n(4))), "'grid[0]' must have 2 elements, got 3");
        assertRefused(List.of(List.of(n(1), n(2)), List.of(n(3))), "'grid[1]' must have 2 elements, got 1");
        assertRefused(List.of(List.of(n(1), n(2)), List.of(n(3), n(4)), List.of(n(5), n(6))),
            "'grid' must have 2 elements, got 3");
        assertRefused(List.of(n(1), n(2)), "'grid[0]' must be a list of 2 elements, got BigInteger");
    }

    @Test
    void theDeclaredShapeAndTheLeafNamesAreAccepted() {
        String want = "0100000000000000" + "0200000000000000" + "0300000000000000" + "0400000000000000";
        assertEquals(want, StateSerializer.serialize(FIELDS,
            Map.of("grid", List.of(List.of(n(1), n(2)), List.of(n(3), n(4))))));
        assertEquals(want, StateSerializer.serialize(FIELDS,
            Map.of("grid__0__0", n(1), "grid__0__1", n(2), "grid__1__0", n(3), "grid__1__1", n(4))));
    }
}
