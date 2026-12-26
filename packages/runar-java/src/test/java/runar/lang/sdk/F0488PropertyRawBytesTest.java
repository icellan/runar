package runar.lang.sdk;

import java.math.BigInteger;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * F-0488: a property holds the exact bytes the method wrote to it. `1 &gt;&gt; 1` leaves the
 * one byte 0x00, not the minimal (empty) zero, and stack lowering only renames the slot,
 * so a later read in the same method sees those bytes. The interpreter re-minimised the
 * value at the property: it passed a spend the script aborts (OP_ADD refuses the operand)
 * and refused one the script accepts (OP_AND on unequal widths).
 *
 * The script verdict of every case is proved on the real Spend engine by
 * packages/runar-sdk/src/__tests__/f0488-property-raw-bytes.test.ts, which has the same
 * cases. This file proves only that this tier agrees with it.
 */
class F0488PropertyRawBytesTest {

    @SuppressWarnings("unchecked")
    private static Object run(long x, long k, String anf) {
        return AnfInterpreter.executeStrict((Map<String, Object>) Json.parse(anf), "f",
            Map.of("v", BigInteger.valueOf(7)),
            Map.of("x", BigInteger.valueOf(x), "k", BigInteger.valueOf(k)), List.of()).newState.get("v");
    }

    private static void assertAborts(long x, long k, String anf) {
        RuntimeException e = assertThrows(RuntimeException.class, () -> run(x, k, anf));
        assertTrue(String.valueOf(e.getMessage()).contains("non-minimally encoded"), e.toString());
    }

    /** {@code this.v = x >> k; this.v = this.v + 1n} */
    @Test
    void nonMinimalZeroReadByAdd() {
        assertAborts(1, 1, """
            {"contractName":"Raw","properties":[{"name":"v","type":"bigint","readonly":false}],"methods":[
            {"name":"f","isPublic":true,"params":[{"name":"x","type":"bigint"},{"name":"k","type":"bigint"}],"body":[
              {"name":"t0","value":{"kind":"load_param","name":"x"}},
              {"name":"t1","value":{"kind":"load_param","name":"k"}},
              {"name":"t2","value":{"kind":"bin_op","op":">>","left":"t0","right":"t1"}},
              {"name":"t3","value":{"kind":"update_prop","name":"v","value":"t2"}},
              {"name":"t4","value":{"kind":"load_prop","name":"v"}},
              {"name":"t5","value":{"kind":"load_const","value":"1n"}},
              {"name":"t6","value":{"kind":"bin_op","op":"+","left":"t4","right":"t5"}},
              {"name":"t7","value":{"kind":"update_prop","name":"v","value":"t6"}}]}]}""");
    }

    /** {@code this.v = x >> k; this.v = this.v + 1n} */
    @Test
    void minimalShiftResultReadByAdd() {
        assertEquals(BigInteger.valueOf(2), run(2, 1, """
            {"contractName":"Raw","properties":[{"name":"v","type":"bigint","readonly":false}],"methods":[
            {"name":"f","isPublic":true,"params":[{"name":"x","type":"bigint"},{"name":"k","type":"bigint"}],"body":[
              {"name":"t0","value":{"kind":"load_param","name":"x"}},
              {"name":"t1","value":{"kind":"load_param","name":"k"}},
              {"name":"t2","value":{"kind":"bin_op","op":">>","left":"t0","right":"t1"}},
              {"name":"t3","value":{"kind":"update_prop","name":"v","value":"t2"}},
              {"name":"t4","value":{"kind":"load_prop","name":"v"}},
              {"name":"t5","value":{"kind":"load_const","value":"1n"}},
              {"name":"t6","value":{"kind":"bin_op","op":"+","left":"t4","right":"t5"}},
              {"name":"t7","value":{"kind":"update_prop","name":"v","value":"t6"}}]}]}"""));
    }

    /** {@code this.v = x << k; this.v = this.v & 5n} */
    @Test
    void widthKeptForALaterAnd() {
        assertEquals(BigInteger.valueOf(0), run(2, 8, """
            {"contractName":"Raw","properties":[{"name":"v","type":"bigint","readonly":false}],"methods":[
            {"name":"f","isPublic":true,"params":[{"name":"x","type":"bigint"},{"name":"k","type":"bigint"}],"body":[
              {"name":"t0","value":{"kind":"load_param","name":"x"}},
              {"name":"t1","value":{"kind":"load_param","name":"k"}},
              {"name":"t2","value":{"kind":"bin_op","op":"<<","left":"t0","right":"t1"}},
              {"name":"t3","value":{"kind":"update_prop","name":"v","value":"t2"}},
              {"name":"t4","value":{"kind":"load_prop","name":"v"}},
              {"name":"t5","value":{"kind":"load_const","value":"5n"}},
              {"name":"t6","value":{"kind":"bin_op","op":"&","left":"t4","right":"t5"}},
              {"name":"t7","value":{"kind":"update_prop","name":"v","value":"t6"}}]}]}"""));
    }

    /** {@code this.w(x, k); this.v = this.v + 1n, w(x, k) { this.v = x >> k }} */
    @Test
    void writtenByAHelper() {
        assertAborts(1, 1, """
            {"contractName":"Raw","properties":[{"name":"v","type":"bigint","readonly":false}],"methods":[
            {"name":"w","isPublic":false,"params":[{"name":"x","type":"bigint"},{"name":"k","type":"bigint"}],"body":[
              {"name":"t0","value":{"kind":"load_param","name":"x"}},
              {"name":"t1","value":{"kind":"load_param","name":"k"}},
              {"name":"t2","value":{"kind":"bin_op","op":">>","left":"t0","right":"t1"}},
              {"name":"t3","value":{"kind":"update_prop","name":"v","value":"t2"}}]},
            {"name":"f","isPublic":true,"params":[{"name":"x","type":"bigint"},{"name":"k","type":"bigint"}],"body":[
              {"name":"t0","value":{"kind":"load_param","name":"x"}},
              {"name":"t1","value":{"kind":"load_param","name":"k"}},
              {"name":"t2","value":{"kind":"load_const","value":"@this"}},
              {"name":"t3","value":{"kind":"method_call","object":"t2","method":"w","args":["t0","t1"]}},
              {"name":"t4","value":{"kind":"load_prop","name":"v"}},
              {"name":"t5","value":{"kind":"load_const","value":"1n"}},
              {"name":"t6","value":{"kind":"bin_op","op":"+","left":"t4","right":"t5"}},
              {"name":"t7","value":{"kind":"update_prop","name":"v","value":"t6"}}]}]}""");
    }

    /** {@code this.v = x >> k; this.v = this.r(), r() { return this.v + 1n }} */
    @Test
    void readByAHelper() {
        assertAborts(1, 1, """
            {"contractName":"Raw","properties":[{"name":"v","type":"bigint","readonly":false}],"methods":[
            {"name":"r","isPublic":false,"params":[],"body":[
              {"name":"t0","value":{"kind":"load_prop","name":"v"}},
              {"name":"t1","value":{"kind":"load_const","value":"1n"}},
              {"name":"t2","value":{"kind":"bin_op","op":"+","left":"t0","right":"t1"}}]},
            {"name":"f","isPublic":true,"params":[{"name":"x","type":"bigint"},{"name":"k","type":"bigint"}],"body":[
              {"name":"t0","value":{"kind":"load_param","name":"x"}},
              {"name":"t1","value":{"kind":"load_param","name":"k"}},
              {"name":"t2","value":{"kind":"bin_op","op":">>","left":"t0","right":"t1"}},
              {"name":"t3","value":{"kind":"update_prop","name":"v","value":"t2"}},
              {"name":"t4","value":{"kind":"load_const","value":"@this"}},
              {"name":"t5","value":{"kind":"method_call","object":"t4","method":"r","args":[]}},
              {"name":"t6","value":{"kind":"update_prop","name":"v","value":"t5"}}]}]}""");
    }

    /** {@code this.v = x >> k; this.z(k); this.v = this.v + 1n, z(k) { this.v = k }} */
    @Test
    void overwrittenByAHelper() {
        assertEquals(BigInteger.valueOf(2), run(1, 1, """
            {"contractName":"Raw","properties":[{"name":"v","type":"bigint","readonly":false}],"methods":[
            {"name":"z","isPublic":false,"params":[{"name":"k","type":"bigint"}],"body":[
              {"name":"t0","value":{"kind":"load_param","name":"k"}},
              {"name":"t1","value":{"kind":"update_prop","name":"v","value":"t0"}}]},
            {"name":"f","isPublic":true,"params":[{"name":"x","type":"bigint"},{"name":"k","type":"bigint"}],"body":[
              {"name":"t0","value":{"kind":"load_param","name":"x"}},
              {"name":"t1","value":{"kind":"load_param","name":"k"}},
              {"name":"t2","value":{"kind":"bin_op","op":">>","left":"t0","right":"t1"}},
              {"name":"t3","value":{"kind":"update_prop","name":"v","value":"t2"}},
              {"name":"t4","value":{"kind":"load_param","name":"k"}},
              {"name":"t5","value":{"kind":"load_const","value":"@this"}},
              {"name":"t6","value":{"kind":"method_call","object":"t5","method":"z","args":["t4"]}},
              {"name":"t7","value":{"kind":"load_prop","name":"v"}},
              {"name":"t8","value":{"kind":"load_const","value":"1n"}},
              {"name":"t9","value":{"kind":"bin_op","op":"+","left":"t7","right":"t8"}},
              {"name":"t10","value":{"kind":"update_prop","name":"v","value":"t9"}}]}]}"""));
    }
}
