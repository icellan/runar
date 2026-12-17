package runar.lang.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

/**
 * X-0044 round 2, review finding B1: where the compiled script ABORTS, the
 * SDK ANF interpreter must abort too.
 *
 * <p>{@code verifyRabinSig} used to answer false for padding &gt;= 65536 and
 * sig &gt;= n (n = 0 included). The compiled script aborts there, at two
 * OP_VERIFY gates (measured on the real Spend engine by
 * conformance/anf-interpreter/rabin-verdict-abort.test.ts), so a consumer such
 * as {@code assert(!verifyRabinSig(..))} or the any-of-N {@code ||} pattern
 * reported a spend valid that the chain rejects.
 *
 * <p>Proves: on the conformance probe the abort inputs throw
 * {@link AnfInterpreter.InterpreterException} with the shared diagnostic in
 * lenient and strict mode, the in-range controls still answer, and an operand
 * type the arm does not recognise is refused. Does not prove: anything about
 * the compiled script (the conformance suite checks that).
 */
class X0044RabinVerdictTest {

    private static final BigInteger N = new BigInteger(
        "1852673427797059126777135760139020137744618460251467317973768694675137031965589");
    private static final BigInteger SIG = new BigInteger(
        "1011159305375618200267677620818782366501514136804506503535747769708739280075305");
    private static final String MSG = "582d3030343420726162696e20766572646963742070726f6265";
    private static final String OTHER = "582d3030343420726162696e2070726f6265";
    private static final String PAD_ABORT = "verifyRabinSig: padding >= 65536, the script aborts here (OP_VERIFY)";
    private static final String SIG_ABORT = "verifyRabinSig: sig >= n, the script aborts here (OP_VERIFY)";

    private static Map<String, Object> anf() throws Exception {
        Path p = Path.of("../../conformance/anf-interpreter/programs/rabin-verdict-probe.anf.json");
        return Json.asObject(Json.parse(Files.readString(p)));
    }

    private static Map<String, Object> args(Object sig, Object padding) {
        Map<String, Object> a = new HashMap<>();
        a.put("msg", MSG);
        a.put("sig", sig);
        a.put("padding", padding);
        a.put("otherMsg", OTHER);
        return a;
    }

    private static Map<String, Object> state() {
        Map<String, Object> s = new HashMap<>();
        s.put("okValid", false);
        s.put("okInvalid", true);
        return s;
    }

    private static void expectAbort(BigInteger pk, Map<String, Object> a, String diag) throws Exception {
        Map<String, Object> program = anf();
        List<Object> ctor = List.of(pk, false, true);
        Exception lenient = assertThrows(AnfInterpreter.InterpreterException.class,
            () -> AnfInterpreter.computeNewStateAndDataOutputs(program, "probe", state(), a, ctor));
        assertTrue(lenient.getMessage().contains(diag), lenient.getMessage());
        Exception strict = assertThrows(AnfInterpreter.InterpreterException.class,
            () -> AnfInterpreter.executeStrict(program, "probe", state(), a, ctor));
        assertTrue(strict.getMessage().contains(diag), strict.getMessage());
    }

    @Test
    void scriptAbortInputsAbort() throws Exception {
        expectAbort(N, args(N, "04"), SIG_ABORT);
        expectAbort(N, args(SIG.add(N), "04"), SIG_ABORT);
        expectAbort(N, args(SIG, "000001"), PAD_ABORT);
        expectAbort(BigInteger.ZERO, args(BigInteger.ZERO, ""), SIG_ABORT);
    }

    @Test
    void inRangeControlsStillAnswer() throws Exception {
        Map<String, Object> s = AnfInterpreter.computeNewStateAndDataOutputs(
            anf(), "probe", state(), args(SIG, "0400"), List.of(N, false, true)).newState;
        assertEquals(true, s.get("okValid"));
        assertEquals(false, s.get("okInvalid"));
        s = AnfInterpreter.computeNewStateAndDataOutputs(
            anf(), "probe", state(), args(SIG, "ffff"), List.of(N, false, true)).newState;
        assertEquals(false, s.get("okValid"));
    }

    @Test
    void unsupportedOperandIsRefused() {
        Exception e = assertThrows(AnfInterpreter.InterpreterException.class,
            () -> AnfInterpreter.computeNewStateAndDataOutputs(
                anf(), "probe", state(), args(SIG, List.of(4, 0)), List.of(N, false, true)));
        assertTrue(e.getMessage().contains("unsupported operand"), e.getMessage());
    }
}
