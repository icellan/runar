package runar.compiler.passes;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import runar.compiler.frontend.JavaParser;
import runar.compiler.ir.anf.AnfProgram;
import runar.compiler.ir.ast.ContractNode;
import runar.compiler.ir.stack.DropOp;
import runar.compiler.ir.stack.IfOp;
import runar.compiler.ir.stack.NipOp;
import runar.compiler.ir.stack.OpcodeOp;
import runar.compiler.ir.stack.OverOp;
import runar.compiler.ir.stack.PushOp;
import runar.compiler.ir.stack.StackMethod;
import runar.compiler.ir.stack.StackOp;
import runar.compiler.ir.stack.StackProgram;
import runar.compiler.ir.stack.SwapOp;

/**
 * Lowering tests for the 8 math builtins {@code clamp}, {@code pow},
 * {@code mulDiv}, {@code sqrt}, {@code gcd}, {@code divmod}, {@code log2},
 * {@code sign}. Each is a direct port of the Go reference at
 * {@code compilers/go/codegen/stack.go} (lines ~3312-3730), so the assertions
 * here check the exact opcode shape (counts of conditional rounds, verbatim
 * opcode codes, structural ops) the Go compiler emits. A divergence between
 * Java and Go would surface as a conformance-runner mismatch but these unit
 * tests catch it directly without rebuilding the cross-compiler harness.
 */
class MathBuiltinsLowerTest {

    private static StackProgram compile(String src, String file) {
        ContractNode contract = JavaParser.parse(src, file);
        Validate.run(contract);
        Typecheck.run(contract);
        AnfProgram anf = AnfLower.run(contract);
        return StackLower.run(anf);
    }

    private static StackMethod findMethod(StackProgram p, String name) {
        for (StackMethod m : p.methods()) {
            if (m.name().equals(name)) return m;
        }
        throw new IllegalArgumentException("method not found: " + name);
    }

    /**
     * Build a stateless contract that calls a single math builtin and
     * asserts the result equals zero (so the builtin call is reachable
     * but the test doesn't need to know the runtime value). Returns the
     * top-level (non-nested) ops emitted for the public method.
     */
    private static List<StackOp> compileSingleCall(String body) {
        String src = """
            package fixture;

            import runar.lang.SmartContract;
            import runar.lang.annotations.Public;
            import runar.lang.annotations.Readonly;
            import runar.lang.types.Bigint;

            import static runar.lang.Builtins.assertThat;
            import static runar.lang.Builtins.abs;
            import static runar.lang.Builtins.clamp;
            import static runar.lang.Builtins.pow;
            import static runar.lang.Builtins.mulDiv;
            import static runar.lang.Builtins.sqrt;
            import static runar.lang.Builtins.gcd;
            import static runar.lang.Builtins.divmod;
            import static runar.lang.Builtins.log2;
            import static runar.lang.Builtins.sign;

            class M extends SmartContract {
                @Readonly Bigint a;
                @Readonly Bigint b;
                @Readonly Bigint c;
                M(Bigint a, Bigint b, Bigint c) {
                    super(a, b, c);
                    this.a = a;
                    this.b = b;
                    this.c = c;
                }
                @Public
                void m() {
                    %s
                }
            }
            """.formatted(body);
        StackProgram p = compile(src, "M.runar.java");
        return findMethod(p, "m").ops();
    }

    /** Count opcode hits of {@code code} at any depth (including IfOp branches). */
    private static int countOpcode(List<StackOp> ops, String code) {
        int n = 0;
        for (StackOp op : ops) {
            if (op instanceof OpcodeOp o && o.code().equals(code)) n++;
            if (op instanceof IfOp i) {
                if (i.thenBranch() != null) n += countOpcode(i.thenBranch(), code);
                if (i.elseBranch() != null) n += countOpcode(i.elseBranch(), code);
            }
        }
        return n;
    }

    /** Count IfOps at any depth (including IfOp branches). */
    private static int countIfOps(List<StackOp> ops) {
        int n = 0;
        for (StackOp op : ops) {
            if (op instanceof IfOp i) {
                n++;
                if (i.thenBranch() != null) n += countIfOps(i.thenBranch());
                if (i.elseBranch() != null) n += countIfOps(i.elseBranch());
            }
        }
        return n;
    }

    /** Count direct (non-recursive) IfOps. */
    private static int countIfOpsTopLevel(List<StackOp> ops) {
        int n = 0;
        for (StackOp op : ops) if (op instanceof IfOp) n++;
        return n;
    }

    /* ================================================================== */
    /* clamp(val, lo, hi) — OP_MAX then OP_MIN                            */
    /* ================================================================== */

    @Test
    void clampEmitsMaxThenMin() {
        List<StackOp> ops = compileSingleCall(
            "Bigint r = clamp(this.a, this.b, this.c); assertThat(r >= Bigint.ZERO);"
        );
        // Find the OP_MAX/OP_MIN — both must appear at top level (not in IF).
        int maxOps = countOpcode(ops, "OP_MAX");
        int minOps = countOpcode(ops, "OP_MIN");
        assertTrue(maxOps >= 1, "clamp must emit OP_MAX");
        assertTrue(minOps >= 1, "clamp must emit OP_MIN");
    }

    @Test
    void clampDoesNotEmitMul() {
        List<StackOp> ops = compileSingleCall(
            "Bigint r = clamp(this.a, this.b, this.c); assertThat(r >= Bigint.ZERO);"
        );
        // clamp is purely OP_MAX/OP_MIN — no multiplication should appear.
        // (OP_MUL/OP_DIV would show up only if the dispatch fell through to
        //  another builtin or to the unknown-builtin throw.)
        assertEquals(0, countOpcode(ops, "OP_MUL"), "clamp must not multiply");
    }

    /* ================================================================== */
    /* pow(base, exp) — 32 conditional-multiply rounds                     */
    /* ================================================================== */

    @Test
    void powEmits32ConditionalMultiplyRounds() {
        List<StackOp> ops = compileSingleCall(
            "Bigint r = pow(this.a, this.b); assertThat(r >= Bigint.ZERO);"
        );
        // Each round emits an IfOp with {OVER, OP_MUL}. Count IfOps at the
        // call site — there's exactly one outer IF per round (32 rounds).
        // Also one initial OP_PICK per round.
        assertEquals(32, countOpcode(ops, "OP_PICK"),
            "pow must emit exactly 32 OP_PICK opcodes (one per loop iteration)");
        assertEquals(32, countOpcode(ops, "OP_GREATERTHAN"),
            "pow must emit exactly 32 OP_GREATERTHAN opcodes");
        assertEquals(32, countOpcode(ops, "OP_MUL"),
            "pow must emit exactly 32 OP_MUL opcodes (one inside each IF branch)");
    }

    @Test
    void powGuardsTheExponentDomainBeforeUnrolling() {
        // R-169, the pow half. The 32 rounds compute base^min(exp, 32), so
        // without a guard an exponent outside 0..32 returned that CLAMPED
        // value with no error -- measured on the real VM at pow(2,40) = 2^32.
        // The constant folder computed the TRUE power for exp <= 256 and the
        // reference interpreter is exact for every exp >= 0, so one builtin
        // meant three different things. All three now refuse outside 0..32.
        //
        // Pinned as an ORDERED window sited BEFORE the first round, not as a
        // membership test: a guard emitted after the SWAP would be reading the
        // base rather than the exponent, and one without OP_VERIFY would leave
        // a boolean on the stack instead of aborting.
        List<StackOp> ops = compileSingleCall(
            "Bigint r = pow(this.a, this.b); assertThat(r >= Bigint.ZERO);"
        );
        int w = -1;
        for (int i = 0; i < ops.size(); i++) {
            if (ops.get(i) instanceof OpcodeOp o && o.code().equals("OP_WITHIN")) {
                assertEquals(-1, w, "pow must emit exactly one OP_WITHIN");
                w = i;
            }
        }
        assertTrue(w >= 3, "pow must emit an OP_WITHIN exponent guard");
        assertTrue(ops.get(w - 3) instanceof OpcodeOp o0 && o0.code().equals("OP_DUP"),
            "the guard must DUP the exponent");
        assertEquals(java.math.BigInteger.ZERO, pushInt(ops.get(w - 2)),
            "guard lower bound must be 0");
        assertEquals(java.math.BigInteger.valueOf(StackLower.POW_EXPONENT_LIMIT + 1),
            pushInt(ops.get(w - 1)),
            "guard upper bound must be POW_EXPONENT_LIMIT + 1 = 33; OP_WITHIN is "
                + "half-open, so a bound of 32 would reject the largest exponent "
                + "the unroll can actually compute");
        assertTrue(ops.get(w + 1) instanceof OpcodeOp o1 && o1.code().equals("OP_VERIFY"),
            "the domain check must ABORT, not leave a boolean on the stack");

        int firstRound = -1;
        for (int i = 0; i < ops.size(); i++) {
            if (ops.get(i) instanceof IfOp) { firstRound = i; break; }
        }
        assertTrue(firstRound > w,
            "the exponent guard must run before the first unrolled round");
    }

    /** The BigInteger a push op carries, or null if it is not an integer push. */
    private static java.math.BigInteger pushInt(StackOp op) {
        if (op instanceof PushOp p && p.value().raw() instanceof java.math.BigInteger b) {
            return b;
        }
        return null;
    }

    @Test
    void powEmitsFinalDoubleNip() {
        List<StackOp> ops = compileSingleCall(
            "Bigint r = pow(this.a, this.b); assertThat(r >= Bigint.ZERO);"
        );
        // After 32 rounds the result is at TOS with exp+base below; two NIP
        // ops drop them. We can't trivially assert "exactly 2 trailing NIPs"
        // without tracking position, but we can count NIPs at top level.
        long nipCount = ops.stream().filter(op -> op instanceof NipOp).count();
        assertTrue(nipCount >= 2, "pow must emit at least 2 NIP ops to drop exp+base");
    }

    /* ================================================================== */
    /* mulDiv(a, b, c) — OP_MUL then OP_DIV                                */
    /* ================================================================== */

    @Test
    void mulDivEmitsMulThenDiv() {
        List<StackOp> ops = compileSingleCall(
            "Bigint r = mulDiv(this.a, this.b, this.c); assertThat(r >= Bigint.ZERO);"
        );
        assertEquals(1, countOpcode(ops, "OP_MUL"),
            "mulDiv must emit exactly 1 OP_MUL");
        assertEquals(1, countOpcode(ops, "OP_DIV"),
            "mulDiv must emit exactly 1 OP_DIV");
    }

    /* ================================================================== */
    /* sqrt(n) — IF { 16 Newton iterations + nip }                         */
    /* ================================================================== */

    @Test
    void sqrtEmits256MinClampedNewtonRounds() {
        List<StackOp> ops = compileSingleCall(
            "Bigint r = sqrt(this.a); assertThat(r >= Bigint.ZERO);"
        );
        // R-169. Each round emits: OVER OVER OP_DIV OVER OP_ADD push2 OP_DIV OP_MIN.
        // The 0-guard is wrapped in an IF; the rounds live INSIDE that IF.
        // At 256 rounds: 512 OP_DIV (2 per round), 256 OP_ADD, 768 OVER (3 per
        // round), 256 OP_MIN.
        assertEquals(512, countOpcode(ops, "OP_DIV"),
            "sqrt must emit 512 OP_DIV (2 per Newton round × 256)");
        assertEquals(256, countOpcode(ops, "OP_ADD"),
            "sqrt must emit 256 OP_ADD (1 per Newton round)");
        // The third OVER per round is what preserves the previous iterate so
        // OP_MIN can clamp against it — it IS the convergence break. Without it
        // integer Newton oscillates between floor(sqrt(n)) and floor+1 and a
        // fixed round count returns whichever side the parity lands on.
        long deepOver = deepCountOver(ops);
        assertEquals(768, deepOver, "sqrt must emit 768 OVER ops (3 per round × 256)");
        assertEquals(256, countOpcode(ops, "OP_MIN"),
            "sqrt must emit 256 OP_MIN — one per round, the convergence break");
    }

    private static long deepCountOver(List<StackOp> ops) {
        long n = 0;
        for (StackOp op : ops) {
            if (op instanceof OverOp) n++;
            if (op instanceof IfOp i) {
                if (i.thenBranch() != null) n += deepCountOver(i.thenBranch());
                if (i.elseBranch() != null) n += deepCountOver(i.elseBranch());
            }
        }
        return n;
    }

    @Test
    void sqrtEmitsZeroGuardIf() {
        List<StackOp> ops = compileSingleCall(
            "Bigint r = sqrt(this.a); assertThat(r >= Bigint.ZERO);"
        );
        // The Newton iteration is wrapped in a single OP_IF guard at the
        // top level for the call site. There's one DUP before the IF.
        assertTrue(countIfOpsTopLevel(ops) >= 1, "sqrt must wrap iterations in IF");
    }

    /* ================================================================== */
    /* gcd(a, b) — 256 iterations + final OP_NOT OP_VERIFY (F-0049)        */
    /* ================================================================== */

    @Test
    void gcdEmits256IterationsAndFinalZeroCheck() {
        List<StackOp> ops = compileSingleCall(
            "Bigint r = gcd(this.a, this.b); assertThat(r >= Bigint.ZERO);"
        );
        // Per iteration: OP_DUP OP_0NOTEQUAL IF { OP_TUCK OP_MOD }.
        // 256 iterations × 1 OP_TUCK each (inside IF) + 0 OP_TUCK at top.
        assertEquals(256, countOpcode(ops, "OP_TUCK"),
            "gcd must emit 256 OP_TUCK (one per iteration, inside IF)");
        assertEquals(256, countOpcode(ops, "OP_MOD"),
            "gcd must emit 256 OP_MOD (one per iteration)");
        // OP_DUP + OP_0NOTEQUAL pairs: 256 each at top level
        assertEquals(256, countOpcode(ops, "OP_0NOTEQUAL"),
            "gcd must emit 256 OP_0NOTEQUAL (one per iteration)");
        // Both operands are abs'd up front: 2 OP_ABS at top level.
        assertEquals(2, countOpcode(ops, "OP_ABS"),
            "gcd must emit exactly 2 OP_ABS (one per operand)");
        // The last round is followed by OP_NOT OP_VERIFY: abort unless the
        // last remainder is zero.
        int lastIf = -1;
        for (int i = 0; i < ops.size(); i++) if (ops.get(i) instanceof IfOp) lastIf = i;
        assertEquals("OP_NOT", ((OpcodeOp) ops.get(lastIf + 1)).code());
        assertEquals("OP_VERIFY", ((OpcodeOp) ops.get(lastIf + 2)).code());
    }

    /* ================================================================== */
    /* divmod(a, b) — OP_2DUP, OP_DIV, ROT, ROT, OP_MOD, drop              */
    /* ================================================================== */

    @Test
    void divmodEmitsExactOpSequence() {
        List<StackOp> ops = compileSingleCall(
            "Bigint r = divmod(this.a, this.b); assertThat(r >= Bigint.ZERO);"
        );
        assertEquals(1, countOpcode(ops, "OP_2DUP"),
            "divmod must emit exactly 1 OP_2DUP");
        assertEquals(1, countOpcode(ops, "OP_DIV"),
            "divmod must emit exactly 1 OP_DIV");
        assertEquals(2, countOpcode(ops, "OP_ROT"),
            "divmod must emit exactly 2 OP_ROT");
        assertEquals(1, countOpcode(ops, "OP_MOD"),
            "divmod must emit exactly 1 OP_MOD");
    }

    @Test
    void divmodOrderingMatchesGoReference() {
        // Walk the call site and confirm: 2DUP -> DIV -> ROT -> ROT -> MOD -> DROP
        List<StackOp> ops = compileSingleCall(
            "Bigint r = divmod(this.a, this.b); assertThat(r >= Bigint.ZERO);"
        );
        // Find the index of OP_2DUP and check the next 5 opcodes.
        int idx2dup = -1;
        for (int i = 0; i < ops.size(); i++) {
            if (ops.get(i) instanceof OpcodeOp o && "OP_2DUP".equals(o.code())) {
                idx2dup = i;
                break;
            }
        }
        assertTrue(idx2dup >= 0, "Expected OP_2DUP somewhere in the op stream");
        List<String> expected = List.of("OP_DIV", "OP_ROT", "OP_ROT", "OP_MOD");
        for (int k = 0; k < expected.size(); k++) {
            StackOp op = ops.get(idx2dup + 1 + k);
            assertTrue(op instanceof OpcodeOp,
                "Expected opcode at offset " + (k + 1) + " after OP_2DUP, got " + op);
            assertEquals(expected.get(k), ((OpcodeOp) op).code(),
                "divmod opcode sequence diverges from Go reference at offset " + (k + 1));
        }
        // Followed by a DropOp to drop the remainder.
        assertTrue(ops.get(idx2dup + 5) instanceof DropOp,
            "divmod must end with a DROP to discard the remainder");
    }

    /* ================================================================== */
    /* log2(n) — exact read of the minimal encoding (N-103)                */
    /* ================================================================== */

    /**
     * N-103 (user decision R86, 2026-10-21): this used to pin the 64-iteration
     * halving loop (64 OP_DUP / OP_GREATERTHAN / OP_DIV / OP_1ADD, 64 IF
     * blocks), which capped log2 at 64. The lowering is now an exact,
     * branch-free read of the operand's minimal encoding; this pins the whole
     * sequence. Execution is covered by
     * conformance/negatives/n103-log2-exact-parity.test.ts.
     */
    @Test
    void log2ReadsTheMinimalEncodingExactly() {
        List<StackOp> ops = compileSingleCall(
            "Bigint r = log2(this.a); assertThat(r >= Bigint.ZERO);"
        );
        List<String> want = new ArrayList<>(List.of(
            "OP_BIN2NUM", "OP_DUP", "PUSH(0)", "OP_GREATERTHAN", "OP_VERIFY",
            "OP_SIZE", "OP_1SUB", "OP_TUCK", "OP_SPLIT", "OP_NIP", "OP_BIN2NUM",
            "OP_SWAP", "PUSH(8)", "OP_MUL", "OP_1SUB"));
        for (int c : new int[]{1, 2, 4, 8, 16, 32, 64}) {
            want.addAll(List.of("OP_OVER", "PUSH(" + c + ")", "OP_GREATERTHANOREQUAL", "OP_ADD"));
        }
        want.add("OP_NIP");
        List<String> got = new ArrayList<>();
        for (StackOp op : ops) {
            if (op instanceof OpcodeOp o) got.add(o.code());
            else if (pushInt(op) != null) got.add("PUSH(" + pushInt(op) + ")");
            else got.add(op.op());
        }
        assertTrue(java.util.Collections.indexOfSubList(got, want) >= 0,
            "log2 must emit the N-103 sequence " + want + ", got " + got);
        assertEquals(0, countIfOpsTopLevel(ops), "log2 must be branch-free");
    }

    /* ================================================================== */
    /* sign(x) — OP_DUP IF { OP_DUP OP_ABS swap OP_DIV }                    */
    /* ================================================================== */

    @Test
    void signEmitsZeroGuardedDivision() {
        List<StackOp> ops = compileSingleCall(
            "Bigint r = sign(this.a); assertThat(r >= Bigint.ZERO);"
        );
        // Outer OP_DUP, then IF with body { OP_DUP, OP_ABS, swap, OP_DIV }
        assertEquals(1, countIfOpsTopLevel(ops),
            "sign must emit exactly 1 top-level IF guard");
        // Recursively count: 2 OP_DUP (one outer, one in IF), 1 OP_ABS, 1 OP_DIV
        assertEquals(2, countOpcode(ops, "OP_DUP"),
            "sign must emit 2 OP_DUP (outer + inside IF)");
        assertEquals(1, countOpcode(ops, "OP_ABS"),
            "sign must emit 1 OP_ABS inside the IF");
        assertEquals(1, countOpcode(ops, "OP_DIV"),
            "sign must emit 1 OP_DIV inside the IF");
    }

    @Test
    void signIfBodyContainsExactSequence() {
        List<StackOp> ops = compileSingleCall(
            "Bigint r = sign(this.a); assertThat(r >= Bigint.ZERO);"
        );
        // Locate the IF and inspect its body.
        IfOp ifOp = null;
        for (StackOp op : ops) {
            if (op instanceof IfOp i) {
                ifOp = i;
                break;
            }
        }
        assertNotNull(ifOp, "Expected an IF op for the sign zero-guard");
        List<StackOp> body = ifOp.thenBranch();
        assertNotNull(body);
        assertEquals(4, body.size(), "sign IF body has 4 ops");
        assertTrue(body.get(0) instanceof OpcodeOp o1 && "OP_DUP".equals(o1.code()));
        assertTrue(body.get(1) instanceof OpcodeOp o2 && "OP_ABS".equals(o2.code()));
        assertTrue(body.get(2) instanceof SwapOp);
        assertTrue(body.get(3) instanceof OpcodeOp o4 && "OP_DIV".equals(o4.code()));
    }

    /* ================================================================== */
    /* Negative path: passing wrong arity to a math builtin is rejected at  */
    /* typecheck (BuiltinRegistry). The lowerer is never reached for these. */
    /* ================================================================== */

    @Test
    void wrongArityRejectedBeforeLowering() {
        // clamp wants 3 args; pass only 2.
        String src = """
            package fixture;
            import runar.lang.SmartContract;
            import runar.lang.annotations.Public;
            import runar.lang.annotations.Readonly;
            import runar.lang.types.Bigint;
            import static runar.lang.Builtins.assertThat;
            import static runar.lang.Builtins.clamp;
            class M extends SmartContract {
                @Readonly Bigint a;
                M(Bigint a) {
                    super(a);
                    this.a = a;
                }
                @Public
                void m() {
                    Bigint r = clamp(this.a, this.a);
                    assertThat(r >= Bigint.ZERO);
                }
            }
            """;
        // Either parse, validate, or typecheck must reject before reaching lowerClamp.
        assertThrows(Exception.class, () -> compile(src, "M.runar.java"),
            "Expected an arity rejection before reaching the lowerer");
    }

    @Test
    void allEightBuiltinsCompose() {
        // Build a single method that calls all 8 builtins in a chain;
        // proves the dispatch table doesn't mistakenly fall through to
        // the "unknown builtin" throw for any of them.
        String body = """
            Bigint x = pow(this.a, this.b);
            Bigint y = mulDiv(x, this.b, this.c);
            Bigint z = clamp(y, this.a, this.c);
            Bigint w = sqrt(z);
            Bigint v = gcd(w, this.b);
            Bigint u = divmod(v, this.b);
            Bigint t = log2(u);
            Bigint s = sign(t);
            assertThat(s >= Bigint.ZERO);
            """;
        // Should not throw.
        List<StackOp> ops = compileSingleCall(body);
        assertNotNull(ops);
        assertTrue(ops.size() > 0);
    }

    /* ================================================================== */
    /* Constants matching the Go reference                                  */
    /* ================================================================== */

    @Test
    void powIterationsMatchGoReference32() {
        // Go's lowerPow at compilers/go/codegen/stack.go:3470 uses
        // const maxPowIterations = 32. Java MUST match.
        List<StackOp> ops = compileSingleCall(
            "Bigint r = pow(this.a, this.b); assertThat(r >= Bigint.ZERO);"
        );
        assertEquals(32, countIfOpsTopLevel(ops),
            "Java pow must emit exactly 32 top-level IF rounds (Go reference)");
    }

    @Test
    void sqrtIterationsMatchGoReference256() {
        // Go's lowerSqrt uses const sqrtIterations = 256 (R-169). 16 was not
        // short by a tuning margin: seeded at guess = n the iterate only halves
        // per round until it nears sqrt(n), so ~log2(n)/2 rounds are needed —
        // 20 for a 32-bit n, 37 for 64-bit, 135 for 256-bit. 256 also matches
        // the constant folder's bound, which is what makes the emitted script
        // the same function as the folder rather than merely close to it.
        List<StackOp> ops = compileSingleCall(
            "Bigint r = sqrt(this.a); assertThat(r >= Bigint.ZERO);"
        );
        // 256 rounds × OP_ADD = 256
        assertEquals(256, countOpcode(ops, "OP_ADD"),
            "Java sqrt must emit exactly 256 OP_ADDs (Go reference: 256 rounds)");
    }

    @Test
    void gcdIterationsMatchGoReference256() {
        // Go's lowerGcd at stack.go:3623 uses const gcdIterations = 256.
        List<StackOp> ops = compileSingleCall(
            "Bigint r = gcd(this.a, this.b); assertThat(r >= Bigint.ZERO);"
        );
        // 256 iterations of {OP_DUP OP_0NOTEQUAL IF{OP_TUCK OP_MOD}}
        assertEquals(256, countIfOpsTopLevel(ops),
            "Java gcd must emit exactly 256 top-level IF rounds (Go reference)");
    }

    @Test
    void log2IsBranchFreeLikeGoReference() {
        // N-103 (R86, 2026-10-21): Go's lowerLog2 no longer unrolls 64 IF
        // rounds (the loop that capped log2 at 64); it is branch-free.
        List<StackOp> ops = compileSingleCall(
            "Bigint r = log2(this.a); assertThat(r >= Bigint.ZERO);"
        );
        assertEquals(0, countIfOpsTopLevel(ops),
            "Java log2 must emit no IF rounds (Go reference)");
    }
}
