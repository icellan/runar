package runar.compiler.passes;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import runar.compiler.ir.anf.AnfBinding;
import runar.compiler.ir.anf.AnfMethod;
import runar.compiler.ir.anf.AnfParam;
import runar.compiler.ir.anf.AnfProgram;
import runar.compiler.ir.anf.AnfValue;
import runar.compiler.ir.anf.Assert;
import runar.compiler.ir.anf.BigIntConst;
import runar.compiler.ir.anf.BinOp;
import runar.compiler.ir.anf.BoolConst;
import runar.compiler.ir.anf.BytesConst;
import runar.compiler.ir.anf.Call;
import runar.compiler.ir.anf.If;
import runar.compiler.ir.anf.CheckPreimage;
import runar.compiler.ir.anf.LoadConst;
import runar.compiler.ir.anf.LoadParam;
import runar.compiler.ir.anf.UnaryOp;
import runar.compiler.ir.anf.UpdateProp;

/**
 * Unit tests for {@link ConstantFold}.
 *
 * <p>Each test hand-builds an ANF method with the smallest possible body
 * that exercises the rule under test, runs the pass, and asserts both the
 * shape of the resulting binding and that the original side-effecting
 * bindings remain untouched.
 */
class ConstantFoldTest {

    // ---------------------------------------------------------------
    // Builders
    // ---------------------------------------------------------------

    private static AnfBinding bind(String name, AnfValue v) {
        return new AnfBinding(name, v, null);
    }

    private static AnfBinding bigIntConst(String name, long v) {
        return bind(name, new LoadConst(new BigIntConst(BigInteger.valueOf(v))));
    }

    private static AnfBinding boolConst(String name, boolean v) {
        return bind(name, new LoadConst(new BoolConst(v)));
    }

    private static AnfBinding bytesConst(String name, String hex) {
        return bind(name, new LoadConst(new BytesConst(hex)));
    }

    private static AnfProgram singleMethodProgram(List<AnfBinding> body) {
        AnfMethod m = new AnfMethod("test", List.<AnfParam>of(), body, true);
        return new AnfProgram("Test", List.of(), List.of(m));
    }

    private static AnfMethod soleMethod(AnfProgram p) {
        return p.methods().get(0);
    }

    private static AnfBinding findBinding(AnfMethod m, String name) {
        for (AnfBinding b : m.body()) {
            if (b.name().equals(name)) return b;
        }
        throw new AssertionError("no binding " + name);
    }

    private static BigInteger bigInt(AnfValue v) {
        assertTrue(v instanceof LoadConst);
        LoadConst lc = (LoadConst) v;
        assertTrue(lc.value() instanceof BigIntConst, "expected BigIntConst, got " + lc.value());
        return ((BigIntConst) lc.value()).value();
    }

    private static boolean boolVal(AnfValue v) {
        assertTrue(v instanceof LoadConst);
        LoadConst lc = (LoadConst) v;
        assertTrue(lc.value() instanceof BoolConst, "expected BoolConst, got " + lc.value());
        return ((BoolConst) lc.value()).value();
    }

    private static String hex(AnfValue v) {
        assertTrue(v instanceof LoadConst);
        LoadConst lc = (LoadConst) v;
        assertTrue(lc.value() instanceof BytesConst, "expected BytesConst, got " + lc.value());
        return ((BytesConst) lc.value()).hex();
    }

    // ---------------------------------------------------------------
    // Arithmetic folding
    // ---------------------------------------------------------------

    @Test
    void foldsAddition() {
        // t0=2, t1=3, t2 = t0 + t1  ->  t2 = 5
        List<AnfBinding> body = List.of(
            bigIntConst("t0", 2),
            bigIntConst("t1", 3),
            bind("t2", new BinOp("+", "t0", "t1", null))
        );
        AnfProgram out = ConstantFold.run(singleMethodProgram(body));
        assertEquals(BigInteger.valueOf(5), bigInt(findBinding(soleMethod(out), "t2").value()));
    }

    @Test
    void foldsChainedArithmetic() {
        // t0=10, t1=2, t2=t0-t1, t3=t2*t1, t4=t3/t1  -> all fold
        List<AnfBinding> body = List.of(
            bigIntConst("t0", 10),
            bigIntConst("t1", 2),
            bind("t2", new BinOp("-", "t0", "t1", null)),
            bind("t3", new BinOp("*", "t2", "t1", null)),
            bind("t4", new BinOp("/", "t3", "t1", null))
        );
        AnfMethod m = soleMethod(ConstantFold.run(singleMethodProgram(body)));
        assertEquals(BigInteger.valueOf(8), bigInt(findBinding(m, "t2").value()));
        assertEquals(BigInteger.valueOf(16), bigInt(findBinding(m, "t3").value()));
        assertEquals(BigInteger.valueOf(8), bigInt(findBinding(m, "t4").value()));
    }

    @Test
    void doesNotFoldDivisionByZero() {
        // t0=5, t1=0, t2 = t0 / t1  ->  unchanged
        List<AnfBinding> body = List.of(
            bigIntConst("t0", 5),
            bigIntConst("t1", 0),
            bind("t2", new BinOp("/", "t0", "t1", null))
        );
        AnfMethod m = soleMethod(ConstantFold.run(singleMethodProgram(body)));
        assertTrue(findBinding(m, "t2").value() instanceof BinOp);
    }

    @Test
    void foldsRemainderSignsLikeJsBigInt() {
        // (-7) % 3 -> -1 (sign follows dividend), matching the Python
        // and Go reference behaviour.
        List<AnfBinding> body = List.of(
            bigIntConst("t0", -7),
            bigIntConst("t1", 3),
            bind("t2", new BinOp("%", "t0", "t1", null))
        );
        AnfMethod m = soleMethod(ConstantFold.run(singleMethodProgram(body)));
        assertEquals(BigInteger.valueOf(-1), bigInt(findBinding(m, "t2").value()));
    }

    @Test
    void foldsTruncatedDivision() {
        // (-7) / 2 -> -3 (truncation toward zero)
        List<AnfBinding> body = List.of(
            bigIntConst("t0", -7),
            bigIntConst("t1", 2),
            bind("t2", new BinOp("/", "t0", "t1", null))
        );
        AnfMethod m = soleMethod(ConstantFold.run(singleMethodProgram(body)));
        assertEquals(BigInteger.valueOf(-3), bigInt(findBinding(m, "t2").value()));
    }

    // ---------------------------------------------------------------
    // Comparison folding
    // ---------------------------------------------------------------

    @Test
    void foldsComparisonOperators() {
        List<AnfBinding> body = List.of(
            bigIntConst("t0", 5),
            bigIntConst("t1", 3),
            bind("eq", new BinOp("===", "t0", "t1", null)),
            bind("ne", new BinOp("!==", "t0", "t1", null)),
            bind("lt", new BinOp("<", "t0", "t1", null)),
            bind("ge", new BinOp(">=", "t0", "t1", null))
        );
        AnfMethod m = soleMethod(ConstantFold.run(singleMethodProgram(body)));
        assertEquals(false, boolVal(findBinding(m, "eq").value()));
        assertEquals(true, boolVal(findBinding(m, "ne").value()));
        assertEquals(false, boolVal(findBinding(m, "lt").value()));
        assertEquals(true, boolVal(findBinding(m, "ge").value()));
    }

    // ---------------------------------------------------------------
    // Bitwise folding
    // ---------------------------------------------------------------

    @Test
    void doesNotFoldBitwiseAndOrXor() {
        // OP_AND/OP_OR/OP_XOR operate on the operands' raw script-number bytes
        // and require equal length — the numeric fold (12 & 10 == 8) disagrees
        // with the on-chain result (e.g. 255 & 1 ABORTS on a length mismatch).
        // Never fold; leave the bin_ops for the runtime opcode.
        List<AnfBinding> body = List.of(
            bigIntConst("t0", 12),
            bigIntConst("t1", 10),
            bind("a", new BinOp("&", "t0", "t1", null)),
            bind("o", new BinOp("|", "t0", "t1", null)),
            bind("x", new BinOp("^", "t0", "t1", null))
        );
        AnfMethod m = soleMethod(ConstantFold.run(singleMethodProgram(body)));
        assertTrue(findBinding(m, "a").value() instanceof BinOp);
        assertTrue(findBinding(m, "o").value() instanceof BinOp);
        assertTrue(findBinding(m, "x").value() instanceof BinOp);
    }

    @Test
    void doesNotFoldShiftsAndBitNot() {
        // OP_LSHIFT/OP_RSHIFT/OP_INVERT are byte-array ops: 255 << 1 is 254
        // on-chain (not 510) and ~5 is -122 (not -6). Native BigInteger folding
        // would bake a wrong constant into the deployed script, so leave these
        // as bin_op/unary_op for the runtime opcode.
        List<AnfBinding> body = List.of(
            bigIntConst("t0", 5),
            bigIntConst("t1", 2),
            bind("shl", new BinOp("<<", "t0", "t1", null)),
            bind("shr", new BinOp(">>", "t0", "t1", null)),
            bind("neg", new UnaryOp("~", "t0", null))
        );
        AnfMethod m = soleMethod(ConstantFold.run(singleMethodProgram(body)));
        assertTrue(findBinding(m, "shl").value() instanceof BinOp);
        assertTrue(findBinding(m, "shr").value() instanceof BinOp);
        assertTrue(findBinding(m, "neg").value() instanceof UnaryOp);
    }

    @Test
    void doesNotFoldShiftsWithNegativeLeftOperand() {
        // BSV shifts are logical; folding a negative left would silently
        // change semantics. Reference compilers leave the binding alone.
        List<AnfBinding> body = List.of(
            bigIntConst("t0", -5),
            bigIntConst("t1", 2),
            bind("shl", new BinOp("<<", "t0", "t1", null))
        );
        AnfMethod m = soleMethod(ConstantFold.run(singleMethodProgram(body)));
        assertTrue(findBinding(m, "shl").value() instanceof BinOp);
    }

    // ---------------------------------------------------------------
    // Boolean folding (incl. short-circuit on literals)
    // ---------------------------------------------------------------

    @Test
    void foldsBooleanShortCircuit() {
        // true && false -> false, true || false -> true, !true -> false
        List<AnfBinding> body = List.of(
            boolConst("t0", true),
            boolConst("t1", false),
            bind("and", new BinOp("&&", "t0", "t1", null)),
            bind("or",  new BinOp("||", "t0", "t1", null)),
            bind("not", new UnaryOp("!", "t0", null))
        );
        AnfMethod m = soleMethod(ConstantFold.run(singleMethodProgram(body)));
        assertEquals(false, boolVal(findBinding(m, "and").value()));
        assertEquals(true,  boolVal(findBinding(m, "or").value()));
        assertEquals(false, boolVal(findBinding(m, "not").value()));
    }

    // ---------------------------------------------------------------
    // ByteString concatenation
    // ---------------------------------------------------------------

    @Test
    void foldsHexByteStringConcat() {
        // "ab" + "cd" -> "abcd"
        List<AnfBinding> body = List.of(
            bytesConst("t0", "ab"),
            bytesConst("t1", "cd"),
            bind("t2", new BinOp("+", "t0", "t1", "bytes"))
        );
        AnfMethod m = soleMethod(ConstantFold.run(singleMethodProgram(body)));
        assertEquals("abcd", hex(findBinding(m, "t2").value()));
    }

    @Test
    void doesNotFoldNonHexByteStringConcat() {
        // Non-hex strings should NOT be concatenated — matches Python ref.
        List<AnfBinding> body = List.of(
            bytesConst("t0", "hello"),
            bytesConst("t1", "world"),
            bind("t2", new BinOp("+", "t0", "t1", "bytes"))
        );
        AnfMethod m = soleMethod(ConstantFold.run(singleMethodProgram(body)));
        assertTrue(findBinding(m, "t2").value() instanceof BinOp);
    }

    /**
     * F-160: 'aa' and 'AA' decode to the same byte, so OP_EQUAL is true
     * on-chain and the fold must say so. Proves the Java folder's verdict on
     * mixed-case hex; not the emitted script
     * (conformance/negatives/f160-bytestring-case-fold-parity pins every
     * tier's bytes).
     */
    @Test
    void byteStringEqualityIgnoresHexCase() {
        for (String op : List.of("===", "!==")) {
            List<AnfBinding> body = List.of(
                bytesConst("t0", "aa"),
                bytesConst("t1", "AA"),
                bind("t2", new BinOp(op, "t0", "t1", "bytes"))
            );
            AnfMethod m = soleMethod(ConstantFold.run(singleMethodProgram(body)));
            assertEquals("===".equals(op), boolVal(findBinding(m, "t2").value()), op);
        }
    }

    // ---------------------------------------------------------------
    // Builtin math calls
    // ---------------------------------------------------------------

    @Test
    void foldsPureMathBuiltins() {
        // abs(-7) -> 7; max(2,5) -> 5; pow(2,10) -> 1024
        List<AnfBinding> body = new ArrayList<>(List.of(
            bigIntConst("a", -7),
            bigIntConst("b", 2),
            bigIntConst("c", 5),
            bigIntConst("ten", 10),
            bind("absA", new Call("abs", List.of("a"))),
            bind("maxBC", new Call("max", List.of("b", "c"))),
            bind("powBT", new Call("pow", List.of("b", "ten")))
        ));
        AnfMethod m = soleMethod(ConstantFold.run(singleMethodProgram(body)));
        assertEquals(BigInteger.valueOf(7),    bigInt(findBinding(m, "absA").value()));
        assertEquals(BigInteger.valueOf(5),    bigInt(findBinding(m, "maxBC").value()));
        assertEquals(BigInteger.valueOf(1024), bigInt(findBinding(m, "powBT").value()));
    }

    // ---------------------------------------------------------------
    // Side-effect preservation
    // ---------------------------------------------------------------

    @Test
    void doesNotTouchSideEffectingBindings() {
        // assert / update_prop / check_preimage / call to crypto builtin
        // — the folder must leave them as-is even when their inputs are
        // known constants.
        List<AnfBinding> body = List.of(
            bigIntConst("t0", 1),
            bind("t1", new Assert("t0")),
            bind("t2", new UpdateProp("count", "t0")),
            bind("t3", new CheckPreimage("t0")),
            // hash160 is a crypto builtin, not in the pure math list — must NOT fold
            bind("t4", new Call("hash160", List.of("t0")))
        );
        AnfMethod m = soleMethod(ConstantFold.run(singleMethodProgram(body)));
        assertTrue(findBinding(m, "t1").value() instanceof Assert);
        assertTrue(findBinding(m, "t2").value() instanceof UpdateProp);
        assertTrue(findBinding(m, "t3").value() instanceof CheckPreimage);
        AnfValue t4 = findBinding(m, "t4").value();
        assertTrue(t4 instanceof Call, "hash160 must NOT be folded, got " + t4);
        assertEquals("hash160", ((Call) t4).func());
    }

    @Test
    void doesNotFoldWhenInputsAreNotConst() {
        // load_param y, t1 = y + literal 3 — y is unknown so cannot fold.
        List<AnfBinding> body = List.of(
            bind("y", new LoadParam("y")),
            bigIntConst("c", 3),
            bind("t1", new BinOp("+", "y", "c", null))
        );
        AnfMethod m = soleMethod(ConstantFold.run(singleMethodProgram(body)));
        assertTrue(findBinding(m, "t1").value() instanceof BinOp);
    }

    // ---------------------------------------------------------------
    // CLI plumbing
    // ---------------------------------------------------------------

    @Test
    void disableConstantFoldingFlagSkipsThePass() {
        // The Cli.optimizeAnf helper takes a disable flag and must NOT
        // alter the program when set. AnfOptimize is still allowed to
        // run, but with no constants in the env it cannot do anything
        // that would mutate the bin_op binding.
        //
        // The Assert anchors t2 so the AnfOptimize DCE pass keeps it
        // around — otherwise (with --disable-constant-folding set, the
        // bin_op survives the fold pass but has no consumers and the
        // subsequent dead-binding elimination would remove it).
        List<AnfBinding> body = List.of(
            bigIntConst("t0", 2),
            bigIntConst("t1", 3),
            bind("t2", new BinOp("+", "t0", "t1", null)),
            bind("t3", new Assert("t2"))
        );
        AnfProgram p = singleMethodProgram(body);

        // disabled -> bin_op preserved
        AnfProgram disabled = runar.compiler.Cli.optimizeAnf(p, /* disableConstantFolding */ true);
        AnfBinding t2Disabled = findBinding(soleMethod(disabled), "t2");
        assertTrue(t2Disabled.value() instanceof BinOp,
            "with --disable-constant-folding the bin_op must remain, got "
                + t2Disabled.value().getClass().getSimpleName());

        // enabled -> bin_op folded to load_const(5)
        AnfProgram enabled = runar.compiler.Cli.optimizeAnf(p, /* disableConstantFolding */ false);
        AnfBinding t2Enabled = findBinding(soleMethod(enabled), "t2");
        assertTrue(t2Enabled.value() instanceof LoadConst,
            "with folding enabled the bin_op must fold to load_const, got "
                + t2Enabled.value().getClass().getSimpleName());
        assertEquals(BigInteger.valueOf(5), bigInt(t2Enabled.value()));
    }

    // ---------------------------------------------------------------
    // If-branch folding
    // ---------------------------------------------------------------
    //
    // A statically-known condition must NOT blank the untaken arm.
    //
    // The folder used to return an empty arm while leaving the `if` node itself in
    // place. An arm is not a free-floating binding list — it carries the stack-shape
    // contract AnfLower builds (the __merge$<i> result block for K>=2 merged locals)
    // and StackLower consumes. Erasing one arm made lowerIf register ONE stack slot
    // for K physical results, which at K=2 silently miscompiled the guard (the
    // deployed script accepted spends the source rejects) and at K=1 rejected source
    // that compiles with folding disabled.

    @Test
    void keepsBothArmsWhenConditionKnownTrue() {
        List<AnfBinding> body = List.of(
            boolConst("t0", true),
            bind("t1", new If("t0",
                List.of(bigIntConst("t2", 42)),
                List.of(bigIntConst("t3", 99))))
        );
        AnfMethod m = soleMethod(ConstantFold.run(singleMethodProgram(body)));
        AnfValue v = findBinding(m, "t1").value();
        assertTrue(v instanceof If, "expected the if to survive, got " + v.getClass().getSimpleName());
        If ifv = (If) v;
        assertEquals(1, ifv.thenBranch().size());
        assertEquals(1, ifv.elseBranch().size());
    }

    @Test
    void keepsBothArmsWhenConditionKnownFalse() {
        List<AnfBinding> body = List.of(
            boolConst("t0", false),
            bind("t1", new If("t0",
                List.of(bigIntConst("t2", 42)),
                List.of(bigIntConst("t3", 99))))
        );
        AnfMethod m = soleMethod(ConstantFold.run(singleMethodProgram(body)));
        AnfValue v = findBinding(m, "t1").value();
        assertTrue(v instanceof If, "expected the if to survive, got " + v.getClass().getSimpleName());
        If ifv = (If) v;
        assertEquals(1, ifv.thenBranch().size());
        assertEquals(1, ifv.elseBranch().size());
    }

    @Test
    void foldsConstantsInsideBothArms() {
        List<AnfBinding> body = List.of(
            bind("t0", new LoadParam("flag")),
            bigIntConst("c1", 5),
            bigIntConst("c2", 3),
            bind("t1", new If("t0",
                List.of(bind("t2", new BinOp("+", "c1", "c2", null))),
                List.of(bind("t3", new BinOp("-", "c1", "c2", null)))))
        );
        AnfMethod m = soleMethod(ConstantFold.run(singleMethodProgram(body)));
        If ifv = (If) findBinding(m, "t1").value();
        assertEquals(BigInteger.valueOf(8), bigInt(ifv.thenBranch().get(0).value()));
        assertEquals(BigInteger.valueOf(2), bigInt(ifv.elseBranch().get(0).value()));
    }

    // A statically-known condition must not leak an arm's constants into the
    // enclosing environment either: the `if` survives the pass, so both arms are
    // still emitted and either can run.
    @Test
    void doesNotPropagateTakenArmConstants() {
        List<AnfBinding> body = List.of(
            boolConst("t0", true),
            bind("t1", new If("t0",
                List.of(bigIntConst("x", 42)),
                List.of(bigIntConst("x", 99)))),
            bind("t2", new BinOp("+", "x", "x", null))
        );
        AnfMethod m = soleMethod(ConstantFold.run(singleMethodProgram(body)));
        AnfValue v = findBinding(m, "t2").value();
        assertTrue(v instanceof BinOp,
            "the post-if bin_op must survive unfolded, got " + v.getClass().getSimpleName());
    }

    // ---------------------------------------------------------------
    // Same-name rebinding (F-082)
    // ---------------------------------------------------------------
    //
    // ANF allows a name to be bound more than once in a method body (AnfLower's
    // emitNamed reassignment idiom; a user local whose name collides with a
    // compiler temp). The env entry must track the LATEST binding: when a name
    // is rebound to a non-constant value, the old constant must be dropped, or
    // every later use folds with a value the name no longer holds.
    //
    // Proves: the pass drops a stale constant on rebinding to a load_param and to
    // an `@ref:` alias, and the source-reachable form of the bug (a user local
    // named like an earlier compiler temp) compiles the same bytes with folding
    // ON as with folding OFF — i.e. folding no longer turns an unsatisfiable
    // guard into an unconditional `OP_TRUE`.
    // Does not prove: anything about the other six tiers (they carry the same
    // defect and are fixed separately), nor on-chain acceptance (see the item
    // log for the Spend-based probe).

    @Test
    void rebindingToParamDropsStaleConstant() {
        List<AnfBinding> body = List.of(
            bigIntConst("x", 1),
            bind("x", new LoadParam("p")),
            bigIntConst("c", 1),
            bind("y", new BinOp("+", "x", "c", null))
        );
        AnfMethod m = soleMethod(ConstantFold.run(singleMethodProgram(body)));
        AnfValue y = m.body().get(3).value();
        assertTrue(y instanceof BinOp,
            "y = x + 1 after x was rebound to load_param must stay a bin_op, got " + y);
    }

    @Test
    void rebindingToRefAliasDropsStaleConstant() {
        List<AnfBinding> body = List.of(
            bigIntConst("x", 1),
            bind("t0", new LoadParam("p")),
            bytesConst("x", "@ref:t0"),
            bigIntConst("c", 1),
            bind("y", new BinOp("+", "x", "c", null))
        );
        AnfMethod m = soleMethod(ConstantFold.run(singleMethodProgram(body)));
        AnfValue y = m.body().get(4).value();
        assertTrue(y instanceof BinOp,
            "y = x + 1 after x was rebound to an @ref alias must stay a bin_op, got " + y);
    }

    // ---------------------------------------------------------------
    // Collision probes (N-064), replayed as ANF since N-065
    // ---------------------------------------------------------------
    //
    // F-082 made a top-level rebinding drop the stale constant; N-064 did the
    // same for an if arm or a loop body that rebinds a name the enclosing env
    // holds as a constant. The source-reachable shapes were user locals named
    // like an earlier compiler temp (`let t1 = p` after `0n` lowered to t1).
    // N-065 now refuses those sources (a local may not be spelled like an ANF
    // temp), so each probe's EXACT fold-OFF ANF — parse -> lowerToANF with no
    // validator, conformance/negatives/n064-collision-anf.json — is loaded
    // through AnfLoader (t<N> binding names are legal IR) and folded here. The
    // pre-N-064 reference folder turns that ANF into `staleFoldOn`.
    //
    // Proves: the probe source is refused with the N-065 diagnostic, and on
    // its ANF this tier gives the same bytes with folding ON as OFF, pinned to
    // the fold-OFF bytes every tier emits and differing from the stale script.
    // Does not prove on-chain behaviour — the Spend-engine proof is
    // packages/runar-testing/src/__tests__/n064-rebind-fold-spend.test.ts.

    @SuppressWarnings("unchecked")
    private static java.util.Map<String, Object> n064Probe(String name) throws Exception {
        java.nio.file.Path p = java.nio.file.Path.of("..", "..", "conformance", "negatives", "n064-collision-anf.json");
        java.util.Map<String, Object> root =
            (java.util.Map<String, Object>) AnfLoader.parseJsonTree(java.nio.file.Files.readString(p));
        for (Object o : (List<Object>) root.get("probes")) {
            java.util.Map<String, Object> m = (java.util.Map<String, Object>) o;
            if (name.equals(m.get("name"))) return m;
        }
        throw new AssertionError("no probe " + name);
    }

    private static void assertCollisionProbeFoldsClean(String name, String collidingLocal) throws Exception {
        java.util.Map<String, Object> probe = n064Probe(name);
        String message = "'" + collidingLocal + "' is reserved for compiler-generated names and cannot be used as an identifier";
        List<String> errors = Validate.runCollecting(
            runar.compiler.frontend.ParserDispatch.parse((String) probe.get("source"), name + ".runar.ts")).errors();
        assertTrue(errors.stream().anyMatch(e -> e.endsWith(message)), "N-065 must refuse the source: " + errors);

        String irJson = runar.compiler.canonical.Jcs.stringify(probe.get("ir"));
        String foldOff = (String) probe.get("foldOff");
        String off = Emit.run(Peephole.run(StackLower.run(runar.compiler.Cli.optimizeAnf(AnfLoader.parse(irJson), true))));
        String on = Emit.run(Peephole.run(StackLower.run(runar.compiler.Cli.optimizeAnf(AnfLoader.parse(irJson), false))));
        assertEquals(foldOff, off);
        assertTrue(!on.equals(probe.get("staleFoldOn")), name + ": folded with a stale constant");
        assertEquals(foldOff, on, name + ": constant folding must not change this program's bytes");
    }

    @Test
    void userLocalCollidingWithTempDoesNotFoldStaleConstant() throws Exception {
        // `0n` in the first assert lowers to temp t1 = 0; `let t1 = p` then
        // rebinds t1 to @ref:<load_param p>. Source semantics: p > 0 && p + 1 == 1
        // is unsatisfiable. Pre-fix, folding used the stale t1 = 0, folded the
        // second assert to assert(true), and the script accepted every p > 0.
        assertCollisionProbeFoldsClean("Rebind", "t1");
        assertCollisionProbeFoldsClean("RebindEq", "t1");
    }

    @Test
    void ifArmRebindingDoesNotFoldStaleConstant() throws Exception {
        assertCollisionProbeFoldsClean("IfStale", "t2");
    }

    @Test
    void loopBodyRebindingDoesNotFoldStaleConstant() throws Exception {
        assertCollisionProbeFoldsClean("LoopStale", "t2");
    }

    // F-0092: hand-built ANF with an outer `i = 99` and a 5-lap loop whose
    // iterVar is also `i`; the body reads `i` bare (`t3 = i * one`). Stack
    // lowering resolves that read to the per-iteration slot, so the unfolded
    // script sums 5*start + (0+1+2+3+4) (ScriptVM: accepts start=-2 against
    // expectedSum=0, rejects -99). Pre-fix the folder rewrote t3 to 99 and
    // the folded script accepted -99 instead. Proves fold-ON bytes equal
    // fold-OFF bytes for this shape; does not prove source reaches it (the ANF
    // lowerer alpha-renames a loop variable that reuses an enclosing name).
    private static final String F0092_IR = "{\"contractName\":\"IterShadow\",\"methods\":[{\"body\":[{\"name\":\"t0\",\"value\":{\"kind\":\"load_prop\",\"name\":\"expectedSum\"}},{\"name\":\"t1\",\"value\":{\"args\":[\"t0\"],\"func\":\"super\",\"kind\":\"call\"}},{\"name\":\"t2\",\"value\":{\"kind\":\"load_prop\",\"name\":\"expectedSum\"}},{\"name\":\"t3\",\"value\":{\"kind\":\"update_prop\",\"name\":\"expectedSum\",\"value\":\"t2\"}}],\"isPublic\":false,\"name\":\"constructor\",\"params\":[{\"name\":\"expectedSum\",\"type\":\"bigint\"}]},{\"body\":[{\"name\":\"one\",\"value\":{\"kind\":\"load_const\",\"value\":1}},{\"name\":\"i\",\"value\":{\"kind\":\"load_const\",\"value\":99}},{\"name\":\"t0\",\"value\":{\"kind\":\"load_const\",\"value\":0}},{\"name\":\"sum\",\"value\":{\"kind\":\"load_const\",\"value\":\"@ref:t0\"}},{\"name\":\"t5\",\"value\":{\"body\":[{\"name\":\"t1\",\"value\":{\"kind\":\"load_param\",\"name\":\"start\"}},{\"name\":\"t2\",\"value\":{\"kind\":\"bin_op\",\"left\":\"sum\",\"op\":\"+\",\"right\":\"t1\"}},{\"name\":\"t3\",\"value\":{\"kind\":\"bin_op\",\"op\":\"*\",\"left\":\"i\",\"right\":\"one\"}},{\"name\":\"t4\",\"value\":{\"kind\":\"bin_op\",\"left\":\"t2\",\"op\":\"+\",\"right\":\"t3\"}},{\"name\":\"sum\",\"value\":{\"kind\":\"load_const\",\"value\":\"@ref:t4\"}}],\"count\":5,\"iterVar\":\"i\",\"kind\":\"loop\",\"start\":0,\"step\":1}},{\"name\":\"t6\",\"value\":{\"kind\":\"load_prop\",\"name\":\"expectedSum\"}},{\"name\":\"t7\",\"value\":{\"kind\":\"bin_op\",\"left\":\"sum\",\"op\":\"===\",\"right\":\"t6\"}},{\"name\":\"t8\",\"value\":{\"kind\":\"assert\",\"value\":\"t7\"}}],\"isPublic\":true,\"name\":\"verify\",\"params\":[{\"name\":\"start\",\"type\":\"bigint\"}]}],\"parentClass\":\"SmartContract\",\"properties\":[{\"name\":\"expectedSum\",\"readonly\":true,\"type\":\"bigint\"}]}";

    @Test
    void loopIterVarShadowsOuterConstantOfSameName() throws Exception {
        String off = Emit.run(Peephole.run(StackLower.run(runar.compiler.Cli.optimizeAnf(AnfLoader.parse(F0092_IR), true))));
        String on = Emit.run(Peephole.run(StackLower.run(runar.compiler.Cli.optimizeAnf(AnfLoader.parse(F0092_IR), false))));
        assertEquals("510163000054797b7c937c53799593775153797b7c937c527995935253797b7c937c"
            + "527995935353797b7c937c5279959354537a7b7c937c7b9593009c", off);
        assertEquals(off, on, "an outer constant must not fold a read of the loop's iteration variable");
    }


    // ---------------------------------------------------------------
    // N-029: folded values must be what the emitted script computes.
    // clamp lowers to `<v> <lo> OP_MAX <hi> OP_MIN` = min(max(v, lo), hi),
    // which differs from `v < lo ? lo : ...` once lo > hi; gcd unrolls 256
    // Euclid steps, so past those the script returns a partial value and the
    // folder must decline. log2 is exact for every n > 0 since N-103 and
    // aborts for n <= 0, so the folder folds every positive operand and
    // declines the rest. Expected values
    // were executed on @bsv/sdk Spend.validate by
    // packages/runar-testing/src/__tests__/n029-fold-builtin-script-parity.test.ts.
    // Proves the Java folder's value/decline decisions; not the script itself.
    // ---------------------------------------------------------------

    private static BigInteger n029Fib(int n) {
        BigInteger a = BigInteger.ZERO, c = BigInteger.ONE;
        for (int i = 0; i < n; i++) {
            BigInteger t = a.add(c);
            a = c;
            c = t;
        }
        return a;
    }

    private static AnfValue n029Fold(String func, BigInteger... args) {
        List<AnfBinding> body = new ArrayList<>();
        List<String> names = new ArrayList<>();
        for (int i = 0; i < args.length; i++) {
            body.add(bind("t" + i, new LoadConst(new BigIntConst(args[i]))));
            names.add("t" + i);
        }
        body.add(bind("r", new Call(func, names)));
        return findBinding(soleMethod(ConstantFold.run(singleMethodProgram(body))), "r").value();
    }

    private static BigInteger n029Int(long v) {
        return BigInteger.valueOf(v);
    }

    @Test
    void n029ClampLoAboveHiMatchesScript() {
        assertEquals(n029Int(0), bigInt(n029Fold("clamp", n029Int(5), n029Int(10), n029Int(0))));
        assertEquals(n029Int(-3), bigInt(n029Fold("clamp", n029Int(0), n029Int(3), n029Int(-3))));
        assertEquals(n029Int(0), bigInt(n029Fold("clamp", n029Int(-20), n029Int(10), n029Int(0))));
    }

    // N-103 (user decision R86): this used to pin the decline past 64 halvings
    // (2^65 and 2^70 not folded). The script is now exact with no cap, and
    // n <= 0 (which it aborts on) is declined instead of folded to 0.
    @Test
    void n103Log2ExactAndDeclinesNonPositive() {
        assertEquals(n029Int(64), bigInt(n029Fold("log2", BigInteger.ONE.shiftLeft(64))));
        assertEquals(n029Int(64), bigInt(n029Fold("log2", BigInteger.ONE.shiftLeft(65).subtract(BigInteger.ONE))));
        assertEquals(n029Int(65), bigInt(n029Fold("log2", BigInteger.ONE.shiftLeft(65))));
        assertEquals(n029Int(70), bigInt(n029Fold("log2", BigInteger.ONE.shiftLeft(70))));
        assertTrue(n029Fold("log2", BigInteger.ZERO) instanceof Call);
        assertTrue(n029Fold("log2", BigInteger.valueOf(-1)) instanceof Call);
    }

    @Test
    void n029GcdDeclinesPast256Steps() {
        assertEquals(BigInteger.ONE, bigInt(n029Fold("gcd", n029Fib(258), n029Fib(257))));
        assertTrue(n029Fold("gcd", n029Fib(259), n029Fib(258)) instanceof Call);
        assertTrue(n029Fold("gcd", n029Fib(300), n029Fib(299)) instanceof Call);
    }
}
