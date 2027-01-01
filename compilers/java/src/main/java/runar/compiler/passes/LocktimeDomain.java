package runar.compiler.passes;

import java.math.BigInteger;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import runar.compiler.ir.anf.AddDataOutput;
import runar.compiler.ir.anf.AddOutput;
import runar.compiler.ir.anf.AddRawOutput;
import runar.compiler.ir.anf.AnfBinding;
import runar.compiler.ir.anf.AnfMethod;
import runar.compiler.ir.anf.AnfParam;
import runar.compiler.ir.anf.AnfValue;
import runar.compiler.ir.anf.ArrayLiteral;
import runar.compiler.ir.anf.Assert;
import runar.compiler.ir.anf.BigIntConst;
import runar.compiler.ir.anf.BinOp;
import runar.compiler.ir.anf.BoolConst;
import runar.compiler.ir.anf.BytesConst;
import runar.compiler.ir.anf.Call;
import runar.compiler.ir.anf.CheckPreimage;
import runar.compiler.ir.anf.DeserializeState;
import runar.compiler.ir.anf.GetStateScript;
import runar.compiler.ir.anf.If;
import runar.compiler.ir.anf.LoadConst;
import runar.compiler.ir.anf.LoadParam;
import runar.compiler.ir.anf.LoadProp;
import runar.compiler.ir.anf.Loop;
import runar.compiler.ir.anf.MethodCall;
import runar.compiler.ir.anf.UnaryOp;
import runar.compiler.ir.anf.UpdateProp;
import runar.compiler.ir.ast.ArrayLiteralExpr;
import runar.compiler.ir.ast.AssignmentStatement;
import runar.compiler.ir.ast.BigIntLiteral;
import runar.compiler.ir.ast.BinaryExpr;
import runar.compiler.ir.ast.BoolLiteral;
import runar.compiler.ir.ast.ByteStringLiteral;
import runar.compiler.ir.ast.CallExpr;
import runar.compiler.ir.ast.ContractNode;
import runar.compiler.ir.ast.DecrementExpr;
import runar.compiler.ir.ast.Expression;
import runar.compiler.ir.ast.ExpressionStatement;
import runar.compiler.ir.ast.ForStatement;
import runar.compiler.ir.ast.Identifier;
import runar.compiler.ir.ast.IfStatement;
import runar.compiler.ir.ast.IncrementExpr;
import runar.compiler.ir.ast.IndexAccessExpr;
import runar.compiler.ir.ast.MemberExpr;
import runar.compiler.ir.ast.MethodNode;
import runar.compiler.ir.ast.ParamNode;
import runar.compiler.ir.ast.PropertyAccessExpr;
import runar.compiler.ir.ast.ReturnStatement;
import runar.compiler.ir.ast.Statement;
import runar.compiler.ir.ast.TernaryExpr;
import runar.compiler.ir.ast.UnaryExpr;
import runar.compiler.ir.ast.VariableDeclStatement;
import runar.compiler.ir.ast.Visibility;

/**
 * D26: a block-height locktime gate must pin the locktime domain. Port of
 * {@code packages/runar-compiler/src/passes/locktime-domain.ts} (see its header
 * for the full rationale and the exact GATE / PIN / DERIVED definitions).
 *
 * <p>Consensus reads an nLockTime of 500000000 or more as a Unix timestamp, so
 * {@code extractLocktime(p) >= H} for a height H passes for any such locktime.
 * Per path (D18's path walk, two bits: gate seen G, pin seen P), every path
 * through a public method that carries a lower-bound gate on a locktime read
 * must also carry an asserted domain pin. The source rule is reported by
 * {@link Typecheck}; {@link #checkIr} re-derives it from the ANF on --ir input.
 *
 * <p>F-0459: a lower bound also has spellings that are no lower-bound compare
 * ({@code !(lt < H)}, {@code within}, {@code max(lt, H) === lt},
 * {@code -lt <= -H}, {@code if (lt < H) { assert(false) }}). Each value carries
 * a level (the DIRECT.. bits) saying whether a boolean's true / false outcome
 * relies on a large locktime, and a second, stricter-only gate (G2) is charged
 * where that outcome is consumed.
 *
 * <p>Not seen here (full list in locktime-domain.ts): a locktime equated with
 * {@code continuationAmount()} and a gate on that amount, which this source rule accepts
 * (as do the other tiers except Go) and every --ir path refuses. And the plain
 * read as a size argument, {@code num2bin(x, lt)}, in every tier and on --ir.
 */
public final class LocktimeDomain {

    private LocktimeDomain() {}

    /** D26: the shared error text. */
    public static String locktimeDomainMessage(String method) {
        return "method '" + method + "' compares extractLocktime against a lower bound without pinning the locktime domain: "
            + "consensus reads an nLockTime of 500000000 or more as a Unix timestamp, so on that path any such locktime "
            + "passes a block-height gate at once. On every path that compares, assert(extractLocktime(preimage) < "
            + "500000000n) for a block-height gate, or assert(extractLocktime(preimage) >= 500000000n) for a timestamp gate";
    }

    /** The first nLockTime value consensus reads as a Unix timestamp. */
    static final BigInteger LOCKTIME_THRESHOLD = BigInteger.valueOf(500000000L);

    // ------------------------------------------------------------------
    // Path states: G (gate seen) and P (pin seen), as a 64-bit mask of states.
    // ------------------------------------------------------------------

    static final int G = 1;
    static final int P = 2;
    /**
     * F-0459: gate by polarity seen / pin in any spelling seen / path cannot
     * complete. RET tags a returned state while the two arms of an if are walked.
     */
    static final int G2 = 4;
    static final int P2 = 8;
    static final int DEAD = 16;
    static final int RET = 32;
    private static final int STATES = 64;
    /** The set {0}: a fresh path. */
    static final long ZERO = 1L;

    private static boolean has(long states, int x) {
        return (states >>> x & 1L) != 0;
    }

    static long orAll(long states, int bits) {
        if (bits == 0) return states;
        long out = 0;
        for (int x = 0; x < STATES; x++) if (has(states, x)) out |= 1L << (x | bits);
        return out;
    }

    static long compose(long a, long b) {
        long out = 0;
        for (int y = 0; y < STATES; y++) if (has(b, y)) out |= orAll(a, y);
        return out;
    }

    /** Some live path carries a gate and no pin for it. */
    static boolean unpinned(long states) {
        for (int x = 0; x < STATES; x++) {
            if (!has(states, x)) continue;
            if ((x & G) != 0 && (x & P) == 0) return true;
            if ((x & G2) != 0 && (x & (P | P2 | DEAD)) == 0) return true;
        }
        return false;
    }

    private static boolean allDead(long states) {
        for (int x = 0; x < STATES; x++) if (has(states, x) && (x & DEAD) == 0) return false;
        return true;
    }

    // ------------------------------------------------------------------
    // Classification
    // ------------------------------------------------------------------

    enum Cls { NONE, GATE, PIN }

    private static String flip(String op) {
        switch (op) {
            case "<": return ">";
            case "<=": return ">=";
            case ">": return "<";
            default: return "<=";
        }
    }

    private static boolean isCmp(String op) {
        return op.equals("<") || op.equals("<=") || op.equals(">") || op.equals(">=");
    }

    /** Classify {@code lt <op> other} (the read on the left); other is null when not a bigint literal. */
    private static Cls classify(String op, BigInteger other) {
        if (op.equals(">=") || op.equals(">")) {
            // `>= 0` is vacuous (every locktime passes it): no gate. Only literal 0:
            // a negative bound is a negation in source but may be a literal in IR.
            if (op.equals(">=") && other != null && other.signum() == 0) return Cls.NONE;
            boolean ts = other != null && (op.equals(">=")
                ? other.compareTo(LOCKTIME_THRESHOLD) >= 0
                : other.compareTo(LOCKTIME_THRESHOLD.subtract(BigInteger.ONE)) >= 0);
            return ts ? Cls.PIN : Cls.GATE;
        }
        if (other == null) return Cls.NONE;
        boolean height = op.equals("<")
            ? other.signum() > 0 && other.compareTo(LOCKTIME_THRESHOLD) <= 0
            : other.signum() >= 0 && other.compareTo(LOCKTIME_THRESHOLD) < 0;
        return height ? Cls.PIN : Cls.NONE;
    }

    // ------------------------------------------------------------------
    // Levels (F-0459): what a value says about the locktime, as a bit set.
    // Mirrors the "Levels" section of locktime-domain.ts.
    // ------------------------------------------------------------------

    /** No locktime read. */
    static final int NONE = 0;
    /** The read itself. */
    static final int DIRECT = 1;
    /** Derived from it: can grow / can shrink as the locktime grows. */
    private static final int INC = 2;
    private static final int DEC = 4;
    /** Derived so that even an EQUALITY on it can encode an order test. */
    private static final int OPQ = 8;
    /** A boolean whose TRUE / FALSE outcome relies on a large locktime. */
    private static final int BT = 16;
    private static final int BF = 32;
    /** A boolean whose TRUE / FALSE outcome pins the locktime domain. */
    private static final int PT = 64;
    private static final int PF = 128;
    private static final int ANY = INC | DEC | OPQ;
    private static final int BOOL = BT | BF | PT | PF;
    /** A name whose bindings are not solved yet ({@link #solveLevels} only). */
    private static final int BOT = -1;

    private static final Set<String> PROPAGATE = Set.of("+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>");
    private static final Set<String> PROPAGATE_UNARY = Set.of("-", "~");

    private static int bits(boolean c, int v) {
        return c ? v : 0;
    }

    private static boolean on(int lv, int bit) {
        return (lv & bit) != 0;
    }

    /** The value as a number operand: a direct read grows with itself; a boolean is opaque. */
    private static int num(int lv) {
        return on(lv, BOOL) ? ANY : bits(on(lv, DIRECT), INC) | (lv & ANY);
    }

    private static int flipDir(int lv) {
        return (lv & OPQ) | bits(on(lv, INC), DEC) | bits(on(lv, DEC), INC);
    }

    /** The value as a boolean: an opaque one may be an order test either way round. */
    private static int asBool(int lv) {
        return (lv & BOOL) | bits(on(lv, OPQ), BT | BF);
    }

    private static int notBits(int lv) {
        int b = asBool(lv);
        return bits(on(b, BT), BF) | bits(on(b, BF), BT) | bits(on(b, PT), PF) | bits(on(b, PF), PT);
    }

    /** A derived number (not the read itself): the operand of a failing operation. */
    private static boolean isDerived(int lv) {
        return lv > 0 && lv != DIRECT;
    }

    /** A number or byte string that carries the locktime (a boolean carries only BOOL bits). */
    private static boolean carries(int lv) {
        return lv > 0 && on(lv, DIRECT | ANY);
    }

    /** A value the analysis may not lose sight of: it carries the locktime, or a boolean hazard. */
    private static boolean escapes(int lv) {
        return lv > 0 && on(lv, DIRECT | ANY | BT | BF);
    }

    /** Level of a name with several bindings (or a helper with several returns). */
    private static int joinLevels(List<Integer> levels) {
        if (levels.size() == 1) return levels.get(0);
        boolean any = false;
        boolean allDirect = true;
        int out = NONE;
        for (int l : levels) {
            if (l == BOT) continue;
            any = true;
            if (l != DIRECT) allDirect = false;
            // Pins do not survive a join: two bindings may pin different domains.
            out |= bits(on(l, DIRECT), INC) | (l & (ANY | BT | BF));
        }
        if (!any) return levels.isEmpty() ? NONE : BOT;
        return allDirect ? DIRECT : out;
    }

    /** The level of one binding, given the levels of the names solved so far. */
    private interface BindLevel<B> {
        int of(B b, Map<String, Integer> env);
    }

    /** Least solution of the names' levels from their bindings, order-blind. */
    private static <B> Map<String, Integer> solveLevels(List<String> names, List<B> binds, BindLevel<B> level) {
        Map<String, List<B>> of = new java.util.LinkedHashMap<>();
        for (int i = 0; i < names.size(); i++) of.computeIfAbsent(names.get(i), k -> new ArrayList<>()).add(binds.get(i));
        Map<String, Integer> env = new HashMap<>();
        for (String n : of.keySet()) env.put(n, BOT);
        for (boolean changed = true; changed; ) {
            changed = false;
            for (Map.Entry<String, List<B>> e : of.entrySet()) {
                List<Integer> levels = new ArrayList<>();
                for (B b : e.getValue()) levels.add(level.of(b, env));
                int lv = joinLevels(levels);
                if (env.put(e.getKey(), lv) != lv) changed = true;
            }
        }
        // A name bound only to itself has no value: fail closed.
        env.replaceAll((n, lv) -> lv == BOT ? ANY : lv);
        return env;
    }

    private static String negate(String op) {
        switch (op) {
            case "<": return ">=";
            case "<=": return ">";
            case ">": return "<=";
            default: return "<";
        }
    }

    private static int orderSide(int lv, String op, Object other, boolean lowerIsGate) {
        if (lv == NONE) return 0;
        if (lv == DIRECT) {
            BigInteger lit = other instanceof BigInteger bi ? bi : null;
            Cls t = classify(op, lit);
            Cls f = classify(negate(op), lit);
            return bits(t == Cls.GATE && lowerIsGate, BT) | bits(t == Cls.PIN, PT)
                | bits(f == Cls.GATE, BF) | bits(f == Cls.PIN, PF);
        }
        int n = num(lv);
        if (op.equals(">=") || op.equals(">")) return bits(lowerIsGate, BT) | bits(on(n, DEC), BF);
        return bits(on(n, DEC), BT) | bits(on(n, INC), BF);
    }

    /**
     * Boolean bits of {@code l <op> r}; {@code lowerIsGate} counts what the
     * first rule already charges at the compare.
     */
    private static int orderBits(String op, int l, int r, Object ll, Object rl, boolean lowerIsGate) {
        return orderSide(l, op, rl, lowerIsGate) | orderSide(r, flip(op), ll, lowerIsGate);
    }

    /**
     * Level of {@code c ? t : e}; a literal arm makes it a boolean value of
     * {@code c} (&& / || are two such shapes). {@code tl} / {@code el} are the
     * arms' literals.
     */
    private static int ternaryLevel(int c, int t, int e, Object tl, Object el) {
        if (c == BOT || t == BOT || e == BOT) return BOT;
        int out = on(t | e, BOOL) ? (t | e) & ANY : num(t) | num(e);
        out |= (t | e) & (BT | BF);
        boolean tT = Boolean.TRUE.equals(tl);
        boolean tF = Boolean.FALSE.equals(tl);
        boolean eT = Boolean.TRUE.equals(el);
        boolean eF = Boolean.FALSE.equals(el);
        if (!tT && !tF && !eT && !eF) return out;
        int b = asBool(c);
        out |= bits((!tF && !eT && on(b, BT)) || (!eF && !tT && on(b, BF)), BT);
        out |= bits((!tT && !eF && on(b, BT)) || (!eT && !tF && on(b, BF)), BF);
        // A pin needs the outcome to have ONE way: two ways may pin two domains.
        if ((eF && !tF && (on(b, PT) || on(t, PT))) || (tF && !eF && (on(b, PF) || on(e, PT)))) out = (out | PT) & ~BT;
        if ((eT && !tT && (on(b, PT) || on(t, PF))) || (tT && !eT && (on(b, PF) || on(e, PF)))) out = (out | PF) & ~BF;
        return out;
    }

    private static boolean positive(Object lit) {
        return lit instanceof BigInteger bi && bi.signum() > 0;
    }

    /** Level of a binary operation from its operands' levels and literal values. */
    private static int binaryLevel(String op, int l, int r, Object ll, Object rl) {
        if (l == BOT || r == BOT) return BOT;
        if (op.equals("&&")) return ternaryLevel(l, r, NONE, rl, false);
        if (op.equals("||")) return ternaryLevel(l, NONE, r, true, rl);
        if (l == NONE && r == NONE) return NONE;
        if (isCmp(op)) return orderBits(op, l, r, ll, rl, false);
        switch (op) {
            case "===":
            case "!==": {
                boolean keep = op.equals("===");
                if (rl instanceof Boolean b) return b == keep ? asBool(l) : notBits(l);
                if (ll instanceof Boolean b) return b == keep ? asBool(r) : notBits(r);
                return bits(on(l | r, OPQ | BT | BF), BT | BF);
            }
            case "+":
                return num(l) | num(r);
            case "-":
                return num(l) | flipDir(num(r));
            case "*":
                return positive(rl) ? num(l) : positive(ll) ? num(r) : ANY;
            case "/":
                return positive(rl) ? num(l) | OPQ : ANY;
            default:
                return bits(PROPAGATE.contains(op), ANY);
        }
    }

    private static int unaryLevel(String op, int lv) {
        if (lv == BOT || lv == NONE) return lv;
        if (op.equals("!")) return notBits(lv);
        if (op.equals("-")) return flipDir(num(lv));
        return bits(PROPAGATE_UNARY.contains(op), ANY);
    }

    /**
     * Hashes and signature checks: an equality on the result is an equality on
     * the argument, whatever it encodes.
     */
    private static final Set<String> HASH_BUILTINS = Set.of(
        "sha256", "ripemd160", "hash160", "hash256", "sha256Compress", "sha256Finalize", "blake3Compress", "blake3Hash",
        "checkSig", "checkMultiSig");
    /** Builtins whose result is a boolean. */
    private static boolean returnsBoolean(String name) {
        return Set.of("within", "bool", "checkSig", "checkMultiSig", "checkPreimage").contains(name)
            || name.startsWith("verify") || name.endsWith("OnCurve");
    }

    /**
     * Encodings: exact for the read itself. An encoding of a DERIVED number is
     * opaque: {@code bin2num(cat(num2bin(x, 4n), toByteString('00'))) === x} is
     * {@code x >= 0}.
     */
    private static final Set<String> ENCODE_BUILTINS = Set.of(
        "num2bin", "bin2num", "int2str", "pack", "unpack", "cat", "reverseBytes", "toByteString");

    /** Level of a builtin call; {@code lits} are the arguments' literals (read for within only). */
    private static int builtinLevel(String name, int[] args, Object[] lits) {
        boolean all = true;
        boolean opaque = false;
        boolean derived = false;
        for (int a : args) {
            if (a == BOT) return BOT;
            if (isDerived(a)) derived = true;
            if (a != NONE) all = false;
            if (on(a, OPQ | BOOL)) opaque = true;
        }
        if (all) return NONE;
        if (name.equals("within") && args.length == 3) {
            // within(x, lo, hi) is x >= lo && x < hi.
            int b = orderBits(">=", args[0], args[1], lits[0], lits[1], true)
                | orderBits("<", args[0], args[2], lits[0], lits[2], true);
            return INC | DEC | (b & (BF | PT)) | bits(!on(b, PT), b & BT);
        }
        if (name.equals("bool")) return INC | DEC | bits(opaque, BT | BF);
        if (name.equals("min") || name.equals("max")) {
            int out = OPQ;
            for (int a : args) out |= num(a);
            return out;
        }
        if (HASH_BUILTINS.contains(name) || name.startsWith("verify")) return INC | DEC | bits(opaque, OPQ);
        if (ENCODE_BUILTINS.contains(name)) return INC | DEC | bits(derived, OPQ);
        return ANY;
    }

    /** Builtins that cannot fail the script, whatever their arguments (audited; every other one may). */
    private static final Set<String> SAFE_BUILTINS = Set.of(
        "sha256", "ripemd160", "hash160", "hash256", "len", "cat", "pack", "unpack", "bin2num", "toByteString",
        "abs", "min", "max", "within", "sign", "bool");
    /** Builtins that fail only when this argument is zero. */
    private static final Map<String, Integer> FAILS_ZERO =
        Map.of("safediv", 1, "safemod", 1, "divmod", 1, "mulDiv", 2, "ecModReduce", 1);

    private static boolean neverFails(String name) {
        return SAFE_BUILTINS.contains(name);
    }

    /** Does this builtin call consume a boolean hazard, or may it fail for a small locktime? */
    private static boolean callConsumes(String name, int[] args) {
        boolean derived = false;
        for (int a : args) {
            if (on(a, BT | BF)) return true;
            if (isDerived(a)) derived = true;
        }
        Integer z = FAILS_ZERO.get(name);
        if (z != null) return z < args.length && on(args[z], OPQ);
        return derived && !neverFails(name);
    }

    /**
     * Operators on the BYTES of a value. OP_AND / OP_OR / OP_XOR abort when their
     * operands differ in length, and the length of a number is its magnitude.
     * OP_LSHIFT / OP_RSHIFT / OP_INVERT abort by themselves only on a negative
     * count, but all of them can leave a number that is not minimally encoded,
     * which aborts the next numeric opcode where minimal encoding is enforced.
     */
    private static final Set<String> BYTE_OPS = Set.of("&", "|", "^", "<<", ">>", "~");

    /** Operators that take booleans and answer with their truth value. */
    private static final Set<String> LOGIC_OPS = Set.of("===", "!==", "&&", "||", "!");

    /** A boolean with an outcome that relies on a large locktime. */
    private static boolean hazard(int lv) {
        return lv > 0 && on(lv, BT | BF);
    }

    /**
     * Does this operator fail for a small locktime (zero divisor, or a BYTE_OPS
     * operand)? One that computes with a boolean hazard (only --ir can:
     * {@code b & 0}, {@code 1 / !b}) is read as one that does.
     */
    private static boolean opFails(String op, int l, int r) {
        if (!LOGIC_OPS.contains(op) && (hazard(l) || hazard(r))) return true;
        if (op.equals("/") || op.equals("%")) return on(r, OPQ);
        return BYTE_OPS.contains(op)
            && (carries(l) || (op.equals("<<") || op.equals(">>") ? isDerived(r) : carries(r)));
    }

    /**
     * May this operator fail at all, given its right operand's literal?
     * A byte operator anywhere in the contract can leave a number that is not
     * minimally encoded, in a local, a property, a helper's parameter or return
     * value, and the next numeric opcode aborts on it. Where it flows is not
     * followed: in such a contract every operator and builtin counts as able to fail.
     */
    private static boolean opMayFail(String op, Object rl, boolean byteOps) {
        if (byteOps) return true;
        if (op.equals("/") || op.equals("%")) return !positive(rl);
        return BYTE_OPS.contains(op);
    }

    /** Output intrinsics: what they are given leaves the analysis. */
    private static final Set<String> OUTPUTS = Set.of("addOutput", "addRawOutput", "addDataOutput");

    /** States after {@code assert(v)}. */
    private static long assertStates(long s, int lv, Object lit) {
        if (Boolean.FALSE.equals(lit)) return orAll(s, DEAD);
        int b = asBool(lv);
        return orAll(s, bits(on(b, BT), G2) | bits(on(b, PT), P2));
    }

    /**
     * What the walk needs to know about one arm of an {@code if} / ternary /
     * {@code &&} / {@code ||}: the boolean literal it is (or null), whether it
     * may fail the script or has an effect, and whether it has an effect (or
     * calls a private helper, which may).
     */
    private record Arm(Boolean lit, boolean active, boolean effect) {
        /** Charged when entered on a large locktime ({@link #branchStates}). */
        boolean charged(Arm other, boolean must) {
            boolean value = lit != null || other.lit != null;
            return !value || effect || (other.active && !(must && Boolean.FALSE.equals(lit)));
        }
    }

    /**
     * States through {@code if (c) then else alt}. An arm is charged when the
     * condition enters it on a large locktime, unless the whole is a boolean
     * VALUE of the condition (one arm a literal), which carries the outcome
     * itself. Such an arm is charged all the same when it has an effect, or when
     * the OTHER arm may fail the script: completing through this one then says
     * something the value does not. Not when it is the literal {@code false} of a
     * value an assert requires ({@code must}): that path fails too. An arm that
     * cannot complete asserts the other outcome. Mirrors branchStates in
     * locktime-domain.ts.
     */
    private static long branchStates(
        long s, int cond, boolean must, Arm thenArm, Arm altArm,
        java.util.function.LongUnaryOperator then, java.util.function.LongUnaryOperator alt
    ) {
        int c = asBool(cond);
        long t = then.applyAsLong(orAll(s, bits(on(c, BT) && thenArm.charged(altArm, must), G2)));
        long e = alt.applyAsLong(orAll(s, bits(on(c, BF) && altArm.charged(thenArm, must), G2)));
        if (allDead(t) && on(c, PF)) e = orAll(e, P2);
        else if (allDead(e) && on(c, PT)) t = orAll(t, P2);
        return t | e;
    }

    private static Cls side(int lv, String op, BigInteger other) {
        if (lv == DIRECT) return classify(op, other);
        if (lv != NONE) return op.equals(">=") || op.equals(">") ? Cls.GATE : Cls.NONE;
        return Cls.NONE;
    }

    /** Each tainted side is read as the left one; a gate on either side wins over a pin. */
    private static Cls classifyCompare(String op, int lLevel, BigInteger lLit, int rLevel, BigInteger rLit) {
        if (!isCmp(op)) return Cls.NONE;
        Cls a = side(lLevel, op, rLit);
        Cls b = side(rLevel, flip(op), lLit);
        if (a == Cls.GATE || b == Cls.GATE) return Cls.GATE;
        return a == Cls.PIN || b == Cls.PIN ? Cls.PIN : Cls.NONE;
    }

    // ------------------------------------------------------------------
    // Source path
    // ------------------------------------------------------------------

    private static boolean isCallTo(Expression e, String name) {
        return e instanceof CallExpr c && c.callee() instanceof Identifier id && id.name().equals(name);
    }

    /**
     * A D26 locktime read. currentBlockHeight() is not one: it asserts its own
     * value < 500000000 at the call (AnfLower), so it is a height by
     * construction. Mirrors locktime-domain.ts.
     */
    private static boolean isLocktimeRead(Expression e) {
        return isCallTo(e, "extractLocktime");
    }

    /** D26 prefilter: some method reads the locktime (extractLocktime). */
    static boolean contractReadsLocktime(ContractNode contract) {
        List<Object> roots = new ArrayList<>();
        for (MethodNode m : contract.methods()) roots.addAll(m.body());
        return containsExpr(roots, LocktimeDomain::isLocktimeRead);
    }

    /** The shared error text for a currentBlockHeight() compare against a timestamp-domain bound. */
    static String currentBlockHeightTimestampMessage(String method) {
        return "method '" + method + "' compares currentBlockHeight() against a Unix-timestamp bound: currentBlockHeight() asserts "
            + "its value is below 500000000 (a block height), so this compare can never pass and an output gated on it "
            + "could never be spent. Use extractLocktime(this.txPreimage) for a timestamp gate";
    }

    /**
     * True iff {@code method} contains, anywhere, a lower-bound compare of a
     * direct currentBlockHeight() call (or a local every binding of which is
     * one) against a timestamp-domain bigint
     * literal ({@code >= N}, N >= 500000000; {@code > N}, N >= 499999999; or
     * reversed). currentBlockHeight() asserts its value is below 500000000,
     * so such a compare can never pass. Mirrors
     * comparesCurrentBlockHeightToTimestamp in locktime-domain.ts.
     */
    static boolean comparesCurrentBlockHeightToTimestamp(MethodNode method) {
        // Locals bound only to currentBlockHeight() (every declaration/assignment).
        Map<String, Boolean> cbhOnly = new HashMap<>();
        ArrayDeque<List<Statement>> work = new ArrayDeque<>();
        work.add(method.body());
        while (!work.isEmpty()) {
            for (Statement st : work.poll()) {
                if (st instanceof VariableDeclStatement vd) {
                    cbhOnly.merge(vd.name(), isCallTo(vd.init(), "currentBlockHeight"), Boolean::logicalAnd);
                } else if (st instanceof AssignmentStatement a && a.target() instanceof Identifier id) {
                    cbhOnly.merge(id.name(), isCallTo(a.value(), "currentBlockHeight"), Boolean::logicalAnd);
                } else if (st instanceof IfStatement i) {
                    work.add(i.thenBody());
                    if (i.elseBody() != null) work.add(i.elseBody());
                } else if (st instanceof ForStatement f) {
                    if (f.init() != null) work.add(List.of(f.init()));
                    work.add(f.body());
                }
            }
        }
        java.util.function.Predicate<Expression> isCbh = x -> isCallTo(x, "currentBlockHeight")
            || (x instanceof Identifier id && cbhOnly.getOrDefault(id.name(), false));
        return containsExpr(new ArrayList<>(method.body()), e -> {
            if (!(e instanceof BinaryExpr b)) return false;
            String op = b.op().canonical();
            if (!isCmp(op)) return false;
            if (isCbh.test(b.left()) && (op.equals(">=") || op.equals(">"))
                && classify(op, literalOf(b.right())) == Cls.PIN) return true;
            String f = flip(op);
            return isCbh.test(b.right()) && (f.equals(">=") || f.equals(">"))
                && classify(f, literalOf(b.left())) == Cls.PIN;
        });
    }

    /** True iff some expression reachable from {@code roots} (statements / expressions) satisfies {@code pred}. */
    private static boolean containsExpr(List<Object> roots, java.util.function.Predicate<Expression> pred) {
        ArrayDeque<Object> work = new ArrayDeque<>();
        for (Object r : roots) if (r != null) work.push(r);
        while (!work.isEmpty()) {
            Object o = work.pop();
            if (o instanceof Expression e) {
                if (pred.test(e)) return true;
                if (e instanceof CallExpr c) {
                    if (c.callee() != null) work.push(c.callee());
                    work.addAll(c.args());
                } else if (e instanceof BinaryExpr b) {
                    work.push(b.left());
                    work.push(b.right());
                } else if (e instanceof UnaryExpr u) {
                    work.push(u.operand());
                } else if (e instanceof TernaryExpr t) {
                    work.push(t.condition());
                    work.push(t.consequent());
                    work.push(t.alternate());
                } else if (e instanceof IndexAccessExpr ia) {
                    work.push(ia.object());
                    work.push(ia.index());
                } else if (e instanceof MemberExpr me) {
                    work.push(me.object());
                } else if (e instanceof IncrementExpr ie) {
                    work.push(ie.operand());
                } else if (e instanceof DecrementExpr de) {
                    work.push(de.operand());
                } else if (e instanceof ArrayLiteralExpr al) {
                    work.addAll(al.elements());
                }
            } else if (o instanceof AssignmentStatement a) {
                pushNonNull(work, a.target());
                pushNonNull(work, a.value());
            } else if (o instanceof ExpressionStatement es) {
                pushNonNull(work, es.expression());
            } else if (o instanceof VariableDeclStatement vd) {
                pushNonNull(work, vd.init());
            } else if (o instanceof ReturnStatement r) {
                pushNonNull(work, r.value());
            } else if (o instanceof IfStatement i) {
                pushNonNull(work, i.condition());
                work.addAll(i.thenBody());
                if (i.elseBody() != null) work.addAll(i.elseBody());
            } else if (o instanceof ForStatement f) {
                pushNonNull(work, f.init());
                pushNonNull(work, f.condition());
                pushNonNull(work, f.update());
                work.addAll(f.body());
            }
            work.removeIf(java.util.Objects::isNull);
        }
        return false;
    }

    private static void pushNonNull(ArrayDeque<Object> work, Object o) {
        if (o != null) work.push(o);
    }

    /** What a source expression's level depends on besides the names in scope. */
    private interface SourceEnv {
        /** A private helper's return level, given its argument levels; null when the name is no private helper. */
        Integer helperReturn(String name, int[] argLevels);

        /** F-0459: is this property tied to a locktime-derived value? */
        boolean tied(String property);
    }

    /** The bigint or boolean literal {@code e} is, or null. */
    private static Object sourceLit(Expression e) {
        return e instanceof BigIntLiteral bl ? bl.value() : e instanceof BoolLiteral b ? (Object) b.value() : null;
    }

    private static int[] exprLevels(List<Expression> es, Map<String, Integer> names, SourceEnv hr) {
        int[] out = new int[es.size()];
        for (int i = 0; i < out.length; i++) out[i] = exprLevel(es.get(i), names, hr);
        return out;
    }

    /** Level of a source expression, given the levels of the names in scope. Each operand is read once (#326). */
    private static int exprLevel(Expression e, Map<String, Integer> names, SourceEnv hr) {
        if (e == null) return NONE;
        if (isLocktimeRead(e)) return DIRECT;
        if (e instanceof Identifier id) {
            Integer lv = names.get(id.name());
            return lv != null ? lv : bits(hr.tied(id.name()), INC | DEC);
        }
        if (e instanceof PropertyAccessExpr pa) return bits(hr.tied(pa.property()), INC | DEC);
        if (e instanceof BinaryExpr b) {
            return binaryLevel(b.op().canonical(), exprLevel(b.left(), names, hr), exprLevel(b.right(), names, hr),
                sourceLit(b.left()), sourceLit(b.right()));
        }
        if (e instanceof UnaryExpr u) return unaryLevel(u.op().canonical(), exprLevel(u.operand(), names, hr));
        // F-0177: a ++/-- value carries its operand's taint, as `t + 1n` does.
        if (e instanceof IncrementExpr ie) return binaryLevel("+", exprLevel(ie.operand(), names, hr), NONE, null, null);
        if (e instanceof DecrementExpr de) return binaryLevel("+", exprLevel(de.operand(), names, hr), NONE, null, null);
        if (e instanceof TernaryExpr t) {
            return ternaryLevel(exprLevel(t.condition(), names, hr), exprLevel(t.consequent(), names, hr),
                exprLevel(t.alternate(), names, hr), sourceLit(t.consequent()), sourceLit(t.alternate()));
        }
        if (e instanceof IndexAccessExpr ia) {
            return builtinLevel("", new int[] {exprLevel(ia.object(), names, hr), exprLevel(ia.index(), names, hr)}, null);
        }
        if (e instanceof ArrayLiteralExpr al) return builtinLevel("", exprLevels(al.elements(), names, hr), null);
        if (e instanceof CallExpr c) {
            // A private helper's return carries the locktime taint into the
            // caller (inlined, this.height() IS its returned expression). A
            // bare h(...) naming a private method is that helper too (F-0175),
            // as the ANF lowerer resolves it.
            int[] levels = exprLevels(c.args(), names, hr);
            for (int lv : levels) if (lv == BOT) return BOT;
            String name = helperCallName(c);
            if (name != null) {
                Integer lv = hr.helperReturn(name, levels);
                if (lv != null) return lv;
            }
            // A builtin (identifier callee) derives from its arguments.
            if (!(c.callee() instanceof Identifier id)) return NONE;
            return builtinLevel(id.name(), levels, c.args().stream().map(LocktimeDomain::sourceLit).toArray());
        }
        return NONE;
    }

    /**
     * Bare callees AnfLower.lowerCallExpr takes as an intrinsic BEFORE it looks
     * the name up among the private methods: a private helper of that name
     * called bare is never emitted, the intrinsic is (F-0175). Kept equal to
     * the lowerer by
     * conformance/negatives/f0175-bare-helper-locktime-domain-parity.test.ts.
     */
    private static final Set<String> LOWERER_FIRST = Set.of(
        // F-0175 lowerer-first: begin
        "toByteString", // only with one byte-string literal argument
        "asm",
        "super",
        "assert",
        "assertThat",
        "checkPreimage", // only with at least one argument
        "extractPrevOutputScript",
        "requireOutputP2PKH",
        "continuationAmount",
        "currentBlockHeight"
        // F-0175 lowerer-first: end
    );

    /** True when the lowerer emits the intrinsic for this bare call, not a private helper. */
    static boolean lowersAsIntrinsic(String name, List<Expression> args) {
        if (!LOWERER_FIRST.contains(name)) return false;
        if ("toByteString".equals(name)) return args.size() == 1 && args.get(0) instanceof ByteStringLiteral;
        if ("checkPreimage".equals(name)) return !args.isEmpty();
        return true;
    }

    /**
     * The private helper a call names, as the ANF lowerer resolves it:
     * {@code this.h} / member {@code h}, or a bare {@code h} (F-0175) unless the
     * lowerer takes that bare call as an intrinsic first; null for any other callee.
     */
    private static String helperCallName(CallExpr c) {
        Expression callee = c.callee();
        if (callee instanceof PropertyAccessExpr pa) return pa.property();
        if (callee instanceof MemberExpr me) return me.property();
        if (callee instanceof Identifier id && !lowersAsIntrinsic(id.name(), c.args())) return id.name();
        return null;
    }

    /** Every return expression of a method body (if arms and loop bodies included). */
    private static List<Expression> returnExpressions(List<Statement> body) {
        List<Expression> out = new ArrayList<>();
        ArrayDeque<List<Statement>> work = new ArrayDeque<>();
        if (body != null) work.push(body);
        while (!work.isEmpty()) {
            for (Statement st : work.pop()) {
                if (st instanceof ReturnStatement r && r.value() != null) out.add(r.value());
                else if (st instanceof IfStatement i) {
                    if (i.thenBody() != null) work.push(i.thenBody());
                    if (i.elseBody() != null) work.push(i.elseBody());
                } else if (st instanceof ForStatement f && f.body() != null) work.push(f.body());
            }
        }
        return out;
    }

    private static BigInteger literalOf(Expression e) {
        return e instanceof BigIntLiteral bl ? bl.value() : null;
    }

    /**
     * F-0178: every parameter of {@code m}, at the level its call passes it
     * (NONE for a public method's, or an untainted argument). Each is one
     * binding of its name, so a parameter that is also assigned a locktime
     * read is DERIVED (bound to both), never DIRECT. Mirrors seedParams in
     * locktime-domain.ts.
     */
    private static Map<String, Integer> seedParams(MethodNode m, Map<String, Integer> params) {
        Map<String, Integer> out = new HashMap<>();
        for (ParamNode p : m.params()) out.put(p.name(), params.getOrDefault(p.name(), NONE));
        return out;
    }

    /**
     * F-0178: the method body with every shadowing declaration alpha-renamed,
     * as the ANF lowerer's declareLocal renames it (N-046): a declaration (a
     * local or a loop variable) whose name is already in scope (a parameter,
     * a local of an enclosing block or declared earlier in this one, a loop
     * variable) is bound under the fresh {@code <name>@<n>} for the rest of
     * its block, and every use it binds is renamed with it. A declaration
     * that collides with nothing keeps its name, as the lowerer keeps it.
     * Without this a block-scoped {@code var y = extractLocktime(p)} lent its
     * taint to the parameter {@code y} it shadows, and an assert on the
     * spender's {@code y} counted as the domain pin. A call's identifier
     * callee is a function name, never renamed. Mirrors scopedBody in
     * locktime-domain.ts.
     *
     * <p>Round 2 (N-016 localName): a declaration that collides with nothing
     * in scope but shares a contract PROPERTY's name is bound as
     * {@code <name>@local}, as the lowerer binds it, so a bare read of the
     * property outside the declaration's block is not mistaken for the local
     * (and its locktime taint).
     */
    private static List<Statement> scopedBody(MethodNode m, Set<String> props) {
        return new Scoper(m, props).run(m.body());
    }

    private static final class Scoper {
        private final ArrayList<Map<String, String>> scopes = new ArrayList<>();
        private int seq = 0;
        private final Set<String> props;

        Scoper(MethodNode m, Set<String> props) {
            this.props = props;
            Map<String, String> root = new HashMap<>();
            for (ParamNode p : m.params()) root.put(p.name(), p.name());
            scopes.add(root);
        }

        List<Statement> run(List<Statement> body) {
            List<Statement> out = new ArrayList<>();
            for (Statement st : body) out.add(stmt(st));
            return out;
        }

        private String lookup(String name) {
            for (int i = scopes.size() - 1; i >= 0; i--) {
                String b = scopes.get(i).get(name);
                if (b != null) return b;
            }
            return name;
        }

        private String declare(String name) {
            String binding = props.contains(name) ? name + "@local" : name;
            for (Map<String, String> sc : scopes) {
                if (sc.containsKey(name)) {
                    binding = name + "@" + (++seq);
                    break;
                }
            }
            scopes.get(scopes.size() - 1).put(name, binding);
            return binding;
        }

        private List<Expression> exprs(List<Expression> es) {
            if (es == null) return null;
            List<Expression> out = new ArrayList<>();
            for (Expression e : es) out.add(expr(e));
            return out;
        }

        private Expression expr(Expression e) {
            if (e == null) return null;
            if (e instanceof Identifier id) return new Identifier(lookup(id.name()), id.sourceLocation());
            if (e instanceof BinaryExpr b) {
                return new BinaryExpr(b.op(), expr(b.left()), expr(b.right()), b.sourceLocation(), b.operandType());
            }
            if (e instanceof UnaryExpr u) return new UnaryExpr(u.op(), expr(u.operand()), u.sourceLocation(), u.operandType());
            if (e instanceof CallExpr c) {
                Expression callee = c.callee() instanceof Identifier ? c.callee() : expr(c.callee());
                return new CallExpr(callee, exprs(c.args()), c.asmReturnType());
            }
            if (e instanceof MemberExpr me) return new MemberExpr(expr(me.object()), me.property());
            if (e instanceof TernaryExpr t) return new TernaryExpr(expr(t.condition()), expr(t.consequent()), expr(t.alternate()));
            if (e instanceof IndexAccessExpr ia) return new IndexAccessExpr(expr(ia.object()), expr(ia.index()));
            if (e instanceof IncrementExpr ie) return new IncrementExpr(expr(ie.operand()), ie.prefix());
            if (e instanceof DecrementExpr de) return new DecrementExpr(expr(de.operand()), de.prefix());
            if (e instanceof ArrayLiteralExpr al) return new ArrayLiteralExpr(exprs(al.elements()));
            return e;
        }

        private List<Statement> block(List<Statement> stmts) {
            if (stmts == null) return null;
            scopes.add(new HashMap<>());
            List<Statement> out = run(stmts);
            scopes.remove(scopes.size() - 1);
            return out;
        }

        private VariableDeclStatement decl(VariableDeclStatement vd) {
            // The initializer is read before the new name is bound.
            Expression init = expr(vd.init());
            return new VariableDeclStatement(declare(vd.name()), vd.type(), init, vd.sourceLocation());
        }

        private Statement stmt(Statement st) {
            if (st == null) return null;
            if (st instanceof VariableDeclStatement vd) return decl(vd);
            if (st instanceof AssignmentStatement a) return new AssignmentStatement(expr(a.target()), expr(a.value()), a.sourceLocation());
            if (st instanceof ExpressionStatement es) return new ExpressionStatement(expr(es.expression()), es.sourceLocation());
            if (st instanceof ReturnStatement r) return new ReturnStatement(expr(r.value()), r.sourceLocation());
            if (st instanceof IfStatement i) {
                Expression cond = expr(i.condition());
                return new IfStatement(cond, block(i.thenBody()), block(i.elseBody()), i.sourceLocation());
            }
            if (st instanceof ForStatement f) {
                // The loop variable is scoped to the loop (header and body).
                scopes.add(new HashMap<>());
                VariableDeclStatement init = f.init() == null ? null : decl(f.init());
                Expression cond = expr(f.condition());
                List<Statement> body = block(f.body());
                Statement update = stmt(f.update());
                scopes.remove(scopes.size() - 1);
                return new ForStatement(init, cond, update, body, f.sourceLocation());
            }
            return st;
        }
    }

    /**
     * Every binding of the method's locals (declaration or assignment, anywhere
     * in the body), on the alpha-renamed body ({@link #scopedBody}), into
     * {@code names} / {@code binds}. Order-blind on purpose within a name.
     */
    private static void localBindings(List<Statement> body, List<String> names, List<Object> binds) {
        ArrayDeque<List<Statement>> work = new ArrayDeque<>();
        work.add(body);
        while (!work.isEmpty()) {
            for (Statement st : work.poll()) {
                if (st instanceof VariableDeclStatement vd) {
                    names.add(vd.name());
                    binds.add(vd.init());
                } else if (st instanceof AssignmentStatement a && a.target() instanceof Identifier id) {
                    names.add(id.name());
                    binds.add(a.value());
                } else if (st instanceof IfStatement i) {
                    work.add(i.thenBody());
                    if (i.elseBody() != null) work.add(i.elseBody());
                } else if (st instanceof ForStatement f) {
                    if (f.init() != null) work.add(List.of(f.init()));
                    work.add(f.body());
                    if (f.update() != null) work.add(List.of(f.update()));
                }
            }
        }
        // F-0177: `t++` / `--t` (anywhere, at any depth) is one more binding of
        // the local `t`, derived from it, exactly as `t = t + 1n` is.
        containsExpr(new ArrayList<>(body), e -> {
            Expression operand = e instanceof IncrementExpr ie ? ie.operand()
                : e instanceof DecrementExpr de ? de.operand() : null;
            if (operand instanceof Identifier id) {
                names.add(id.name());
                binds.add(e);
            }
            return false;
        });
    }

    /** D26 (source path): true iff some path through public {@code method} carries an unpinned gate. */
    static boolean hasUnpinnedLocktimeGate(ContractNode contract, MethodNode method) {
        return new SourceGates(contract).unpinnedGate(method);
    }

    /**
     * One analysis of a method for given parameter levels: the alpha-renamed
     * body, the level of every local and parameter, and (F-0459) the parameters,
     * by position, an equality ties to a locktime-derived value.
     */
    private record Analysis(List<Statement> body, Map<String, Integer> locals, Set<Integer> tied) {}

    /** A helper's tainted parameters from its call's argument levels, and its cache key. */
    private record HelperKey(Map<String, Integer> params, String key) {
        static HelperKey of(String name, List<String> ps, int[] argLevels) {
            Map<String, Integer> params = new HashMap<>();
            StringBuilder key = new StringBuilder(name).append('|');
            for (int i = 0; i < ps.size(); i++) {
                int lv = i < argLevels.length ? argLevels[i] : NONE;
                if (lv != NONE) params.put(ps.get(i), lv);
                if (i > 0) key.append(',');
                key.append(lv);
            }
            return new HelperKey(params, key.toString());
        }

        static HelperKey of(MethodNode m, int[] argLevels) {
            return of(m.name(), m.params().stream().map(ParamNode::name).toList(), argLevels);
        }
    }

    private static boolean irHasByteOp(List<AnfBinding> bs) {
        if (bs == null) return false;
        for (AnfBinding b : bs) {
            AnfValue v = b.value();
            if (v instanceof BinOp op && BYTE_OPS.contains(op.op())) return true;
            if (v instanceof UnaryOp u && BYTE_OPS.contains(u.op())) return true;
            if (v instanceof If iff && (irHasByteOp(iff.thenBranch()) || irHasByteOp(iff.elseBranch()))) return true;
            if (v instanceof Loop lp && irHasByteOp(lp.body())) return true;
        }
        return false;
    }

    private static final class SourceGates implements SourceEnv {
        /** F-0459: does the contract use a byte operator (see {@code opMayFail})? */
        private boolean byteOps;
        private record Flow(long live, long returned) {}

        private final Map<String, MethodNode> privates = new HashMap<>();
        /** Helper exits, by helper name and the taint level of each argument. */
        private final Map<String, Long> helperExits = new HashMap<>();
        private final Set<String> inProgress = new HashSet<>();
        /** Taint level of the locals and parameters of the method being walked. */
        private Map<String, Integer> locals = new HashMap<>();
        /** Analyses, by helper key (name + argument levels); null while in progress. */
        private final Map<String, Analysis> analyses = new HashMap<>();
        /**
         * F-0459: properties an equality ties to a locktime-derived value, in the
         * public method being checked or a helper it calls. Grows while that
         * method is walked; the walk repeats until it does not.
         */
        private final Set<String> tiedProps = new HashSet<>();
        private final Set<String> returnsReached = new HashSet<>();

        /** True iff some path through public {@code method} carries an unpinned gate. */
        boolean unpinnedGate(MethodNode method) {
            while (true) {
                analyses.clear();
                helperExits.clear();
                returnsReached.clear();
                int before = tiedProps.size();
                long ex = exits(method, Map.of(), "public " + method.name());
                if (tiedProps.size() == before) return unpinned(ex);
            }
        }

        @Override
        public boolean tied(String property) {
            return tiedProps.contains(property);
        }

        /** The expressions each parameter (none) and local is bound to. */
        private static Map<String, List<Expression>> nameBindings(MethodNode m, List<Statement> body) {
            Map<String, List<Expression>> out = new HashMap<>();
            for (ParamNode p : m.params()) out.put(p.name(), new ArrayList<>());
            List<String> names = new ArrayList<>();
            List<Object> binds = new ArrayList<>();
            localBindings(body, names, binds);
            for (int i = 0; i < names.size(); i++) {
                out.computeIfAbsent(names.get(i), k -> new ArrayList<>()).add((Expression) binds.get(i));
            }
            return out;
        }

        /**
         * The analysis of {@code m}; null inside a call cycle (the validator
         * refuses those). Mirrors SourceGates.analyse in locktime-domain.ts.
         */
        private Analysis analyse(MethodNode m, Map<String, Integer> params, String key) {
            if (analyses.containsKey(key)) return analyses.get(key);
            analyses.put(key, null);
            List<Statement> body = scopedBody(m, props);
            Map<String, List<Expression>> bindings = nameBindings(m, body);
            List<String> names = new ArrayList<>();
            List<Object> binds = new ArrayList<>();
            seedParams(m, params).forEach((n, lv) -> {
                names.add(n);
                binds.add(lv);
            });
            bindings.forEach((n, es) -> es.forEach(e -> {
                names.add(n);
                binds.add(e);
            }));
            while (true) {
                Map<String, Integer> ls = solveLevels(names, binds,
                    (b, env) -> b instanceof Integer lv ? lv : exprLevel((Expression) b, env, this));
                int before = tiedProps.size();
                Set<String> reached = reach(bindings, equated(body, ls));
                Set<Integer> tied = new HashSet<>();
                boolean fresh = false;
                for (int i = 0; i < m.params().size(); i++) {
                    String n = m.params().get(i).name();
                    if (!reached.contains(n)) continue;
                    tied.add(i);
                    if (ls.get(n) == NONE) {
                        fresh = true;
                        names.add(n);
                        binds.add(INC | DEC);
                    }
                }
                if (fresh || tiedProps.size() != before) continue;
                Analysis a = new Analysis(body, ls, tied);
                analyses.put(key, a);
                return a;
            }
        }

        /**
         * F-0459: what the body equates with a locktime-derived value: both sides
         * of an {@code ===} / {@code !==}, the argument of {@code bool()} (a
         * compare with zero), what it passes to a helper that does so, and what it
         * stores in a property so tied.
         */
        private List<Expression> equated(List<Statement> body, Map<String, Integer> ls) {
            List<Expression> out = new ArrayList<>();
            containsExpr(new ArrayList<>(body), e -> {
                if (e instanceof BinaryExpr b) {
                    String op = b.op().canonical();
                    boolean literal = b.left() instanceof BoolLiteral || b.right() instanceof BoolLiteral;
                    if ((op.equals("===") || op.equals("!==")) && !literal
                        && (carries(exprLevel(b.left(), ls, this)) || carries(exprLevel(b.right(), ls, this)))) {
                        out.add(b.left());
                        out.add(b.right());
                    }
                } else if (e instanceof CallExpr c) {
                    MethodNode h = privates.get(helperCallName(c));
                    if (h != null) {
                        HelperKey k = HelperKey.of(h, exprLevels(c.args(), ls, this));
                        Analysis a = analyse(h, k.params(), k.key());
                        if (a != null) for (int i : a.tied()) if (i < c.args().size()) out.add(c.args().get(i));
                    } else if (isCallTo(e, "bool") && !c.args().isEmpty() && carries(exprLevel(c.args().get(0), ls, this))) {
                        out.add(c.args().get(0));
                    }
                }
                return false;
            });
            propertyStores(body, out);
            return out;
        }

        private void propertyStores(List<Statement> body, List<Expression> out) {
            if (body == null) return;
            for (Statement st : body) {
                if (st instanceof AssignmentStatement a && a.target() instanceof PropertyAccessExpr pa
                    && tiedProps.contains(pa.property())) {
                    out.add(a.value());
                } else if (st instanceof IfStatement i) {
                    propertyStores(i.thenBody(), out);
                    propertyStores(i.elseBody(), out);
                } else if (st instanceof ForStatement f) {
                    if (f.init() != null) propertyStores(List.of(f.init()), out);
                    propertyStores(f.body(), out);
                    if (f.update() != null) propertyStores(List.of(f.update()), out);
                }
            }
        }

        /** Every name the expressions are computed from, through locals; adds the properties to {@link #tiedProps}. */
        private Set<String> reach(Map<String, List<Expression>> names, List<Expression> roots) {
            Set<String> seen = new HashSet<>();
            ArrayDeque<Expression> work = new ArrayDeque<>(roots);
            while (!work.isEmpty()) {
                Expression e = work.pop();
                if (e instanceof Identifier id) {
                    if (!seen.add(id.name())) continue;
                    List<Expression> binds = names.get(id.name());
                    if (binds != null) work.addAll(binds);
                    else if (props.contains(id.name())) tiedProps.add(id.name());
                } else if (e instanceof PropertyAccessExpr pa) {
                    tiedProps.add(pa.property());
                } else if (e instanceof CallExpr c) {
                    // The read itself is no name.
                    if (isLocktimeRead(e)) continue;
                    MethodNode h = privates.get(helperCallName(c));
                    if (h != null) reachReturn(h);
                    work.addAll(c.args());
                } else if (e instanceof BinaryExpr b) {
                    work.push(b.left());
                    work.push(b.right());
                } else if (e instanceof UnaryExpr u) {
                    work.push(u.operand());
                } else if (e instanceof IncrementExpr ie) {
                    work.push(ie.operand());
                } else if (e instanceof DecrementExpr de) {
                    work.push(de.operand());
                } else if (e instanceof TernaryExpr t) {
                    work.push(t.condition());
                    work.push(t.consequent());
                    work.push(t.alternate());
                } else if (e instanceof IndexAccessExpr ia) {
                    work.push(ia.object());
                    work.push(ia.index());
                } else if (e instanceof MemberExpr me) {
                    work.push(me.object());
                } else if (e instanceof ArrayLiteralExpr al) {
                    work.addAll(al.elements());
                }
            }
            return seen;
        }

        /** Ties the properties a helper's return value is computed from. */
        private void reachReturn(MethodNode m) {
            if (!returnsReached.add(m.name())) return;
            List<Statement> body = scopedBody(m, props);
            reach(nameBindings(m, body), returnExpressions(body));
        }

        /**
         * Level of a private helper's return value: its return expressions
         * joined (the rule a local with several bindings follows). A call cycle
         * contributes NONE. Mirrors SourceGates.helperReturn in locktime-domain.ts.
         */
        @Override
        public Integer helperReturn(String name, int[] argLevels) {
            MethodNode m = privates.get(name);
            if (m == null) return null;
            HelperKey k = HelperKey.of(m, argLevels);
            Analysis a = analyse(m, k.params(), k.key());
            if (a == null) return NONE;
            List<Integer> levels = new ArrayList<>();
            for (Expression r : returnExpressions(a.body())) levels.add(exprLevel(r, a.locals(), this));
            return joinLevels(levels);
        }

        /** F-0178 round 2: the contract's property names (see {@link #scopedBody}). */
        private final Set<String> props = new HashSet<>();

        SourceGates(ContractNode contract) {
            for (MethodNode m : contract.methods()) {
                if (m.visibility() == Visibility.PRIVATE) privates.put(m.name(), m);
                byteOps |= containsExpr(new ArrayList<>(m.body()), e ->
                    (e instanceof BinaryExpr b && BYTE_OPS.contains(b.op().canonical()))
                        || (e instanceof UnaryExpr u && BYTE_OPS.contains(u.op().canonical())));
            }
            for (var p : contract.properties()) props.add(p.name());
        }

        long exits(MethodNode method, Map<String, Integer> params, String key) {
            Analysis a = analyse(method, params, key);
            if (a == null) return ZERO;
            Map<String, Integer> saved = locals;
            locals = a.locals();
            Flow f = stmts(a.body(), ZERO);
            locals = saved;
            return f.live() | f.returned();
        }

        private int level(Expression e) {
            return exprLevel(e, locals, this);
        }

        private Cls compare(Expression e) {
            if (!(e instanceof BinaryExpr b)) return Cls.NONE;
            return classifyCompare(b.op().canonical(), level(b.left()), literalOf(b.left()), level(b.right()), literalOf(b.right()));
        }

        private boolean assertedPin(Expression e) {
            if (compare(e) == Cls.PIN) return true;
            if (e instanceof BinaryExpr b && b.op() == Expression.BinaryOp.AND) {
                return assertedPin(b.left()) || assertedPin(b.right());
            }
            return false;
        }

        private Flow stmts(List<Statement> list, long states) {
            long live = states;
            long returned = 0;
            if (list == null) return new Flow(live, 0);
            for (Statement st : list) {
                if (live == 0) break;
                Flow f = stmt(st, live);
                returned |= f.returned();
                live = f.live();
            }
            return new Flow(live, returned);
        }

        private Flow stmt(Statement st, long states) {
            if (st == null) return new Flow(states, 0);
            if (st instanceof AssignmentStatement a) {
                long s = expr(a.value(), expr(a.target(), states));
                // F-0459: a value stored in a property leaves the analysis.
                if (!(a.target() instanceof Identifier) && escapes(level(a.value()))) s = orAll(s, G2);
                return new Flow(s, 0);
            }
            if (st instanceof ExpressionStatement es) return new Flow(expr(es.expression(), states), 0);
            if (st instanceof VariableDeclStatement vd) return new Flow(expr(vd.init(), states), 0);
            if (st instanceof ReturnStatement r) {
                return new Flow(0, r.value() != null ? expr(r.value(), states) : states);
            }
            if (st instanceof IfStatement i) {
                long c = expr(i.condition(), states);
                Arm arm = new Arm(null, true, true);
                long out = branchStates(c, level(i.condition()), false, arm, arm,
                    s -> arm(i.thenBody(), s), s -> arm(i.elseBody(), s));
                long live = 0;
                long returned = 0;
                for (int x = 0; x < STATES; x++) {
                    if (!has(out, x)) continue;
                    if ((x & RET) != 0) returned |= 1L << (x & ~RET);
                    else live |= 1L << x;
                }
                return new Flow(live, returned);
            }
            if (st instanceof ForStatement f) {
                Flow init = f.init() != null ? stmt(f.init(), states) : new Flow(states, 0);
                long c = expr(f.condition(), init.live());
                if (on(asBool(level(f.condition())), BT | BF)) c = orAll(c, G2);
                Flow body = stmts(f.body(), c);
                Flow upd = f.update() != null ? stmt(f.update(), body.live()) : new Flow(body.live(), 0);
                return new Flow(c | upd.live(), init.returned() | body.returned() | upd.returned());
            }
            return new Flow(states, 0);
        }

        /** The states leaving one arm of an if, with the returned ones tagged RET. */
        private long arm(List<Statement> body, long states) {
            Flow f = stmts(body, states);
            return f.live() | orAll(f.returned(), RET);
        }

        private long expr(Expression e, long states) {
            return expr(e, states, false);
        }

        /** {@code must}: an assert requires {@code e} to be true (F-0459). */
        private long expr(Expression e, long states, boolean must) {
            if (e == null) return states;
            if (e instanceof CallExpr call) {
                long s = states;
                if (call.callee() != null && !(call.callee() instanceof Identifier)) s = expr(call.callee(), s);
                // The Java surface keeps assertThat(...) as its own callee (see PreimageChecked).
                boolean isAssert = isCallTo(e, "assert") || isCallTo(e, "assertThat");
                for (Expression a : call.args()) s = expr(a, s, isAssert);
                if ((isAssert || isCallTo(e, "exit")) && !call.args().isEmpty()) {
                    Expression a = call.args().get(0);
                    s = assertStates(s, level(a), sourceLit(a));
                    return isAssert && assertedPin(a) ? orAll(s, P) : s;
                }
                // A bare h(...) resolves to the private method first, as the ANF
                // lowerer resolves it (F-0175): it is how the Solidity, Move, Java,
                // Go, Rust, Python and Zig surfaces spell a helper call.
                String name = helperCallName(call);
                MethodNode helper = name != null ? privates.get(name) : null;
                int[] levels = exprLevels(call.args(), locals, this);
                // F-0459: a value committed in an output leaves the analysis.
                if (!(call.callee() instanceof Identifier) && name != null && OUTPUTS.contains(name)) {
                    for (int lv : levels) if (escapes(lv)) return orAll(s, G2);
                    return s;
                }
                if (helper == null) {
                    return callConsumes(call.callee() instanceof Identifier id ? id.name() : "", levels) ? orAll(s, G2) : s;
                }
                return compose(s, helper(helper, levels));
            }
            if (e instanceof BinaryExpr b) {
                // The right operand of && / || runs on some paths only: union the
                // paths that skip it with the paths through it, as the ternary
                // case does (F-0175 review B2). Otherwise a pin helper there
                // pinned every path.
                if (b.op() == Expression.BinaryOp.AND || b.op() == Expression.BinaryOp.OR) {
                    // F-0459: `a && b` is `a ? b : false`, `a || b` is `a ? true : b`.
                    boolean conj = b.op() == Expression.BinaryOp.AND;
                    long l = expr(b.left(), states, must && conj);
                    Arm skip = new Arm(!conj, false, false);
                    Arm arm = armOf(b.right());
                    java.util.function.LongUnaryOperator right = s -> expr(b.right(), s, must);
                    return conj ? branchStates(l, level(b.left()), must, arm, skip, right, s -> s)
                        : branchStates(l, level(b.left()), must, skip, arm, s -> s, right);
                }
                long s = expr(b.right(), expr(b.left(), states));
                if (opFails(b.op().canonical(), level(b.left()), level(b.right()))) return orAll(s, G2);
                return compare(e) == Cls.GATE ? orAll(s, G) : s;
            }
            if (e instanceof UnaryExpr u) {
                long s = expr(u.operand(), states);
                return opFails(u.op().canonical(), level(u.operand()), NONE) ? orAll(s, G2) : s;
            }
            if (e instanceof TernaryExpr t) {
                long c = expr(t.condition(), states, must && Boolean.FALSE.equals(sourceLit(t.alternate())));
                return branchStates(c, level(t.condition()), must, armOf(t.consequent()), armOf(t.alternate()),
                    s -> expr(t.consequent(), s, must), s -> expr(t.alternate(), s, must));
            }
            if (e instanceof IndexAccessExpr ia) {
                long s = expr(ia.index(), expr(ia.object(), states));
                return isDerived(level(ia.index())) ? orAll(s, G2) : s;
            }
            if (e instanceof MemberExpr me) return expr(me.object(), states);
            if (e instanceof IncrementExpr ie) return step(ie.operand(), states);
            if (e instanceof DecrementExpr de) return step(de.operand(), states);
            if (e instanceof ArrayLiteralExpr al) {
                long s = states;
                for (Expression el : al.elements()) s = expr(el, s);
                return s;
            }
            return states;
        }

        /** A {@code ++} / {@code --}: a store, when its operand is a property. */
        private long step(Expression operand, long states) {
            long s = expr(operand, states);
            return !(operand instanceof Identifier) && escapes(level(operand)) ? orAll(s, G2) : s;
        }

        /** F-0459: what {@code e} is as one arm of a boolean value ({@link #branchStates}). */
        private Arm armOf(Expression e) {
            boolean[] out = new boolean[2];
            List<Object> roots = new ArrayList<>();
            roots.add(e);
            containsExpr(roots, x -> {
                if (x instanceof CallExpr c) {
                    boolean helper = privates.containsKey(helperCallName(c));
                    out[0] |= helper || !(c.callee() instanceof Identifier id) || byteOps || !neverFails(id.name());
                    out[1] |= helper;
                } else if (x instanceof BinaryExpr b) {
                    out[0] |= opMayFail(b.op().canonical(), sourceLit(b.right()),
                        byteOps && b.op() != Expression.BinaryOp.AND && b.op() != Expression.BinaryOp.OR);
                } else if (x instanceof UnaryExpr u) {
                    out[0] |= opMayFail(u.op().canonical(), null, byteOps);
                } else if (x instanceof IndexAccessExpr ia) {
                    out[0] |= !(ia.index() instanceof BigIntLiteral);
                } else if (x instanceof IncrementExpr || x instanceof DecrementExpr) {
                    out[0] = out[1] = true;
                }
                return false;
            });
            return new Arm(sourceLit(e) instanceof Boolean b ? b : null, out[0], out[1]);
        }

        private long helper(MethodNode m, int[] argLevels) {
            HelperKey k = HelperKey.of(m, argLevels);
            Long cached = helperExits.get(k.key());
            if (cached != null) return cached;
            // Recursion is refused by the validator; a cycle contributes nothing.
            if (inProgress.contains(m.name())) return ZERO;
            inProgress.add(m.name());
            long ex = exits(m, k.params(), k.key());
            inProgress.remove(m.name());
            helperExits.put(k.key(), ex);
            return ex;
        }
    }

    // ------------------------------------------------------------------
    // --ir path (port of assertIrLocktimeDomain)
    // ------------------------------------------------------------------

    private static String refOf(AnfValue v) {
        if (v instanceof LoadConst lc && lc.value() instanceof BytesConst bc && bc.hex() != null && bc.hex().startsWith("@ref:")) {
            return bc.hex().substring(5);
        }
        return null;
    }

    /**
     * {@code bs[i]} is the ANF image of {@code currentBlockHeight()}
     * ({@link AnfLower}): a {@code call extractLocktime} followed in the same
     * block by {@code load_const 500000000; bin_op < (bs[i], that const);
     * assert (that compare)}. The assert runs on every path through the block
     * before any later use, so the read is a height by construction and the
     * --ir path does not count it as a locktime read (nothing derived from it
     * is a gate), as the source path does not count currentBlockHeight(). Its
     * assert still counts as a pin. Matches only that exact four-binding
     * shape. Mirrors isSelfPinnedLocktimeRead.
     */
    static boolean isSelfPinnedLocktimeRead(List<AnfBinding> bs, int i) {
        if (bs == null || i + 3 >= bs.size()) return false;
        AnfBinding r = bs.get(i);
        AnfBinding l = bs.get(i + 1);
        AnfBinding c = bs.get(i + 2);
        AnfBinding a = bs.get(i + 3);
        return r.value() instanceof Call call && "extractLocktime".equals(call.func())
            && l.value() instanceof LoadConst lc && lc.value() instanceof BigIntConst bi
            && bi.value().equals(BigInteger.valueOf(500_000_000L))
            && c.value() instanceof BinOp cmp && "<".equals(cmp.op())
            && r.name().equals(cmp.left()) && l.name().equals(cmp.right())
            && a.value() instanceof Assert as && c.name().equals(as.value());
    }

    private static boolean readsIr(List<AnfBinding> body) {
        ArrayDeque<List<AnfBinding>> work = new ArrayDeque<>();
        if (body != null) work.push(body);
        while (!work.isEmpty()) {
            List<AnfBinding> bs = work.pop();
            for (int i = 0; i < bs.size(); i++) {
                AnfBinding b = bs.get(i);
                AnfValue v = b.value();
                if (v instanceof Call c && "extractLocktime".equals(c.func()) && !isSelfPinnedLocktimeRead(bs, i)) return true;
                if (v instanceof If iff) {
                    if (iff.thenBranch() != null) work.push(iff.thenBranch());
                    if (iff.elseBranch() != null) work.push(iff.elseBranch());
                } else if (v instanceof Loop lp && lp.body() != null) {
                    work.push(lp.body());
                }
            }
        }
        return false;
    }

    /**
     * D26 on the --ir path: --ir skips typecheck, so the rule is re-derived
     * from the ANF of every public method (stateless and stateful): a bin_op
     * gate whose operand resolves (through {@code load_const "@ref:"} aliases)
     * to a {@code call extractLocktime}, and an assert whose value resolves to
     * a pin compare, or to the {@code &&} lowering (a value if whose else arm
     * is the constant false) of a chain with a pin conjunct.
     */
    static void checkIr(List<AnfMethod> methods) {
        boolean any = false;
        for (AnfMethod m : methods) if (readsIr(m.body())) any = true;
        if (!any) return;
        for (AnfMethod m : methods) {
            if (!m.isPublic() || "constructor".equals(m.name())) continue;
            // F-0459: as SourceGates.tiedProps: the walk repeats until it stops growing.
            Set<String> tiedProps = new HashSet<>();
            long ex;
            int before;
            do {
                before = tiedProps.size();
                ex = new IrProgram(methods, tiedProps).exits(m, new int[0]);
            } while (tiedProps.size() != before);
            if (unpinned(ex)) throw new RuntimeException("IR validation: " + locktimeDomainMessage(m.name()));
        }
    }

    /**
     * What an IrGates asks about the private helpers its method calls (by name
     * and argument levels). Mirrors IrHelpers in locktime-domain.ts.
     */
    private static final class IrProgram {
        /** F-0459: does the program use a byte operator (see {@code opMayFail})? */
        private boolean byteOps;
        private final Map<String, AnfMethod> privates = new HashMap<>();
        private final Map<String, Long> exitsOf = new HashMap<>();
        private final Set<String> inProgress = new HashSet<>();
        private final Map<String, IrGates> gatesOf = new HashMap<>();
        private final Set<String> returnsReached = new HashSet<>();
        private final Map<String, Boolean> numbers = new HashMap<>();
        private final Set<String> tiedProps;

        IrProgram(List<AnfMethod> methods, Set<String> tiedProps) {
            this.tiedProps = tiedProps;
            for (AnfMethod m : methods) {
                if (!m.isPublic() && !"constructor".equals(m.name())) privates.put(m.name(), m);
                byteOps |= irHasByteOp(m.body());
            }
        }

        private static HelperKey keyOf(AnfMethod m, int[] argLevels) {
            List<AnfParam> ps = m.params() != null ? m.params() : List.of();
            return HelperKey.of(m.name(), ps.stream().map(AnfParam::name).toList(), argLevels);
        }

        /** The analysis of {@code m} for these argument levels; null inside a call cycle. */
        private IrGates gates(AnfMethod m, HelperKey k) {
            if (gatesOf.containsKey(k.key())) return gatesOf.get(k.key());
            gatesOf.put(k.key(), null);
            IrGates g = new IrGates(this, m, k.params());
            gatesOf.put(k.key(), g);
            return g;
        }

        /**
         * A helper's RETURN level: the level of its last binding (the value the
         * inlined call yields), given its argument levels. A cycle contributes NONE.
         */
        int helperReturn(String name, int[] argLevels) {
            AnfMethod m = privates.get(name);
            if (m == null || m.body() == null || m.body().isEmpty()) return NONE;
            IrGates g = gates(m, keyOf(m, argLevels));
            return g == null ? NONE : g.level(IrGates.lastName(m.body()));
        }

        /** F-0459: the helper's parameters, by position, an equality ties. */
        Set<Integer> tied(String name, int[] argLevels) {
            AnfMethod m = privates.get(name);
            IrGates g = m == null ? null : gates(m, keyOf(m, argLevels));
            return g == null ? Set.of() : g.tied;
        }

        /** F-0459: as SourceGates.reachReturn. */
        void reachReturn(String name) {
            AnfMethod m = privates.get(name);
            if (m == null || !returnsReached.add(name)) return;
            IrGates g = gates(m, keyOf(m, new int[0]));
            if (g != null && m.body() != null && !m.body().isEmpty()) g.reach(List.of(IrGates.lastName(m.body())));
        }

        /** F-0459: IrGates.isNumber of the helper's return value. */
        boolean returnsNumber(String name) {
            AnfMethod m = privates.get(name);
            if (m == null) return false;
            if (!numbers.containsKey(name)) {
                numbers.put(name, false); // a call cycle
                IrGates g = gates(m, keyOf(m, new int[0]));
                numbers.put(name, g != null && g.isNumber(IrGates.lastName(m.body()), new HashSet<>()));
            }
            return numbers.get(name);
        }

        long exits(AnfMethod m, int[] argLevels) {
            HelperKey k = keyOf(m, argLevels);
            IrGates g = gates(m, k);
            Long cached = exitsOf.get(k.key());
            if (cached != null) return cached;
            if (g == null || !inProgress.add(m.name())) return ZERO;
            long ex = g.run(m.body(), ZERO);
            inProgress.remove(m.name());
            exitsOf.put(k.key(), ex);
            return ex;
        }
    }

    private static final class IrGates {
        private final IrProgram prog;
        /** Every binding of the method, by name (a name bound more than once keeps all its values). */
        private final Map<String, List<AnfValue>> defs = new HashMap<>();
        private Map<String, Integer> taint = Map.of();
        /** The block each name is (last) bound in. */
        private final Map<String, List<AnfBinding>> home = new HashMap<>();
        /** F-0459: values an assert requires to be true (SourceGates.expr's {@code must}). */
        private final Set<AnfValue> must = Collections.newSetFromMap(new IdentityHashMap<>());
        /** F-0459: as {@link Analysis#tied}. */
        private final Set<Integer> tied = new HashSet<>();
        private final Set<String> paramNames = new HashSet<>();
        /** Parameters not declared boolean. */
        private final Set<String> numberParams = new HashSet<>();
        /**
         * The {@code bin_op <} of each currentBlockHeight() image: its read is
         * no locktime read, but its assert still pins the domain on its path
         * (the pin bounds the transaction's nLockTime, whichever read it is
         * spelled on). By identity (ANF values are records).
         */
        private final Set<AnfValue> selfPinCompares = Collections.newSetFromMap(new IdentityHashMap<>());

        IrGates(IrProgram prog, AnfMethod method, Map<String, Integer> params) {
            this.prog = prog;
            if (method.params() != null) for (AnfParam p : method.params()) {
                paramNames.add(p.name());
                if (!"boolean".equals(p.type())) numberParams.add(p.name());
            }
            List<String> names = new ArrayList<>();
            List<AnfValue> vals = new ArrayList<>();
            // currentBlockHeight()'s reads: not locktime reads. By identity.
            Set<AnfValue> selfPinned = Collections.newSetFromMap(new IdentityHashMap<>());
            ArrayDeque<List<AnfBinding>> work = new ArrayDeque<>();
            if (method.body() != null) work.add(method.body());
            // Breadth-first indexing: the binding order solveLevels sees does not change its result.
            while (!work.isEmpty()) {
                List<AnfBinding> block = work.poll();
                for (int i = 0; i < block.size(); i++) {
                    AnfBinding b = block.get(i);
                    if (isSelfPinnedLocktimeRead(block, i)) {
                        selfPinned.add(b.value());
                        selfPinCompares.add(block.get(i + 2).value());
                    }
                    defs.computeIfAbsent(b.name(), k -> new ArrayList<>()).add(b.value());
                    home.put(b.name(), block);
                    names.add(b.name());
                    vals.add(b.value());
                    if (b.value() instanceof If iff) {
                        if (iff.thenBranch() != null) work.add(iff.thenBranch());
                        if (iff.elseBranch() != null) work.add(iff.elseBranch());
                    } else if (b.value() instanceof Loop lp && lp.body() != null) {
                        work.add(lp.body());
                    }
                }
            }
            requireAsserted(method.body());
            Set<String> ties = new HashSet<>();
            BindLevel<AnfValue> bindLevel = (v, env) -> {
                String r = refOf(v);
                if (r != null) return env.getOrDefault(r, NONE);
                if (v instanceof Call c) {
                    if ("extractLocktime".equals(c.func())) return selfPinned.contains(v) ? NONE : DIRECT;
                    return builtinLevel(c.func(), levelsIn(c.args(), env), c.args().stream().map(this::lit).toArray());
                }
                if (v instanceof LoadParam lp) {
                    // A reassigned parameter is bound under its own name, and
                    // read back with load_param all the same (F-0459, X-0024).
                    int own = params.getOrDefault(lp.name(), NONE);
                    if (ties.contains(lp.name())) own = joinLevels(List.of(own, INC | DEC));
                    Integer bound = env.get(lp.name());
                    return bound == null ? own : joinLevels(List.of(own, bound));
                }
                if (v instanceof LoadProp lp) return bits(prog.tiedProps.contains(lp.name()), INC | DEC);
                if (v instanceof BinOp b) {
                    return binaryLevel(b.op(), env.getOrDefault(b.left(), NONE), env.getOrDefault(b.right(), NONE),
                        lit(b.left()), lit(b.right()));
                }
                if (v instanceof UnaryOp u) return unaryLevel(u.op(), env.getOrDefault(u.operand(), NONE));
                if (v instanceof If iff) {
                    Boolean[] arms = valueArms(iff);
                    return ternaryLevel(env.getOrDefault(iff.cond(), NONE), env.getOrDefault(lastName(iff.thenBranch()), NONE),
                        env.getOrDefault(lastName(iff.elseBranch()), NONE), arms[0], arms[1]);
                }
                if (v instanceof ArrayLiteral al) return builtinLevel("", levelsIn(al.elements(), env), null);
                if (v instanceof MethodCall mc) {
                    // The inlined call yields the helper's return value: it
                    // carries the helper's locktime taint into the caller.
                    int[] levels = levelsIn(mc.args(), env);
                    for (int lv : levels) if (lv == BOT) return BOT;
                    return prog.helperReturn(mc.method(), levels);
                }
                return NONE;
            };
            List<AnfParam> ps = method.params() != null ? method.params() : List.of();
            while (true) {
                this.taint = solveLevels(names, vals, bindLevel);
                int before = prog.tiedProps.size();
                Set<String> reached = reach(equated());
                boolean fresh = false;
                for (AnfParam p : ps) {
                    String n = p.name();
                    // A parameter's own level, its reassignments aside, as the source path solves it.
                    if (reached.contains(n) && !ties.contains(n)
                        && joinLevels(List.of(params.getOrDefault(n, NONE), level(n))) == NONE) {
                        fresh |= ties.add(n);
                    }
                }
                if (fresh || prog.tiedProps.size() != before) continue;
                for (int i = 0; i < ps.size(); i++) if (reached.contains(ps.get(i).name())) tied.add(i);
                break;
            }
        }

        /**
         * F-0459: marks the {@code if}s an assert of the same block requires to be
         * true: the asserted one, and through it what each arm yields and (when the
         * else arm is the literal {@code false}, the {@code &&} lowering) the condition.
         */
        private void requireAsserted(List<AnfBinding> bs) {
            if (bs == null) return;
            for (AnfBinding b : bs) {
                if (b.value() instanceof Assert a) {
                    mark(a.value(), bs);
                } else if (b.value() instanceof If iff) {
                    requireAsserted(iff.thenBranch());
                    requireAsserted(iff.elseBranch());
                } else if (b.value() instanceof Loop lp) {
                    requireAsserted(lp.body());
                }
            }
        }

        private void mark(String name, List<AnfBinding> block) {
            if (name == null || !(single(name) instanceof If iff) || home.get(name) != block) return;
            must.add(iff);
            if (isConstFalseArm(iff.elseBranch())) mark(iff.cond(), block);
            mark(lastName(iff.thenBranch()), iff.thenBranch());
            mark(lastName(iff.elseBranch()), iff.elseBranch());
        }

        /** F-0459: as SourceGates.equated: the names the method equates with a locktime-derived value. */
        private List<String> equated() {
            List<String> out = new ArrayList<>();
            for (List<AnfValue> vs : defs.values()) {
                for (AnfValue v : vs) {
                    List<String> tests = List.of();
                    if (v instanceof BinOp b && (b.op().equals("===") || b.op().equals("!=="))) {
                        boolean literal = lit(b.left()) instanceof Boolean || lit(b.right()) instanceof Boolean;
                        if (literal) {
                            tests = List.of(b.left(), b.right());
                        } else if (carries(level(b.left())) || carries(level(b.right()))) {
                            out.add(b.left());
                            out.add(b.right());
                        }
                    } else if (v instanceof MethodCall mc) {
                        for (int i : prog.tied(mc.method(), levelsIn(mc.args(), taint))) {
                            if (mc.args() != null && i < mc.args().size()) out.add(mc.args().get(i));
                        }
                    } else if (v instanceof Call c && "bool".equals(c.func())) {
                        if (!c.args().isEmpty() && carries(level(c.args().get(0)))) out.add(c.args().get(0));
                    } else if (v instanceof UpdateProp up) {
                        if (prog.tiedProps.contains(up.name())) out.add(up.value());
                    } else if (v instanceof If iff) {
                        tests = List.of(iff.cond());
                    } else if (v instanceof UnaryOp u && u.op().equals("!")) {
                        tests = List.of(u.operand());
                    }
                    // A number used as a boolean (hand-written IR only) is a compare with zero.
                    for (String n : tests) if (isNumber(n, new HashSet<>()) && carries(level(n))) out.add(n);
                }
            }
            return out;
        }

        /** May this value be a number (or byte string), not a boolean? */
        private boolean isNumber(String name, Set<String> seen) {
            if (name == null || !seen.add(name)) return false;
            for (AnfValue v : defs.getOrDefault(name, List.of())) {
                String r = refOf(v);
                boolean number = r != null ? isNumber(r, seen)
                    : v instanceof BinOp b ? PROPAGATE.contains(b.op())
                    : v instanceof UnaryOp u ? PROPAGATE_UNARY.contains(u.op())
                    : v instanceof Call c ? !returnsBoolean(c.func())
                    : v instanceof MethodCall mc ? prog.returnsNumber(mc.method())
                    : v instanceof If iff ? isNumber(lastName(iff.thenBranch()), seen) || isNumber(lastName(iff.elseBranch()), seen)
                    : v instanceof LoadParam lp && numberParams.contains(lp.name());
                if (number) return true;
            }
            return false;
        }

        /** F-0459: as SourceGates.reach, over temps; returns the parameters. */
        private Set<String> reach(List<String> roots) {
            Set<String> seen = new HashSet<>();
            Set<String> out = new HashSet<>();
            ArrayDeque<String> work = new ArrayDeque<>(roots);
            while (!work.isEmpty()) {
                String n = work.pop();
                if (!seen.add(n)) continue;
                for (AnfValue v : defs.getOrDefault(n, List.of())) {
                    String r = refOf(v);
                    if (r != null) {
                        work.push(r);
                    } else if (v instanceof LoadParam lp) {
                        if (paramNames.contains(lp.name())) out.add(lp.name());
                        work.push(lp.name());
                    } else if (v instanceof LoadProp lp) {
                        prog.tiedProps.add(lp.name());
                    } else if (v instanceof BinOp b) {
                        work.push(b.left());
                        work.push(b.right());
                    } else if (v instanceof UnaryOp u) {
                        work.push(u.operand());
                    } else if (v instanceof Call c) {
                        // The read itself is no name.
                        if (!"extractLocktime".equals(c.func())) work.addAll(c.args());
                    } else if (v instanceof MethodCall mc) {
                        prog.reachReturn(mc.method());
                        if (mc.args() != null) work.addAll(mc.args());
                    } else if (v instanceof ArrayLiteral al) {
                        work.addAll(al.elements());
                    } else if (v instanceof If iff) {
                        work.push(iff.cond());
                        if (lastName(iff.thenBranch()) != null) work.push(lastName(iff.thenBranch()));
                        if (lastName(iff.elseBranch()) != null) work.push(lastName(iff.elseBranch()));
                    }
                }
            }
            return out;
        }

        /** F-0459: as SourceGates.armOf. */
        private Arm armOf(List<AnfBinding> arm, Boolean lit) {
            boolean active = false;
            boolean effect = false;
            ArrayDeque<List<AnfBinding>> work = new ArrayDeque<>();
            if (arm != null) work.add(arm);
            while (!work.isEmpty()) {
                for (AnfBinding b : work.poll()) {
                    AnfValue v = b.value();
                    if (single(b.name()) == null || paramNames.contains(b.name())) active = effect = true;
                    if (v instanceof LoadParam || v instanceof LoadProp || v instanceof LoadConst
                        || v instanceof ArrayLiteral) {
                        continue;
                    }
                    if (v instanceof UnaryOp u) {
                        active |= opMayFail(u.op(), null, prog.byteOps);
                    } else if (v instanceof BinOp op) {
                        active |= opMayFail(op.op(), directLit(op.right()), prog.byteOps);
                    } else if (v instanceof Call c) {
                        active |= prog.byteOps || !neverFails(c.func());
                    } else if (v instanceof If iff) {
                        if (iff.thenBranch() != null) work.add(iff.thenBranch());
                        if (iff.elseBranch() != null) work.add(iff.elseBranch());
                    } else if (v instanceof Assert || v instanceof CheckPreimage || v instanceof GetStateScript
                        || v instanceof DeserializeState) {
                        active = true;
                    } else {
                        active = effect = true;
                    }
                }
            }
            return new Arm(lit, active, effect);
        }

        /** The constant a temp is bound to itself (not through a local, as the source path reads a literal). */
        private Object directLit(String name) {
            AnfValue v = single(name);
            return v != null && refOf(v) == null ? lit(name) : null;
        }

        /**
         * F-0459: does storing {@code value} in property {@code prop} lose sight of
         * the locktime? An arm that stores the property's own value back stores
         * nothing: a store in one arm of a statement {@code if} is lowered to
         * {@code prop = if c then value else prop}.
         */
        private boolean storeEscapes(String prop, String value) {
            List<AnfValue> vs = defs.getOrDefault(value, List.of());
            if (!vs.isEmpty() && vs.stream().allMatch(v -> v instanceof LoadProp lp && lp.name().equals(prop))) return false;
            if (single(value) instanceof If iff && lastName(iff.thenBranch()) != null && lastName(iff.elseBranch()) != null) {
                Boolean[] arms = valueArms(iff);
                if (arms[0] == null && arms[1] == null) {
                    return storeEscapes(prop, lastName(iff.thenBranch())) || storeEscapes(prop, lastName(iff.elseBranch()));
                }
            }
            return escapes(level(value));
        }

        private static int[] levelsIn(List<String> names, Map<String, Integer> env) {
            int[] out = new int[names == null ? 0 : names.size()];
            for (int i = 0; i < out.length; i++) out[i] = env.getOrDefault(names.get(i), NONE);
            return out;
        }

        /**
         * The boolean literal each arm of a VALUE if is (&&, ||, a ternary with
         * a literal arm), or null. An arm that assigns a name the method binds
         * elsewhere (or a parameter) is a statement, not a value.
         */
        private Boolean[] valueArms(If v) {
            if (lastName(v.thenBranch()) == null || lastName(v.elseBranch()) == null) return new Boolean[2];
            return new Boolean[] {boolArm(v.thenBranch()), boolArm(v.elseBranch())};
        }

        private Boolean boolArm(List<AnfBinding> arm) {
            AnfBinding b = arm.get(0);
            return arm.size() == 1 && b.value() instanceof LoadConst lc && lc.value() instanceof BoolConst bc
                && single(b.name()) != null && !paramNames.contains(b.name()) ? (Boolean) bc.value() : null;
        }

        private static String lastName(List<AnfBinding> arm) {
            return arm == null || arm.isEmpty() ? null : arm.get(arm.size() - 1).name();
        }

        private int level(String name) {
            return taint.getOrDefault(name, NONE);
        }

        private AnfValue single(String name) {
            List<AnfValue> vs = defs.get(name);
            return vs != null && vs.size() == 1 ? vs.get(0) : null;
        }

        /** The bigint or boolean a name resolves to through {@code @ref:} aliases, or null. */
        private Object lit(String start) {
            Set<String> seen = new HashSet<>();
            for (String name = start; name != null && seen.add(name); ) {
                AnfValue v = single(name);
                if (!(v instanceof LoadConst lc)) return null;
                if (lc.value() instanceof BigIntConst bi) return bi.value();
                if (lc.value() instanceof BoolConst bc) return bc.value();
                name = refOf(v);
            }
            return null;
        }

        private BigInteger literal(String start) {
            return lit(start) instanceof BigInteger bi ? bi : null;
        }

        private Cls compare(AnfValue v) {
            if (!(v instanceof BinOp b)) return Cls.NONE;
            return classifyCompare(b.op(), level(b.left()), literal(b.left()), level(b.right()), literal(b.right()));
        }

        /** Does {@code assert(name)} imply a pin? Explicit work list with a seen set. */
        private boolean assertedPin(String start) {
            Set<String> seen = new HashSet<>();
            ArrayDeque<String> work = new ArrayDeque<>();
            work.push(start);
            while (!work.isEmpty()) {
                String name = work.pop();
                if (name == null || !seen.add(name)) continue;
                AnfValue v = single(name);
                if (v == null) continue;
                if (compare(v) == Cls.PIN || selfPinCompares.contains(v)) return true;
                String r = refOf(v);
                if (r != null) {
                    work.push(r);
                    continue;
                }
                // `a && b` lowers to `if a then [..., b] else [false]`.
                if (v instanceof If iff && isConstFalseArm(iff.elseBranch())
                        && iff.thenBranch() != null && !iff.thenBranch().isEmpty()) {
                    work.push(iff.cond());
                    work.push(lastName(iff.thenBranch()));
                }
            }
            return false;
        }

        long run(List<AnfBinding> bs, long states) {
            long s = states;
            if (bs == null) return s;
            for (AnfBinding b : bs) {
                AnfValue v = b.value();
                if (v instanceof BinOp op) {
                    if (compare(v) == Cls.GATE) s = orAll(s, G);
                    if (opFails(op.op(), level(op.left()), level(op.right()))) s = orAll(s, G2);
                } else if (v instanceof UnaryOp u) {
                    if (opFails(u.op(), level(u.operand()), NONE)) s = orAll(s, G2);
                } else if (v instanceof Call c) {
                    int[] levels = levelsIn(c.args(), taint);
                    if ("exit".equals(c.func()) && levels.length > 0) s = assertStates(s, levels[0], lit(c.args().get(0)));
                    else if (callConsumes(c.func(), levels)) s = orAll(s, G2);
                } else if (v instanceof UpdateProp up) {
                    if (storeEscapes(up.name(), up.value())) s = orAll(s, G2);
                } else if (v instanceof AddOutput ao) {
                    if (escapes(level(ao.satoshis()))) s = orAll(s, G2);
                    for (int lv : levelsIn(ao.stateValues(), taint)) if (escapes(lv)) s = orAll(s, G2);
                } else if (v instanceof AddRawOutput ro) {
                    if (escapes(level(ro.satoshis())) || escapes(level(ro.scriptBytes()))) s = orAll(s, G2);
                } else if (v instanceof AddDataOutput od) {
                    if (escapes(level(od.satoshis())) || escapes(level(od.scriptBytes()))) s = orAll(s, G2);
                } else if (v instanceof Assert a) {
                    s = assertStates(s, level(a.value()), lit(a.value()));
                    if (assertedPin(a.value())) s = orAll(s, P);
                } else if (v instanceof MethodCall mc) {
                    AnfMethod t = prog.privates.get(mc.method());
                    if (t != null) {
                        s = compose(s, prog.exits(t, levelsIn(mc.args(), taint)));
                    }
                } else if (v instanceof If iff) {
                    Boolean[] arms = valueArms(iff);
                    s = branchStates(s, level(iff.cond()), must.contains(iff),
                        armOf(iff.thenBranch(), arms[0]), armOf(iff.elseBranch(), arms[1]),
                        x -> run(iff.thenBranch(), x), x -> run(iff.elseBranch(), x));
                } else if (v instanceof Loop lp) {
                    s |= run(lp.body(), s);
                }
            }
            return s;
        }
    }

    private static boolean isConstFalseArm(List<AnfBinding> arm) {
        if (arm == null || arm.size() != 1) return false;
        return arm.get(0).value() instanceof LoadConst lc && lc.value() instanceof BoolConst bc && !bc.value();
    }
}
