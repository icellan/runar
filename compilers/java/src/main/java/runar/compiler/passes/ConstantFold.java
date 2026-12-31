package runar.compiler.passes;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import runar.compiler.ir.UnknownAnfKindError;
import runar.compiler.ir.anf.AddDataOutput;
import runar.compiler.ir.anf.AddOutput;
import runar.compiler.ir.anf.AddRawOutput;
import runar.compiler.ir.anf.AnfBinding;
import runar.compiler.ir.anf.AnfMethod;
import runar.compiler.ir.anf.AnfProgram;
import runar.compiler.ir.anf.AnfValue;
import runar.compiler.ir.anf.ArrayLiteral;
import runar.compiler.ir.anf.Assert;
import runar.compiler.ir.anf.BigIntConst;
import runar.compiler.ir.anf.BinOp;
import runar.compiler.ir.anf.BoolConst;
import runar.compiler.ir.anf.BytesConst;
import runar.compiler.ir.anf.Call;
import runar.compiler.ir.anf.CheckPreimage;
import runar.compiler.ir.anf.ConstValue;
import runar.compiler.ir.anf.DeserializeState;
import runar.compiler.ir.anf.GetStateScript;
import runar.compiler.ir.anf.If;
import runar.compiler.ir.anf.LoadConst;
import runar.compiler.ir.anf.LoadParam;
import runar.compiler.ir.anf.LoadProp;
import runar.compiler.ir.anf.Loop;
import runar.compiler.ir.anf.MethodCall;
import runar.compiler.ir.anf.RawScript;
import runar.compiler.ir.anf.UnaryOp;
import runar.compiler.ir.anf.UpdateProp;

/**
 * Constant folding pass for ANF IR (Pass 4.25).
 *
 * <p>Evaluates compile-time-known arithmetic, bitwise, comparison, and
 * boolean expressions and replaces the binding RHS with a {@code load_const}
 * literal.  Constants are propagated through the binding chain so downstream
 * operations can be folded too.
 *
 * <p>Direct port of {@code compilers/python/runar_compiler/frontend/constant_fold.py}
 * and {@code compilers/go/frontend/constant_fold.go}; consult those for the
 * authoritative semantics.  Side-effecting bindings (assert, update_prop,
 * check_preimage, deserialize_state, add_output, add_raw_output,
 * add_data_output, method_call, get_state_script) are passed through
 * untouched.  Only pure math builtins are folded across calls; cryptographic
 * builtins (hash160, checkSig, sha256*, ec*, slhDsa*, wots*, ...) are left
 * alone because their inputs may not be compile-time-known and folding would
 * be unsafe.
 *
 * <p>Gated by the CLI flag {@code --disable-constant-folding}; when set, the
 * pass is skipped entirely (matches the conformance-runner contract).
 */
public final class ConstantFold {

    private ConstantFold() {}

    /** Apply constant folding to an ANF program. Returns a new program; input is not mutated. */
    public static AnfProgram run(AnfProgram program) {
        List<AnfMethod> folded = new ArrayList<>(program.methods().size());
        // F-0253: a fold drops reads of its operands, which moves the slots that
        // a positional asm() span pops. Those methods are not folded.
        java.util.Set<String> positional = Dce.positionalMethods(program);
        for (AnfMethod m : program.methods()) {
            folded.add(positional.contains(m.name()) ? m : foldMethod(m));
        }
        return program.withMethods(folded);
    }

    /**
     * {@link #run} followed by removal of the operand bindings the fold
     * orphaned (N-138).
     *
     * <p>{@code run} rewrites {@code t1 = -t0} to the constant {@code t1 = -1}
     * but leaves {@code t0 = 1} in place, and stack lowering then pushes it and
     * drops it again ({@code 51 4f 7b 7c a0 77} for {@code a > -1n}). Only
     * names that some binding referenced BEFORE folding are removal
     * candidates, so a binding that was already dead is left exactly as it
     * was. {@code run} itself stays a pure rewrite.
     */
    public static AnfProgram runAndPrune(AnfProgram program) {
        AnfProgram folded = run(program);
        List<AnfMethod> pruned = new ArrayList<>(folded.methods().size());
        java.util.Set<String> positional = Dce.positionalMethods(program);
        for (int i = 0; i < folded.methods().size(); i++) {
            if (positional.contains(folded.methods().get(i).name())) { // F-0253
                pruned.add(folded.methods().get(i));
                continue;
            }
            java.util.Set<String> candidates = new java.util.HashSet<>();
            for (AnfBinding b : program.methods().get(i).body()) {
                Dce.collectRefs(b.value(), candidates);
            }
            AnfMethod m = folded.methods().get(i);
            pruned.add(m.withBody(Dce.eliminateDeadAmong(m, candidates)));
        }
        return folded.withMethods(pruned);
    }

    private static AnfMethod foldMethod(AnfMethod method) {
        Map<String, ConstSlot> env = new HashMap<>();
        List<AnfBinding> body = foldBindings(method.body(), env);
        return method.withBody(body);
    }

    // ---------------------------------------------------------------
    // Constant environment
    // ---------------------------------------------------------------

    /** Tagged-union view of a folded constant; mirrors Python's ConstValue tuple. */
    private record ConstSlot(Kind kind, BigInteger bigInt, boolean boolVal, String strVal) {
        enum Kind { INT, BOOL, STR }

        static ConstSlot ofInt(BigInteger v) { return new ConstSlot(Kind.INT, v, false, null); }
        static ConstSlot ofBool(boolean v) { return new ConstSlot(Kind.BOOL, null, v, null); }
        static ConstSlot ofStr(String v) { return new ConstSlot(Kind.STR, null, false, v); }
    }

    // ---------------------------------------------------------------
    // Binding-level folding
    // ---------------------------------------------------------------

    private static List<AnfBinding> foldBindings(List<AnfBinding> bindings, Map<String, ConstSlot> env) {
        List<AnfBinding> out = new ArrayList<>(bindings.size());
        for (AnfBinding b : bindings) {
            out.add(foldBinding(b, env));
        }
        return out;
    }

    /** Drop from {@code env} every name bound in {@code bindings}, including inside nested if arms and loop bodies. */
    private static void removeBoundNames(Map<String, ConstSlot> env, List<AnfBinding> bindings) {
        for (AnfBinding b : bindings) {
            env.remove(b.name());
            if (b.value() instanceof If ifv) {
                removeBoundNames(env, orEmpty(ifv.thenBranch()));
                removeBoundNames(env, orEmpty(ifv.elseBranch()));
            } else if (b.value() instanceof Loop lp) {
                removeBoundNames(env, orEmpty(lp.body()));
            }
        }
    }

    private static AnfBinding foldBinding(AnfBinding binding, Map<String, ConstSlot> env) {
        AnfValue folded = foldValue(binding.value(), env);
        ConstSlot slot = anfValueToConst(folded);
        // A name may be bound more than once (reassignment, or a user local that
        // shares a compiler temp's name). The env must track the LATEST binding:
        // a rebinding to a non-constant drops the old constant, or later uses
        // would fold with a value the name no longer holds.
        //
        // N-397: an `@ref:<t>` alias (what `const x = 7n` lowers to) is not
        // itself a constant, but when its target currently holds one the alias
        // holds the same value, so later uses of the alias fold too. The
        // binding stays an alias; the prune removes it if the fold orphaned it.
        if (slot == null && folded instanceof LoadConst lc && lc.value() instanceof BytesConst bs
            && bs.hex() != null && bs.hex().startsWith("@ref:")) {
            slot = env.get(bs.hex().substring(5));
        }
        if (slot != null) {
            env.put(binding.name(), slot);
        } else {
            env.remove(binding.name());
        }
        return new AnfBinding(binding.name(), folded, binding.sourceLoc());
    }

    // ---------------------------------------------------------------
    // Value folding
    // ---------------------------------------------------------------

    private static AnfValue foldValue(AnfValue value, Map<String, ConstSlot> env) {
        // Pass-through for constants and loads
        if (value instanceof LoadConst || value instanceof LoadParam || value instanceof LoadProp) {
            return value;
        }

        if (value instanceof BinOp bin) {
            ConstSlot left = env.get(bin.left());
            ConstSlot right = env.get(bin.right());
            if (left != null && right != null) {
                ConstSlot result = evalBinOp(bin.op(), left, right);
                if (result != null) {
                    return constToAnfValue(result);
                }
            }
            return value;
        }

        if (value instanceof UnaryOp un) {
            ConstSlot operand = env.get(un.operand());
            if (operand != null) {
                ConstSlot result = evalUnaryOp(un.op(), operand);
                if (result != null) {
                    return constToAnfValue(result);
                }
            }
            return value;
        }

        if (value instanceof Call call) {
            // Only fold when every arg is a known constant.
            List<String> args = call.args();
            if (args != null) {
                List<ConstSlot> constArgs = new ArrayList<>(args.size());
                boolean allConst = true;
                for (String a : args) {
                    ConstSlot s = env.get(a);
                    if (s == null) {
                        allConst = false;
                        break;
                    }
                    constArgs.add(s);
                }
                if (allConst) {
                    ConstSlot folded = evalBuiltinCall(call.func(), constArgs);
                    if (folded != null) {
                        return constToAnfValue(folded);
                    }
                }
            }
            return value;
        }

        if (value instanceof If ifv) {
            // Fold both arms independently, ALWAYS — including when the condition is a
            // compile-time constant.
            //
            // This pass used to "optimise" a statically-known condition by blanking the
            // untaken arm (List.of()) while LEAVING the `if` node itself in place, and by
            // propagating the taken arm's constants into the enclosing env. Both halves
            // were unsound:
            //
            //   * An arm is not a free-floating binding list — it carries a STACK-SHAPE
            //     CONTRACT that ANF lowering establishes and stack lowering depends on.
            //     For two or more branch-merged locals both arms end with the identical
            //     __merge$<i> result block, which is how lowerIf learns K and adopts the
            //     K results by name. Blanking one arm makes the merged-result count 0,
            //     the N>=2 name-matched reconcile cannot fire, and ONE stack slot is
            //     registered for K physical results — every post-branch operand then
            //     resolves one or more slots off. At K=2 that miscompiled SILENTLY: the
            //     deployed script accepted spends the source rejects and rejected spends
            //     the source accepts. At K=1 it surfaced as "value not found on stack", a
            //     compile-time rejection of source that compiles with folding disabled.
            //   * Propagating the taken arm's constants outward is only sound if the
            //     other arm is really gone. The `if` node survives this pass, so both
            //     arms are still emitted and either can run.
            //
            // Correct dead-arm elimination would have to delete the `if` and splice the
            // live arm into the parent, re-establishing the parent's shape. That is a
            // lowering-level rewrite, not a fold, so it does not live here. The bytes
            // given up are the statically-dead arm's ops, which never execute.
            Map<String, ConstSlot> thenEnv = new HashMap<>(env);
            Map<String, ConstSlot> elseEnv = new HashMap<>(env);
            List<AnfBinding> foldedThen = foldBindings(orEmpty(ifv.thenBranch()), thenEnv);
            List<AnfBinding> foldedElse = foldBindings(orEmpty(ifv.elseBranch()), elseEnv);
            // N-064: a name either arm rebinds may hold the arm's value after the
            // if (that is how a branch reassigns a local), so the enclosing env's
            // constant for it is stale past this point.
            removeBoundNames(env, orEmpty(ifv.thenBranch()));
            removeBoundNames(env, orEmpty(ifv.elseBranch()));
            // The declared result list survives folding untouched: folding an
            // arm's bindings cannot change WHICH slots the arm leaves, and
            // dropping the list would silently return the `if` to the
            // single-result reconcile it was migrated off.
            return new If(ifv.cond(), foldedThen, foldedElse, ifv.results());
        }

        if (value instanceof Loop lp) {
            // N-064: the body runs once per iteration, so a name it rebinds holds
            // the entry constant only in iteration 0 — it is not a constant inside
            // the body, nor after the loop.
            Map<String, ConstSlot> bodyEnv = new HashMap<>(env);
            removeBoundNames(bodyEnv, orEmpty(lp.body()));
            // F-0092: the iteration variable shadows any outer binding of the
            // same name inside the body (stack lowering resolves a body read of
            // it to the per-iteration slot), so an outer constant must not fold it.
            bodyEnv.remove(lp.iterVar());
            List<AnfBinding> foldedBody = foldBindings(orEmpty(lp.body()), bodyEnv);
            removeBoundNames(env, orEmpty(lp.body()));
            return new Loop(lp.count(), foldedBody, lp.iterVar(), lp.start(), lp.step());
        }

        // Side-effecting / opaque values pass through unchanged. This matches
        // the Python `_has_side_effect` set: assert, update_prop, check_preimage,
        // deserialize_state, add_output, add_raw_output, add_data_output,
        // method_call, get_state_script, array_literal, raw_script.
        if (value instanceof Assert
            || value instanceof UpdateProp
            || value instanceof CheckPreimage
            || value instanceof DeserializeState
            || value instanceof AddOutput
            || value instanceof AddRawOutput
            || value instanceof AddDataOutput
            || value instanceof MethodCall
            || value instanceof GetStateScript
            || value instanceof ArrayLiteral
            || value instanceof RawScript) {
            return value;
        }

        // Exhaustiveness guard. Falling off the end would return undefined-like
        // behavior (silent pass-through of an unknown kind) and corrupt every
        // downstream pass; throw so the regression is caught at the first
        // binding instead.
        throw new UnknownAnfKindError(value.kind(), "constant-fold.foldValue");
    }

    private static <T> List<T> orEmpty(List<T> list) {
        return list == null ? List.of() : list;
    }

    // ---------------------------------------------------------------
    // ANF Value <-> ConstSlot conversion
    // ---------------------------------------------------------------

    private static ConstSlot anfValueToConst(AnfValue v) {
        if (!(v instanceof LoadConst lc)) return null;
        ConstValue cv = lc.value();
        if (cv instanceof BigIntConst bi) {
            return ConstSlot.ofInt(bi.value());
        }
        if (cv instanceof BoolConst bo) {
            return ConstSlot.ofBool(bo.value());
        }
        if (cv instanceof BytesConst bs) {
            String hex = bs.hex();
            // @ref: aliases are binding references (used by EC optimizer), not real constants.
            if (hex != null && hex.startsWith("@ref:")) return null;
            return ConstSlot.ofStr(hex);
        }
        return null;
    }

    private static AnfValue constToAnfValue(ConstSlot slot) {
        return switch (slot.kind()) {
            case INT -> new LoadConst(new BigIntConst(slot.bigInt()));
            case BOOL -> new LoadConst(new BoolConst(slot.boolVal()));
            case STR -> new LoadConst(new BytesConst(slot.strVal()));
        };
    }

    // ---------------------------------------------------------------
    // Binary operation evaluation
    // ---------------------------------------------------------------

    private static ConstSlot evalBinOp(String op, ConstSlot left, ConstSlot right) {
        // Arithmetic / bitwise / comparison on bigints
        if (left.kind() == ConstSlot.Kind.INT && right.kind() == ConstSlot.Kind.INT) {
            BigInteger a = left.bigInt();
            BigInteger b = right.bigInt();
            switch (op) {
                case "+": return ConstSlot.ofInt(a.add(b));
                case "-": return ConstSlot.ofInt(a.subtract(b));
                case "*": return ConstSlot.ofInt(a.multiply(b));
                case "/": {
                    if (b.signum() == 0) return null;
                    // Truncated toward zero (matches BigInteger.divide / JS BigInt).
                    return ConstSlot.ofInt(a.divide(b));
                }
                case "%": {
                    if (b.signum() == 0) return null;
                    // Sign follows dividend (matches BigInteger.remainder / JS BigInt).
                    return ConstSlot.ofInt(a.remainder(b));
                }
                case "===": return ConstSlot.ofBool(a.equals(b));
                case "!==": return ConstSlot.ofBool(!a.equals(b));
                case "<":  return ConstSlot.ofBool(a.compareTo(b) <  0);
                case ">":  return ConstSlot.ofBool(a.compareTo(b) >  0);
                case "<=": return ConstSlot.ofBool(a.compareTo(b) <= 0);
                case ">=": return ConstSlot.ofBool(a.compareTo(b) >= 0);
                // OP_AND/OP_OR/OP_XOR/OP_LSHIFT/OP_RSHIFT operate on the
                // operands' raw script-number BYTES, not their numeric value —
                // native BigInteger folding produces results that differ from
                // the deployed script (e.g. 255 << 1 is 254 on-chain, not 510;
                // 255 & 1 aborts). Never fold them; emit the opcode so runtime
                // byte-array semantics govern. Matches TS constant-fold.ts +
                // the AnfInterpreter scriptNumber* helpers.
                case "&":
                case "|":
                case "^":
                case "<<":
                case ">>":
                    return null;
                default: return null;
            }
        }

        // Boolean operations
        if (left.kind() == ConstSlot.Kind.BOOL && right.kind() == ConstSlot.Kind.BOOL) {
            switch (op) {
                case "&&":  return ConstSlot.ofBool(left.boolVal() && right.boolVal());
                case "||":  return ConstSlot.ofBool(left.boolVal() || right.boolVal());
                case "===": return ConstSlot.ofBool(left.boolVal() == right.boolVal());
                case "!==": return ConstSlot.ofBool(left.boolVal() != right.boolVal());
                default: return null;
            }
        }

        // String (ByteString) operations
        if (left.kind() == ConstSlot.Kind.STR && right.kind() == ConstSlot.Kind.STR) {
            switch (op) {
                case "+":
                    if (!isValidHex(left.strVal()) || !isValidHex(right.strVal())) return null;
                    return ConstSlot.ofStr(left.strVal() + right.strVal());
                // F-160: OP_EQUAL compares the DECODED bytes and hex decoding
                // ignores case, so 'aa' === 'AA' is true on-chain.
                case "===": return ConstSlot.ofBool(hexEqual(left.strVal(), right.strVal()));
                case "!==": return ConstSlot.ofBool(!hexEqual(left.strVal(), right.strVal()));
                default: return null;
            }
        }

        // Cross-type equality
        if ("===".equals(op)) return ConstSlot.ofBool(false);
        if ("!==".equals(op)) return ConstSlot.ofBool(true);
        return null;
    }

    /** Compares two ByteString literals as bytes: case-insensitively when both
     *  are hex, by exact text otherwise. */
    private static boolean hexEqual(String a, String b) {
        if (isValidHex(a) && isValidHex(b)) return a.equalsIgnoreCase(b);
        return a.equals(b);
    }

    private static boolean isValidHex(String s) {
        if (s == null) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
                return false;
            }
        }
        return true;
    }

    // ---------------------------------------------------------------
    // Unary operation evaluation
    // ---------------------------------------------------------------

    private static ConstSlot evalUnaryOp(String op, ConstSlot operand) {
        if (operand.kind() == ConstSlot.Kind.BOOL) {
            if ("!".equals(op)) return ConstSlot.ofBool(!operand.boolVal());
            return null;
        }
        if (operand.kind() == ConstSlot.Kind.INT) {
            BigInteger n = operand.bigInt();
            switch (op) {
                case "-": return ConstSlot.ofInt(n.negate());
                // OP_INVERT flips the operand's script-number BYTES, not native
                // BigInteger.not() (~5 is -122 on-chain, not -6). Never fold;
                // emit the opcode so runtime byte-array semantics govern.
                case "~": return null;
                case "!": return ConstSlot.ofBool(n.signum() == 0);
                default: return null;
            }
        }
        return null;
    }

    // ---------------------------------------------------------------
    // Builtin call evaluation (pure math functions only)
    // ---------------------------------------------------------------

    private static final BigInteger TEN_THOUSAND = BigInteger.valueOf(10_000);
    /**
     * Upper end of the domain {@code pow} is exact on, shared with the emitted
     * script ({@code StackLower#lowerPow} unrolls exactly this many conditional
     * multiplies and enforces the bound with
     * {@code OP_DUP <0> <33> OP_WITHIN OP_VERIFY}) and with the reference
     * interpreter.
     */
    private static final BigInteger POW_FOLD_EXPONENT_LIMIT =
            BigInteger.valueOf(StackLower.POW_EXPONENT_LIMIT);

    /**
     * Unroll count of the emitted {@code gcd} loop ({@link StackLower}). Past
     * it the script aborts (F-0049), so the folder declines there (N-029). {@code log2} is exact for every n > 0
     * since N-103.
     */
    private static final int GCD_FOLD_ITERATIONS = 256;

    private static ConstSlot evalBuiltinCall(String funcName, List<ConstSlot> args) {
        // All math builtins require integer args.
        List<BigInteger> ints = new ArrayList<>(args.size());
        for (ConstSlot a : args) {
            if (a.kind() != ConstSlot.Kind.INT) return null;
            ints.add(a.bigInt());
        }

        switch (funcName) {
            case "abs": {
                if (ints.size() != 1) return null;
                return ConstSlot.ofInt(ints.get(0).abs());
            }
            case "min": {
                if (ints.size() != 2) return null;
                return ConstSlot.ofInt(ints.get(0).min(ints.get(1)));
            }
            case "max": {
                if (ints.size() != 2) return null;
                return ConstSlot.ofInt(ints.get(0).max(ints.get(1)));
            }
            case "safediv": {
                if (ints.size() != 2 || ints.get(1).signum() == 0) return null;
                return ConstSlot.ofInt(ints.get(0).divide(ints.get(1)));
            }
            case "safemod": {
                if (ints.size() != 2 || ints.get(1).signum() == 0) return null;
                return ConstSlot.ofInt(ints.get(0).remainder(ints.get(1)));
            }
            case "clamp": {
                if (ints.size() != 3) return null;
                // The script is `<val> <lo> OP_MAX <hi> OP_MIN`: min(max(val, lo), hi).
                // That differs from `val < lo ? lo : ...` once lo > hi (N-029).
                BigInteger val = ints.get(0), lo = ints.get(1), hi = ints.get(2);
                return ConstSlot.ofInt(val.max(lo).min(hi));
            }
            case "sign": {
                if (ints.size() != 1) return null;
                return ConstSlot.ofInt(BigInteger.valueOf(ints.get(0).signum()));
            }
            case "pow": {
                if (ints.size() != 2) return null;
                BigInteger base = ints.get(0);
                BigInteger exp = ints.get(1);
                // Decline outside the domain the emitted script GUARANTEES
                // and ENFORCES (StackLower#lowerPow: 0 <= exp <= 32, the number
                // of unrolled conditional multiplies). The old bound was 256,
                // which folded exponents the script CLAMPED to 32 — so for
                // 33 <= exp <= 256 the fold-ON and fold-OFF scripts accepted
                // mutually exclusive inputs (R-169, the pow half).
                if (exp.signum() < 0) return null;
                if (exp.compareTo(POW_FOLD_EXPONENT_LIMIT) > 0) return null;
                BigInteger result = BigInteger.ONE;
                int e = exp.intValue();
                for (int i = 0; i < e; i++) {
                    result = result.multiply(base);
                }
                return ConstSlot.ofInt(result);
            }
            case "mulDiv": {
                if (ints.size() != 3 || ints.get(2).signum() == 0) return null;
                BigInteger tmp = ints.get(0).multiply(ints.get(1));
                return ConstSlot.ofInt(tmp.divide(ints.get(2)));
            }
            case "percentOf": {
                if (ints.size() != 2) return null;
                BigInteger tmp = ints.get(0).multiply(ints.get(1));
                return ConstSlot.ofInt(tmp.divide(TEN_THOUSAND));
            }
            case "sqrt": {
                if (ints.size() != 1) return null;
                BigInteger n = ints.get(0);
                if (n.signum() < 0) return null;
                // Decline outside the domain the emitted script GUARANTEES and
                // ENFORCES (StackLower#lowerSqrt): n >= 0 and n encodable in
                // <= 62 script bytes, i.e. n < 2^495. Outside it the compiled
                // script aborts, so folding to a value here would make sqrt(k)
                // mean one thing folded and another executed — R-169 at the
                // other end of the domain.
                if (n.bitLength() > 495) return null;
                if (n.signum() == 0) return ConstSlot.ofInt(BigInteger.ZERO);
                return ConstSlot.ofInt(n.sqrt());
            }
            case "gcd": {
                if (ints.size() != 2) return null;
                // The script runs at most GCD_FOLD_ITERATIONS Euclid steps; if
                // that is not enough it aborts (F-0049). Decline, so the abort
                // survives (N-029).
                BigInteger a = ints.get(0).abs(), b = ints.get(1).abs();
                for (int i = 0; i < GCD_FOLD_ITERATIONS && b.signum() != 0; i++) {
                    BigInteger t = b;
                    b = a.remainder(b);
                    a = t;
                }
                if (b.signum() != 0) return null;
                return ConstSlot.ofInt(a);
            }
            case "divmod": {
                if (ints.size() != 2 || ints.get(1).signum() == 0) return null;
                return ConstSlot.ofInt(ints.get(0).divide(ints.get(1)));
            }
            case "log2": {
                if (ints.size() != 1) return null;
                BigInteger n = ints.get(0);
                // The script aborts for n <= 0 (N-103): decline, so the abort survives.
                if (n.signum() <= 0) return null;
                return ConstSlot.ofInt(BigInteger.valueOf(n.bitLength() - 1));
            }
            case "bool": {
                if (ints.size() != 1) return null;
                return ConstSlot.ofBool(ints.get(0).signum() != 0);
            }
            default: return null;
        }
    }
}
