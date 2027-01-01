package runar.compiler.passes;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import runar.compiler.ir.anf.AddDataOutput;
import runar.compiler.ir.anf.AddOutput;
import runar.compiler.ir.anf.AddRawOutput;
import runar.compiler.ir.anf.AnfBinding;
import runar.compiler.ir.anf.AnfMethod;
import runar.compiler.ir.anf.AnfParam;
import runar.compiler.ir.anf.AnfProgram;
import runar.compiler.ir.anf.AnfProperty;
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
import runar.compiler.ir.UnknownAnfKindError;
import runar.compiler.ir.stack.DropOp;
import runar.compiler.ir.stack.DupOp;
import runar.compiler.ir.stack.IfOp;
import runar.compiler.ir.stack.NipOp;
import runar.compiler.ir.stack.OpcodeOp;
import runar.compiler.ir.stack.OverOp;
import runar.compiler.ir.stack.PickOp;
import runar.compiler.ir.stack.PlaceholderOp;
import runar.compiler.ir.stack.PushCodeSepIndexOp;
import runar.compiler.ir.stack.PushOp;
import runar.compiler.ir.stack.PushValue;
import runar.compiler.ir.stack.RawBytesOp;
import runar.compiler.ir.stack.RollOp;
import runar.compiler.ir.stack.RotOp;
import runar.compiler.ir.stack.StackMethod;
import runar.compiler.ir.stack.StackOp;
import runar.compiler.ir.stack.StackProgram;
import runar.compiler.ir.stack.VerifyCodePartLenOp;
import runar.compiler.ir.stack.SwapOp;

/**
 * ANF → Stack IR lowering (Pass 5).
 *
 * <p>Port of {@code compilers/python/runar_compiler/codegen/stack.py} and
 * {@code packages/runar-compiler/src/passes/05-stack-lower.ts}. Each ANF
 * method is flattened to a linear stream of {@link StackOp}s while tracking
 * a per-method {@code StackMap} of named temporaries on the stack.
 *
 * <p>The algorithm walks each binding, brings its operand temporaries to
 * top-of-stack via {@code DUP}/{@code SWAP}/{@code PICK}/{@code ROLL} (or
 * their canned equivalents for small depths), and emits the op(s) that
 * implement the binding's semantics.
 */
public final class StackLower {

    private StackLower() {}

    private static final int MAX_STACK_DEPTH = 800;

    /**
     * The largest exponent {@code pow(base, exp)} computes, and therefore the
     * largest one the emitted script ACCEPTS — {@code lowerPow} unrolls exactly
     * this many conditional multiplies and refuses anything outside
     * {@code 0 <= exp <= POW_EXPONENT_LIMIT}. The same number lives in
     * {@code ConstantFold} (which must decline to fold outside it); they have to
     * move together or {@code pow} means different things folded and executed
     * (R-169).
     */
    static final int POW_EXPONENT_LIMIT = 32;

    /**
     * OP_PUSH_TX on-chain signature derivation (BUG-100 fix).
     *
     * <p>The insecure legacy checkPreimage accepted a witness signature over the
     * real spending transaction and checked it against pubkey G, never reading
     * the pushed preimage — so the preimage was decoupled from the tx. This
     * derives the ECDSA signature FROM the preimage on-chain (s = (hash256(
     * Any-S: nonce k=1 so r = Gx, signing key d = 2^248 * Gx^-1 mod n so
     * r*d == 2^248, giving s = z + 2^248 mod n; branchless low-S, minimal DER),
     * so OP_CHECKSIG passes only when hash256(preimage) equals the real tx
     * sighash.
     *
     * <p>The construction compiles to a FIXED byte sequence identical across all
     * seven tiers; it is the canonical output of the TypeScript reference
     * (packages/runar-compiler/src/passes/oppushtx-codegen.ts). Emitted as a
     * single opaque raw_bytes op (peephole barrier). The cross-tier conformance
     * suite guards that this constant matches every other tier byte-for-byte.
     */
    private static final String CHECK_PREIMAGE_BINDING_HEX =
        "76aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f"
        + "517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e"
        + "7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e"
        + "7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffff"
        + "ffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f"
        + "82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f8292"
        + "7f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82"
        + "927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e"
        + "7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e230220"
        + "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e"
        + "01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c190560"
        + "8b9218ad";

    /**
     * The {@code @bindingVariant all} blob (376 bytes; ports #170): s = z + 1
     * with no mod-n and no low-S fixup, so it is only spendable when the
     * spending tx has nVersion > 1. Same C=1 key and tail as the default.
     */
    private static final String CHECK_PREIMAGE_BINDING_ALL_HEX =
        "76aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f"
        + "517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e"
        + "7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e"
        + "7c7e7c7e7c7e7c7e7c7e7c7e01007e8b82927f82927f82927f82927f82927f82927f82927f82"
        + "927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f"
        + "82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e"
        + "7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e"
        + "7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac"
        + "55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e21"
        + "038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad";

    /**
     * Issue #123: the check-preimage binding blob for a declared @sighash mode.
     * The default ALL|FORKID (null / 0x41) returns the pinned cross-tier
     * constant verbatim. A non-default mode swaps ONLY the appended sighash flag
     * byte — the unique {@code 01 41 7e} subsequence (OP_PUSHDATA(1) 0x41 OP_CAT)
     * that appends the flag to the derived DER signature — leaving every other
     * byte byte-identical to the default blob (matching the TypeScript reference
     * {@code checkPreimageBindingBytes(sighashFlag)}).
     */
    private static String checkPreimageBindingHex(Integer sighashFlag, String bindingVariant) {
        // Ports #170: only the exact value "all" selects the compact blob.
        String base = "all".equals(bindingVariant) ? CHECK_PREIMAGE_BINDING_ALL_HEX : CHECK_PREIMAGE_BINDING_HEX;
        if (sighashFlag == null || sighashFlag == SighashDirective.SIGHASH_DEFAULT) {
            return base;
        }
        int marker = base.indexOf("01417e");
        if (marker < 0) {
            // Defensive: the constant is pinned, so this cannot happen.
            throw new IllegalStateException("check-preimage binding: sighash flag byte not found");
        }
        String flagHex = String.format("%02x", sighashFlag & 0xff);
        return base.substring(0, marker + 2)
            + flagHex
            + base.substring(marker + 4);
    }

    // ------------------------------------------------------------------
    // State-field type classification (mirrors stack.py)
    // ------------------------------------------------------------------

    /**
     * Fixed byte width each numeric state type occupies in the state section.
     *
     * <p>Single source of truth for BOTH sides of the section: the READER
     * ({@link #isNumericStateType}) and the two state SERIALIZERS in
     * {@code lowerGetStateScript} / {@code lowerAddOutput}. Those serializers
     * used to carry their own literal {@code "bigint".equals(prop.type())} test
     * and drifted from this table when the reader alone was widened for
     * {@code RabinSig} / {@code RabinPubKey} — a writer that emits a value's
     * minimal script-number encoding into a section the reader splits at a
     * fixed width builds a continuation its own script cannot re-read.
     * {@code RabinSig} / {@code RabinPubKey} are bigint aliases.
     */
    private static final Map<String, Integer> NUMERIC_STATE_TYPE_WIDTHS = Map.of(
        "bigint", 8, "RabinSig", 8, "RabinPubKey", 8, "boolean", 1
    );
    private static final Set<String> VARIABLE_LENGTH_STATE_TYPES = Set.of(
        "ByteString", "Sig", "SigHashPreimage"
    );

    /** Fixed byte width of a numeric state type, or 0 if it is not numeric state. */
    private static int numericStateTypeWidth(String t) {
        return NUMERIC_STATE_TYPE_WIDTHS.getOrDefault(t, 0);
    }

    private static boolean isNumericStateType(String t) {
        return NUMERIC_STATE_TYPE_WIDTHS.containsKey(t);
    }

    private static boolean isVariableLengthStateType(String t) {
        return VARIABLE_LENGTH_STATE_TYPES.contains(t);
    }

    /**
     * N-045: declared byte width of a fixed-width byte type, or 0 for every
     * other type. MUST match the reader's size table in the deserializer and
     * the shared STATE_FIELD_WIDTHS table. Also the width table of the
     * #180 / #213 parameter entry gate.
     */
    private static int fixedWidthStateBytes(String t) {
        return switch (t) {
            case "PubKey" -> 33;
            case "Addr", "Ripemd160" -> 20;
            case "Sha256" -> 32;
            case "Point", "P256Point" -> 64;
            case "P384Point" -> 96;
            default -> 0;
        };
    }

    // -----------------------------------------------------------------
    // #180 / #213 / D13: which public-method parameters get a width gate
    // -----------------------------------------------------------------

    /**
     * Built-ins that consume a PubKey's bytes without copying them anywhere:
     * a signature check, or a fixed-width digest.
     */
    private static final Set<String> PUBKEY_VERIFY_FUNCS = Set.of("checkSig", "checkMultiSig", "hash160");

    /** Every binding reachable from {@code bs} in pre-order, nested if arms and loop bodies included. */
    private static List<AnfBinding> flattenBindings(List<AnfBinding> bs, List<AnfBinding> out) {
        for (AnfBinding b : bs) {
            out.add(b);
            AnfValue v = b.value();
            if (v instanceof If iff) {
                flattenBindings(iff.thenBranch(), out);
                if (iff.elseBranch() != null) flattenBindings(iff.elseBranch(), out);
            } else if (v instanceof Loop lp) {
                flattenBindings(lp.body(), out);
            }
        }
        return out;
    }

    /**
     * The temps a value reads DIRECTLY (nested arms are visited as their own
     * bindings by {@link #flattenBindings}). Every kind is listed: a new ANF
     * kind must be added here, in all seven tiers and in the Lean model
     * ({@code directRefs}). An unknown kind fails closed.
     */
    private static List<String> directRefs(AnfValue v) {
        if (v instanceof LoadConst lc) {
            if (lc.value() instanceof BytesConst bc && bc.hex() != null && bc.hex().startsWith("@ref:")) {
                return java.util.Arrays.asList(bc.hex().substring(5));
            }
            return List.of();
        }
        if (v instanceof BinOp b) return java.util.Arrays.asList(b.left(), b.right());
        if (v instanceof UnaryOp u) return java.util.Arrays.asList(u.operand());
        if (v instanceof Call c) return c.args();
        if (v instanceof MethodCall mc) {
            List<String> refs = new ArrayList<>();
            refs.add(mc.object());
            refs.addAll(mc.args());
            return refs;
        }
        if (v instanceof If iff) return java.util.Arrays.asList(iff.cond());
        if (v instanceof Assert a) return java.util.Arrays.asList(a.value());
        if (v instanceof UpdateProp up) return java.util.Arrays.asList(up.value());
        if (v instanceof CheckPreimage cp) return java.util.Arrays.asList(cp.preimage());
        if (v instanceof DeserializeState ds) return java.util.Arrays.asList(ds.preimage());
        if (v instanceof AddOutput ao) {
            List<String> refs = new ArrayList<>();
            refs.add(ao.satoshis());
            refs.addAll(ao.stateValues());
            refs.add(ao.preimage());
            return refs;
        }
        if (v instanceof AddRawOutput ar) return java.util.Arrays.asList(ar.satoshis(), ar.scriptBytes());
        if (v instanceof AddDataOutput ad) return java.util.Arrays.asList(ad.satoshis(), ad.scriptBytes());
        if (v instanceof ArrayLiteral al) return al.elements();
        if (v instanceof LoadParam || v instanceof LoadProp || v instanceof GetStateScript
            || v instanceof Loop || v instanceof RawScript) {
            return List.of();
        }
        throw new UnknownAnfKindError(v.kind(), "stack-lower.directRefs");
    }

    /**
     * The names of the bindings whose value flows OUT of a body without being
     * referenced: the last binding of the method body (a private helper's
     * return value) and of every nested {@code if} arm and loop body (an arm's
     * value, e.g. a ternary). Such a temp has no direct reference to inspect,
     * so it counts as an "other use" (fail closed).
     */
    private static Set<String> collectValueTails(List<AnfBinding> bs, Set<String> out) {
        if (!bs.isEmpty()) out.add(bs.get(bs.size() - 1).name());
        for (AnfBinding b : bs) {
            AnfValue v = b.value();
            if (v instanceof If iff) {
                collectValueTails(iff.thenBranch(), out);
                if (iff.elseBranch() != null) collectValueTails(iff.elseBranch(), out);
            } else if (v instanceof Loop lp) {
                collectValueTails(lp.body(), out);
            }
        }
        return out;
    }

    /**
     * D13: does the temp {@code name} (defined in a method whose flattened
     * body is {@code body}) only ever reach {@link #PUBKEY_VERIFY_FUNCS} —
     * directly, through an {@code @ref:} alias, an array literal, or a
     * private helper's parameter? Any other use (cat, comparison, output,
     * state write, another built-in, ...) answers false, and so does a temp
     * in {@code tails} (it leaves its body as an arm's or a helper's value;
     * see {@link #collectValueTails}). A name already on {@code onPath}
     * (branch merges re-bind locals by name) is a cycle and answers false,
     * as the Lean model's fuel-bounded walk does.
     */
    private static boolean onlyVerifiedTemp(
        String name, List<AnfBinding> body, Set<String> tails, Map<String, AnfMethod> privateMethods,
        Set<String> onPath
    ) {
        if (tails.contains(name)) return false;
        if (!onPath.add(name)) return false;
        try {
        for (AnfBinding b : body) {
            AnfValue v = b.value();
            if (!directRefs(v).contains(name)) continue;
            if (v instanceof Call c) {
                if (PUBKEY_VERIFY_FUNCS.contains(c.func())) continue;
                return false;
            }
            if (v instanceof LoadConst || v instanceof ArrayLiteral) {
                if (onlyVerifiedTemp(b.name(), body, tails, privateMethods, onPath)) continue;
                return false;
            }
            if (v instanceof MethodCall mc && !name.equals(mc.object())) {
                AnfMethod pm = privateMethods.get(mc.method());
                if (pm == null) return false;
                for (int i = 0; i < mc.args().size(); i++) {
                    if (!name.equals(mc.args().get(i))) continue;
                    if (i >= pm.params().size()
                        || !onlyVerifiedParam(pm.params().get(i).name(), pm, privateMethods)) {
                        return false;
                    }
                }
                continue;
            }
            return false;
        }
        return true;
        } finally {
            onPath.remove(name);
        }
    }

    /** Every {@code load_param pname} in {@code m}'s body satisfies {@link #onlyVerifiedTemp}. */
    private static boolean onlyVerifiedParam(
        String pname, AnfMethod m, Map<String, AnfMethod> privateMethods
    ) {
        List<AnfBinding> body = flattenBindings(m.body(), new ArrayList<>());
        Set<String> tails = collectValueTails(m.body(), new HashSet<>());
        for (AnfBinding b : body) {
            if (b.value() instanceof LoadParam lp && pname.equals(lp.name())
                && !onlyVerifiedTemp(b.name(), body, tails, privateMethods, new HashSet<>())) {
                return false;
            }
        }
        return true;
    }

    /**
     * #180 / #213 / D13 — THE rule (spec/type-system.md, "Fixed-width
     * parameters"): a public method's parameter is width-gated at entry iff
     * its type is fixed-width ({@link #fixedWidthStateBytes}), except a
     * {@code PubKey} whose value only ever reaches checkSig / checkMultiSig /
     * hash160. That exemption keeps a plain P2PKH on its standard template;
     * OP_CHECKSIG and the 20-byte digest consume such a key without copying
     * its bytes anywhere. A raw_script (asm) takes its operands by stack
     * position, so one with inputs that the method reaches ends the exemption
     * for all its keys (F-0408). {@code Sig} is never gated (variable-width
     * DER).
     * Mirrored by {@code paramWidthGate?} in
     * runar-verification/RunarVerification/Pipeline.lean and by the TS
     * reference ({@code paramNeedsWidthGate} in
     * packages/runar-compiler/src/passes/05-stack-lower.ts).
     */
    static boolean paramNeedsWidthGate(
        String name, String type, AnfMethod method, Map<String, AnfMethod> privateMethods
    ) {
        if (fixedWidthStateBytes(type) == 0) return false;
        if ("PubKey".equals(type)) {
            return !onlyVerifiedParam(name, method, privateMethods)
                || popsSlots(method, privateMethods);
        }
        return true;
    }

    /** Whether {@code method} reaches an {@code asm()} span that pops stack slots. */
    private static boolean popsSlots(AnfMethod method, Map<String, AnfMethod> privateMethods) {
        return someReachableBinding(method.body(), privateMethods, Set.of(),
            v -> v instanceof RawScript rs && rs.inArity() > 0);
    }

    /** Marks an output of an {@code asm()} span that an inlined helper left on the stack. */
    private static final String SPAN_OUTPUT_SUFFIX = "#@asm";

    private static final String ARM_OUTPUT_MESSAGE =
        "an asm() span in an arm of an `if` leaves an output below a later value of that arm. "
        + "A conditional leaves at most one value, so the output would be dropped and a later "
        + "asm() span would pop the wrong operands. Let the arm end with the span, and give it one output.";

    /**
     * F-0408: the first use of a PubKey parameter that
     * {@link #paramNeedsWidthGate} does not see.
     *
     * <p>The gate follows {@code load_param} bindings, which is how every
     * frontend reads a parameter. {@code --ir} input can also name the
     * parameter's slot directly, or read it through a name some method on the
     * way gave it (an inlined helper's undeclared {@code load_param} finds
     * whatever slot carries that name). This walk follows the key by name
     * through every method it reaches and ignores order and rebinding, so it
     * can see too many uses, never too few.
     *
     * <p>A key named like a mutable property waits under
     * {@code __param_<name>} (issue #130), so there the name itself means the
     * state slot, not the key.
     */
    private static final class KeyWalk {
        /** A method the key may be live in, with the names that may hold it. */
        private record Holder(AnfMethod m, Set<String> names) {}

        private final Map<String, AnfMethod> privateMethods;
        private final List<AnfProperty> properties;
        private AnfMethod method;
        private String key;
        private final List<Holder> reached = new ArrayList<>();
        /** The holding names over all methods: what an undeclared read may find. */
        private final Set<String> anywhere = new HashSet<>();
        private final Set<String> returning = new HashSet<>();
        private boolean changed = true;

        KeyWalk(Map<String, AnfMethod> privateMethods, List<AnfProperty> properties) {
            this.privateMethods = privateMethods;
            this.properties = properties;
        }

        /** {method, binding} of the first use, or null. */
        String[] find(AnfMethod method, String key) {
            this.method = method;
            this.key = key;
            if (properties.stream().noneMatch(p -> key.equals(p.name()) && !p.readonly())) anywhere.add(key);
            reached.add(new Holder(method, new HashSet<>(anywhere)));
            while (changed) {
                changed = false;
                for (int i = 0; i < reached.size(); i++) {
                    Holder h = reached.get(i);
                    String use = block(h.m().body(), h.m(), h.names());
                    if (use != null) return new String[] {h.m().name(), use};
                    if (tailHolds(h.m().body(), h.m(), h.names())) changed |= returning.add(h.m().name());
                }
            }
            return null;
        }

        private Set<String> reach(AnfMethod m) {
            for (Holder h : reached) {
                if (h.m() == m) return h.names();
            }
            Holder h = new Holder(m, new HashSet<>());
            reached.add(h);
            changed = true;
            return h.names();
        }

        /** Does the last binding of {@code bs}, its value, hold the key? */
        private boolean tailHolds(List<AnfBinding> bs, AnfMethod m, Set<String> names) {
            return bs != null && !bs.isEmpty() && refHolds(bs.get(bs.size() - 1).name(), m, names);
        }

        private boolean refsHold(AnfValue v, AnfMethod m, Set<String> names) {
            for (String r : directRefs(v)) {
                if (refHolds(r, m, names)) return true;
            }
            return false;
        }

        /** Does the operand {@code ref} in {@code m} yield the key? */
        private boolean refHolds(String ref, AnfMethod m, Set<String> names) {
            if (ref == null) return false;
            return names.contains(ref)
                || (outerHolds(ref) && (ref.indexOf('#') >= 0 || !leavesSlot(ref, m, new HashSet<>())));
        }

        /**
         * May a slot some other method named {@code name}, or a hidden one
         * ({@code __param_k}, {@code k#@1}), hold the key?
         */
        private boolean outerHolds(String name) {
            int hash = name.indexOf('#');
            String slot = hash < 0 ? name : name.substring(0, hash);
            if (slot.startsWith("__param_")) slot = slot.substring("__param_".length());
            return slot.equals(key) || anywhere.contains(slot) || anywhere.contains(name);
        }

        /**
         * Does every binding of {@code name} in {@code m} leave a stack slot of
         * that name? One that leaves none (an assert, an array literal, a call
         * of a helper without a result) still satisfies the IR scope rule, and
         * an operand naming it then finds an outer slot. A name no binding of
         * {@code m} has is a parameter or a loop iterator, which has a slot.
         * {@code seen} holds the names already being checked.
         */
        private boolean leavesSlot(String name, AnfMethod m, Set<List<String>> seen) {
            if (!seen.add(List.of(m.name(), name))) return true;
            for (AnfBinding b : flattenBindings(m.body(), new ArrayList<>())) {
                if (!name.equals(b.name())) continue;
                AnfValue v = b.value();
                boolean leaves = true;
                if (v instanceof LoadConst) {
                    for (String r : directRefs(v)) leaves = leaves && leavesSlot(r, m, seen);
                } else if (v instanceof Call c) {
                    leaves = !Set.of("assert", "exit", "super").contains(c.func());
                } else if (v instanceof If iff) {
                    leaves = (iff.results() == null || iff.results().isEmpty())
                        && tailLeavesSlot(iff.thenBranch(), m, seen) && tailLeavesSlot(iff.elseBranch(), m, seen);
                } else if (v instanceof MethodCall mc) {
                    AnfMethod callee = privateMethods.get(mc.method());
                    leaves = callee != null && tailLeavesSlot(callee.body(), callee, seen);
                } else if (v instanceof RawScript rs) {
                    leaves = rs.outArity() == 1;
                } else if (v instanceof Assert || v instanceof UpdateProp || v instanceof DeserializeState
                    || v instanceof ArrayLiteral || v instanceof Loop) {
                    leaves = false;
                }
                if (!leaves) return false;
            }
            return true;
        }

        private boolean tailLeavesSlot(List<AnfBinding> bs, AnfMethod m, Set<List<String>> seen) {
            return bs != null && !bs.isEmpty() && leavesSlot(bs.get(bs.size() - 1).name(), m, seen);
        }

        /** Does a {@code load_param} / {@code load_prop} of {@code name} in {@code m} yield the key? */
        private boolean readHolds(String name, boolean isProp, AnfMethod m, Set<String> names) {
            if (isProp) {
                for (AnfProperty p : properties) {
                    if (name.equals(p.name())) return !p.readonly() && anywhere.contains(name);
                }
            }
            if (m.params().stream().anyMatch(p -> name.equals(p.name()))) {
                return names.contains(name) || (m == method && name.equals(key));
            }
            if (outerHolds(name)) changed |= names.add(name);
            return names.contains(name);
        }

        /** One pass over a block; the name of the first binding that uses the key. */
        private String block(List<AnfBinding> bs, AnfMethod m, Set<String> names) {
            if (bs == null) return null;
            for (AnfBinding b : bs) {
                AnfValue v = b.value();
                boolean holds = false;
                if (v instanceof LoadParam lp) {
                    holds = readHolds(lp.name(), false, m, names);
                } else if (v instanceof LoadProp pr) {
                    holds = readHolds(pr.name(), true, m, names);
                } else if (v instanceof GetStateScript) {
                    if (properties.stream().anyMatch(p -> !p.readonly() && anywhere.contains(p.name()))) return b.name();
                } else if (v instanceof LoadConst || v instanceof ArrayLiteral) {
                    holds = refsHold(v, m, names);
                } else if (v instanceof MethodCall mc && !names.contains(mc.object())
                    && privateMethods.containsKey(mc.method())) {
                    AnfMethod callee = privateMethods.get(mc.method());
                    Set<String> calleeNames = reach(callee);
                    for (int i = 0; i < mc.args().size() && i < callee.params().size(); i++) {
                        if (!refHolds(mc.args().get(i), m, names)) continue;
                        changed |= calleeNames.add(callee.params().get(i).name());
                        changed |= anywhere.add(callee.params().get(i).name());
                    }
                    holds = returning.contains(callee.name());
                } else if (!(v instanceof Call c && PUBKEY_VERIFY_FUNCS.contains(c.func())) && refsHold(v, m, names)) {
                    return b.name();
                }
                if (v instanceof If iff) {
                    String use = block(iff.thenBranch(), m, names);
                    if (use == null) use = block(iff.elseBranch(), m, names);
                    if (use != null) return use;
                    holds = tailHolds(iff.thenBranch(), m, names) || tailHolds(iff.elseBranch(), m, names);
                } else if (v instanceof Loop lp) {
                    String use = block(lp.body(), m, names);
                    if (use != null) return use;
                    holds = tailHolds(lp.body(), m, names);
                }
                if (holds) {
                    changed |= names.add(b.name());
                    changed |= anywhere.add(b.name());
                }
            }
            return null;
        }
    }

    /**
     * F-0408: refuse an {@code --ir} program whose script leaves out the width
     * gate of a PubKey parameter and still copies the parameter somewhere. Run
     * on the ANF that was lowered, where the gate was decided. The source path
     * does not run it: the frontends read a parameter's value through
     * {@code load_param}. Shared diagnostic, 7 tiers.
     */
    public static void checkIrPubKeyWidthGates(AnfProgram program) {
        Map<String, AnfMethod> privateMethods = privateMethodMap(program);
        for (AnfMethod m : program.methods()) {
            if (!m.isPublic() || "constructor".equals(m.name())) continue;
            for (AnfParam p : m.params()) {
                if (!"PubKey".equals(p.type()) || paramNeedsWidthGate(p.name(), p.type(), m, privateMethods)) continue;
                String[] use = new KeyWalk(privateMethods, program.properties()).find(m, p.name());
                if (use != null) {
                    throw new RuntimeException("IR validation: method '" + m.name() + "': PubKey parameter '" + p.name()
                        + "' is used by binding '" + use[1] + "' of method '" + use[0] + "' "
                        + "outside checkSig / checkMultiSig / hash160, and is reached there by name, "
                        + "not through load_param of the parameter; "
                        + "its width gate (#180/#213) would be left out");
                }
            }
        }
    }

    /**
     * Unrolled-loop bound for {@code reverseBytes}: 520 is the maximum BSV
     * stack-element size, so the loop always drains the input. The count is
     * part of the emitted bytes, so it must match every peer tier exactly.
     */
    private static final int REVERSE_BYTES_MAX_ITERATIONS = 520;

    // ------------------------------------------------------------------
    // Opcode maps
    // ------------------------------------------------------------------

    private static final Map<String, List<String>> BUILTIN_OPCODES = Map.ofEntries(
        Map.entry("sha256",        List.of("OP_SHA256")),
        Map.entry("ripemd160",     List.of("OP_RIPEMD160")),
        Map.entry("hash160",       List.of("OP_HASH160")),
        Map.entry("hash256",       List.of("OP_HASH256")),
        Map.entry("checkSig",      List.of("OP_CHECKSIG")),
        Map.entry("checkMultiSig", List.of("OP_CHECKMULTISIG")),
        Map.entry("len",           List.of("OP_SIZE")),
        Map.entry("cat",           List.of("OP_CAT")),
        Map.entry("num2bin",       List.of("OP_NUM2BIN")),
        Map.entry("bin2num",       List.of("OP_BIN2NUM")),
        Map.entry("abs",           List.of("OP_ABS")),
        Map.entry("min",           List.of("OP_MIN")),
        Map.entry("max",           List.of("OP_MAX")),
        Map.entry("within",        List.of("OP_WITHIN")),
        Map.entry("split",         List.of("OP_SPLIT")),
        Map.entry("left",          List.of("OP_SPLIT", "OP_DROP")),
        Map.entry("int2str",       List.of("OP_NUM2BIN")),
        Map.entry("bool",          List.of("OP_0NOTEQUAL")),
        Map.entry("unpack",        List.of("OP_BIN2NUM"))
    );

    private static final Map<String, List<String>> BINOP_OPCODES = Map.ofEntries(
        Map.entry("+",   List.of("OP_ADD")),
        Map.entry("-",   List.of("OP_SUB")),
        Map.entry("*",   List.of("OP_MUL")),
        Map.entry("/",   List.of("OP_DIV")),
        Map.entry("%",   List.of("OP_MOD")),
        Map.entry("===", List.of("OP_NUMEQUAL")),
        Map.entry("!==", List.of("OP_NUMEQUAL", "OP_NOT")),
        Map.entry("<",   List.of("OP_LESSTHAN")),
        Map.entry(">",   List.of("OP_GREATERTHAN")),
        Map.entry("<=",  List.of("OP_LESSTHANOREQUAL")),
        Map.entry(">=",  List.of("OP_GREATERTHANOREQUAL")),
        Map.entry("&&",  List.of("OP_BOOLAND")),
        Map.entry("||",  List.of("OP_BOOLOR")),
        Map.entry("&",   List.of("OP_AND")),
        Map.entry("|",   List.of("OP_OR")),
        Map.entry("^",   List.of("OP_XOR")),
        Map.entry("<<",  List.of("OP_LSHIFT")),
        Map.entry(">>",  List.of("OP_RSHIFT"))
    );

    private static final Map<String, List<String>> UNARYOP_OPCODES = Map.of(
        "!", List.of("OP_NOT"),
        "-", List.of("OP_NEGATE"),
        "~", List.of("OP_INVERT")
    );

    // Go-only Mode-3 STARK / FRI / Groth16 verifier builtins are now routed
    // through dedicated stub codegen modules (BabyBear, KoalaBear,
    // Poseidon2KoalaBear, Poseidon2Merkle, Bn254, Merkle, FiatShamirKb) in
    // runar.compiler.codegen — each module's dispatch() throws
    // UnsupportedOperationException with a CLAUDE.md pointer. See the
    // dispatch chain in lowerBuiltinCall(). The old GO_ONLY_BUILTINS Set
    // was removed in favour of module-presence parity with the other 5
    // non-Go tiers (TS / Rust / Python / Zig / Ruby).

    // ------------------------------------------------------------------
    // StackMap: tracks named values on the stack
    // ------------------------------------------------------------------

    static final class StackMap {
        final List<String> slots = new ArrayList<>();

        StackMap() {}

        StackMap(List<String> initial) {
            if (initial != null) slots.addAll(initial);
        }

        int depth() { return slots.size(); }

        void push(String name) { slots.add(name); }

        String pop() {
            if (slots.isEmpty()) throw new RuntimeException("stack underflow");
            return slots.remove(slots.size() - 1);
        }

        int findDepth(String name) {
            for (int i = slots.size() - 1; i >= 0; i--) {
                if (name.equals(slots.get(i))) return slots.size() - 1 - i;
            }
            return -1;
        }

        boolean has(String name) {
            for (String s : slots) {
                if (name.equals(s)) return true;
            }
            return false;
        }

        /** How many slots carry the given name (F-0165). */
        int count(String name) {
            int n = 0;
            for (String s : slots) {
                if (name.equals(s)) n++;
            }
            return n;
        }

        String removeAtDepth(int depthFromTop) {
            int idx = slots.size() - 1 - depthFromTop;
            if (idx < 0 || idx >= slots.size()) {
                throw new RuntimeException("invalid stack depth: " + depthFromTop);
            }
            return slots.remove(idx);
        }

        String peekAtDepth(int depthFromTop) {
            int idx = slots.size() - 1 - depthFromTop;
            if (idx < 0 || idx >= slots.size()) {
                throw new RuntimeException("invalid stack depth: " + depthFromTop);
            }
            return slots.get(idx);
        }

        StackMap clone0() {
            StackMap sm = new StackMap();
            sm.slots.addAll(this.slots);
            return sm;
        }

        void swap() {
            int n = slots.size();
            if (n < 2) throw new RuntimeException("stack underflow on swap");
            String t = slots.get(n - 1);
            slots.set(n - 1, slots.get(n - 2));
            slots.set(n - 2, t);
        }

        void dup() {
            if (slots.isEmpty()) throw new RuntimeException("stack underflow on dup");
            slots.add(slots.get(slots.size() - 1));
        }

        void renameAtDepth(int depthFromTop, String newName) {
            int idx = slots.size() - 1 - depthFromTop;
            if (idx < 0 || idx >= slots.size()) {
                throw new RuntimeException("invalid stack depth for rename: " + depthFromTop);
            }
            slots.set(idx, newName == null ? "" : newName);
        }

        Set<String> namedSlots() {
            Set<String> out = new LinkedHashSet<>();
            for (String s : slots) if (s != null && !s.isEmpty()) out.add(s);
            return out;
        }

        /**
         * How many slots carry each name.
         *
         * <p>The model resolves a name to its SHALLOWEST slot, so a name held
         * more than once has one live slot and the rest are dead residue — but
         * they are all still "the name" to a set-membership test, which is what
         * NEW-018 turned on. See {@code lowerIf}. Insertion-ordered so callers
         * that iterate it stay deterministic.
         */
        Map<String, Integer> nameCounts() {
            Map<String, Integer> counts = new LinkedHashMap<>();
            for (String s : slots) {
                if (s != null && !s.isEmpty()) counts.merge(s, 1, Integer::sum);
            }
            return counts;
        }

        /**
         * The depths to drop for a MULTISET of names, deepest-first.
         *
         * <p>Takes the SHALLOWEST occurrences of a name listed more than once —
         * the shallowest slot is the live one, and it is the one the sibling arm
         * consumed. Deepest-first so removing a deeper slot does not shift a
         * shallower one. For a name listed once this is exactly
         * {@code findDepth}, which also resolves to the shallowest slot.
         */
        List<Integer> dropDepthsFor(List<String> names) {
            Map<String, Integer> need = new HashMap<>();
            for (String n : names) need.merge(n, 1, Integer::sum);
            List<Integer> depths = new ArrayList<>();
            for (int d = 0; d < depth(); d++) {
                String name = peekAtDepth(d);
                if (name == null || name.isEmpty()) continue;
                int want = need.getOrDefault(name, 0);
                if (want > 0) {
                    depths.add(d);
                    need.put(name, want - 1);
                }
            }
            depths.sort((a, b) -> Integer.compare(b, a));
            return depths;
        }

        /** Debug string of the slot names (bottom -> top) for error messages. */
        String debugSlots() {
            return String.join(", ", slots);
        }
    }

    // ------------------------------------------------------------------
    // Last-use analysis
    // ------------------------------------------------------------------

    /**
     * The caller-scope stack slots a private method reads: every
     * {@code load_param} name that is not one of its own parameters and every
     * {@code load_prop} name that is not a contract property
     * ({@code this.txPreimage} and {@code currentBlockHeight()} in a helper
     * lower to {@code load_prop txPreimage}, the CALLER's preimage slot),
     * including what the helpers it calls read, minus its own parameters
     * (bound by the call). Searched through if arms and loop bodies. Private
     * methods are inlined, so these are reads of the caller's slots at the
     * call site; {@code collectRefs} of a {@code method_call} is its arguments
     * only, so without {@code extendLastUsesForHelpers} the caller consumed its
     * preimage before the helper read it. N-264: an explicit work list over
     * both the nesting and the call graph; a call cycle ({@code --ir} only)
     * contributes nothing. Mirrors helperOuterReads in 05-stack-lower.ts.
     */
    /**
     * X-0004 / X-0005: every name an inlined private method can put a slot
     * under: its parameters, the bindings of its body (temporaries included,
     * through if arms and loop bodies) and its loops' iteration variables.
     * Names of the methods IT calls are not included: each of those calls is
     * inlined, and hidden from, on its own. Mirrors {@code inlinedHelperNames}
     * in 05-stack-lower.ts.
     */
    static List<String> inlinedHelperNames(AnfMethod method) {
        Set<String> names = new java.util.LinkedHashSet<>();
        if (method.params() != null) {
            for (var p : method.params()) names.add(p.name());
        }
        java.util.ArrayDeque<List<AnfBinding>> work = new java.util.ArrayDeque<>();
        if (method.body() != null) work.push(method.body());
        while (!work.isEmpty()) {
            for (AnfBinding b : work.pop()) {
                if (b.name() != null) names.add(b.name());
                AnfValue v = b.value();
                if (v instanceof If iff) {
                    if (iff.thenBranch() != null) work.push(iff.thenBranch());
                    if (iff.elseBranch() != null) work.push(iff.elseBranch());
                } else if (v instanceof Loop lp) {
                    if (lp.iterVar() != null) names.add(lp.iterVar());
                    if (lp.body() != null) work.push(lp.body());
                }
            }
        }
        return new ArrayList<>(names);
    }

    static Set<String> helperOuterReads(AnfMethod method, Map<String, AnfMethod> privateMethods,
                                        Set<String> propertyNames, Map<String, Set<String>> memo) {
        final class Frame {
            final AnfMethod m;
            Set<String> reads;
            List<AnfMethod> callees;
            Frame(AnfMethod m) { this.m = m; }
        }
        Set<String> onPath = new java.util.HashSet<>();
        java.util.ArrayDeque<Frame> stack = new java.util.ArrayDeque<>();
        stack.push(new Frame(method));
        while (!stack.isEmpty()) {
            Frame top = stack.peek();
            if (memo.containsKey(top.m.name())) {
                stack.pop();
                continue;
            }
            if (top.reads == null) {
                top.reads = new java.util.HashSet<>();
                top.callees = new ArrayList<>();
                // F-0165: each work item carries the iteration variables of the loops
                // enclosing that block of THIS method. A loop reads its iterator
                // through `load_param <iterVar>`, and that read resolves to the
                // iterator's own slot, never to a caller slot of the same name;
                // counting it made the caller protect its same-named slot across the
                // call, so a helper local of that name was left above it and answered
                // the caller's later read.
                record Work(List<AnfBinding> bs, Set<String> iters) {}
                java.util.ArrayDeque<Work> work = new java.util.ArrayDeque<>();
                if (top.m.body() != null) work.push(new Work(top.m.body(), Set.of()));
                while (!work.isEmpty()) {
                    Work w = work.pop();
                    for (AnfBinding b : w.bs()) {
                        AnfValue v = b.value();
                        if (v instanceof LoadParam lp) {
                            if (!w.iters().contains(lp.name())) top.reads.add(lp.name());
                        } else if (v instanceof LoadProp lp) {
                            if (!propertyNames.contains(lp.name())) top.reads.add(lp.name());
                        } else if (v instanceof If iff) {
                            if (iff.thenBranch() != null) work.push(new Work(iff.thenBranch(), w.iters()));
                            if (iff.elseBranch() != null) work.push(new Work(iff.elseBranch(), w.iters()));
                        } else if (v instanceof Loop lp) {
                            if (lp.body() != null) {
                                Set<String> inner = new java.util.HashSet<>(w.iters());
                                if (lp.iterVar() != null) inner.add(lp.iterVar());
                                work.push(new Work(lp.body(), inner));
                            }
                        } else if (v instanceof MethodCall mc) {
                            AnfMethod callee = privateMethods.get(mc.method());
                            if (callee != null) top.callees.add(callee);
                        }
                    }
                }
                onPath.add(top.m.name());
                for (AnfMethod c : top.callees) {
                    if (!memo.containsKey(c.name()) && !onPath.contains(c.name())) stack.push(new Frame(c));
                }
                continue;
            }
            stack.pop();
            Set<String> reads = new java.util.HashSet<>(top.reads);
            for (AnfMethod c : top.callees) {
                Set<String> r = memo.get(c.name());
                if (r != null) reads.addAll(r);
            }
            if (top.m.params() != null) {
                for (var p : top.m.params()) reads.remove(p.name());
            }
            memo.put(top.m.name(), reads);
            onPath.remove(top.m.name());
        }
        return memo.getOrDefault(method.name(), Set.of());
    }

    static Map<String, Integer> computeLastUses(List<AnfBinding> bindings) {
        return computeLastUses(bindings, null);
    }

    static Map<String, Integer> computeLastUses(List<AnfBinding> bindings,
                                                Map<String, List<String>> inheritedArrays) {
        Map<String, Integer> lastUse = new HashMap<>();
        // Pre-scan: map each array_literal binding to its element refs. Used to
        // propagate last-use across the array indirection (the array binding is
        // pure metadata in lowerArrayLiteral — its elements must remain live
        // until the array's consumer, not until the array_literal binding itself).
        //
        // F-081: an if-arm or loop body can consume an array declared in an
        // ENCLOSING scope. Its bindings do not contain that array_literal, so
        // the enclosing scope's array metadata is seeded first; without it an
        // element reached only through the outer array had no last-use here and
        // was consumed at its first read.
        Map<String, List<String>> arrayElems = new HashMap<>();
        if (inheritedArrays != null) arrayElems.putAll(inheritedArrays);
        // Followed in binding order: a name bound to a second array keeps the
        // first one's elements alive for the reads before that.
        for (int i = 0; i < bindings.size(); i++) {
            String name = bindings.get(i).name();
            AnfValue v = bindings.get(i).value();
            // array_literal is metadata-only — do NOT advance its elements'
            // last-use to here; defer to the array's consumer.
            if (v instanceof ArrayLiteral al) {
                arrayElems.put(name, new ArrayList<>(al.elements()));
                continue;
            }
            // F-081: `const sigs = [a, b]` lowers to `t = array_literal` plus
            // the alias `sigs = @ref:t`, and checkMultiSig reads the ALIAS.
            // Without following it the elements got no last-use at all and were
            // consumed at the first checkMultiSig, so a second read failed.
            List<String> aliased = arrayElems.get(refTarget(v));
            if (aliased != null) arrayElems.put(name, new ArrayList<>(aliased));
            for (String r : collectRefs(v)) {
                lastUse.put(r, i);
                List<String> elems = arrayElems.get(r);
                if (elems != null) {
                    for (String e : elems) {
                        lastUse.put(e, i);
                    }
                }
            }
        }
        return lastUse;
    }

    /** The name an {@code @ref:<name>} load_const reads, or {@code null}. */
    private static String refTarget(AnfValue value) {
        return value instanceof LoadConst lc && lc.value() instanceof BytesConst bc
            && bc.hex() != null && bc.hex().startsWith("@ref:") ? bc.hex().substring(5) : null;
    }

    /**
     * Collect every binding name defined anywhere in a binding sequence,
     * recursing into nested if-branches and loop bodies. Used by lowerLoop to
     * distinguish loop-internal (re)definitions from true outer-scope refs.
     */
    static Set<String> collectDeepBindingNames(List<AnfBinding> bindings) {
        Set<String> names = new LinkedHashSet<>();
        collectDeepBindingNamesInto(bindings, names);
        return names;
    }

    private static void collectDeepBindingNamesInto(List<AnfBinding> bindings, Set<String> names) {
        for (AnfBinding b : bindings) {
            names.add(b.name());
            if (b.value() instanceof If iv) {
                collectDeepBindingNamesInto(iv.thenBranch(), names);
                collectDeepBindingNamesInto(iv.elseBranch(), names);
            } else if (b.value() instanceof Loop l) {
                collectDeepBindingNamesInto(l.body(), names);
            }
        }
    }

    /**
     * Locals a loop body REBINDS and then READS AGAIN in the same iteration.
     *
     * <p>{@code computeLastUses} maps a name to the MAXIMUM index that
     * references it, so for a body like
     *
     * <pre>
     * t3   = acc + step     (index 1 — reads the value carried in)
     * acc  = &#64;ref:t3         (index 2 — rebinds: renames t3's slot to `acc`)
     * t4   = wacc + acc     (index 3 — reads the value just rebound)
     * </pre>
     *
     * <p>{@code acc} gets last-use 3. Index 1 is therefore NOT a last use and
     * copies (PICK) instead of consuming, leaving the incoming slot on the
     * stack under the same name as the rebound one; index 3 then IS the last
     * use, and findDepth resolves to the topmost match — so it consumes the
     * UPDATED value and leaves the dead incoming one. The next iteration reads
     * that dead slot, and every iteration recomputes from the pre-loop value:
     * {@code for (let i = 0n; i < N; i++) { acc = acc + step; wacc = wacc +
     * acc; }} produced {@code wacc = step*N} where the source says
     * {@code step*N*(N+1)/2} — silently in a stateless contract, and as a
     * permanently unspendable UTXO in a stateful one (the covenant commits to a
     * continuation the SDK never builds). {@code outerRefs} does not cover it:
     * {@code acc} is excluded there precisely because the body binds it.
     *
     * <p>The value these names hold at the end of an iteration is live at the
     * start of the next one, so lowerLoop protects them from consumption
     * exactly like an outer ref. The incoming slot each rebinding shadows is
     * left behind and drained with the rest of the frame at method exit — a
     * name always resolves to its newest slot, so the reads stay correct.
     *
     * <p>Both halves of the predicate are load-bearing:
     * <ul>
     *   <li>read BEFORE the first rebinding: the name is carried IN from the
     *       enclosing scope, rather than being a body-private temp that merely
     *       happens to be read after it is bound;</li>
     *   <li>read AFTER the last rebinding: without it the rebound value is dead
     *       at the end of the iteration and consuming it is correct. This is
     *       what keeps every shipped accumulator ({@code sum = sum + i},
     *       {@code off = off + len}) byte-for-byte unchanged.</li>
     * </ul>
     *
     * <p>NESTED loops: the scan runs over {@code flattenNestedLoopBodies(body)},
     * not over {@code body} itself. A name rebound only inside an INNER loop is
     * bound at no top-level index of the outer body, so the raw scan classified
     * it as neither an outer ref ({@code collectDeepBindingNames} excludes it —
     * the body does bind it, deeply) nor a carried rebind, and the outer loop
     * never marked it live. The inner loop's final iteration then consumed it,
     * because {@code usedAfterLoop} asks the enclosing scope and the enclosing
     * scope had not been told either, so every outer iteration restarted from
     * the slot the previous one left behind:
     * {@code for (i<2) { for (j<2) { acc = acc + step; wacc = wacc + acc; } }}
     * with step = 3 produced {@code wacc = 24} where the source says 30.
     * Splicing the inner body in at the loop's position preserves the
     * read/rebind/read ordering the inner level already sees, so the outer
     * level draws the same conclusion.
     */
    static Set<String> collectLoopCarriedRebinds(List<AnfBinding> body) {
        List<AnfBinding> flat = flattenNestedLoopBodies(body);

        Map<String, Integer> firstBind = new HashMap<>();
        Map<String, Integer> lastBind = new HashMap<>();
        for (int i = 0; i < flat.size(); i++) {
            String name = flat.get(i).name();
            firstBind.putIfAbsent(name, i);
            lastBind.put(name, i);
        }

        Set<String> readBeforeBind = new LinkedHashSet<>();
        Set<String> readAfterBind = new LinkedHashSet<>();
        for (int i = 0; i < flat.size(); i++) {
            for (String ref : collectRefs(flat.get(i).value())) {
                Integer first = firstBind.get(ref);
                if (first != null && i < first) readBeforeBind.add(ref);
                Integer last = lastBind.get(ref);
                if (last != null && i > last) readAfterBind.add(ref);
            }
        }

        readBeforeBind.retainAll(readAfterBind);
        return readBeforeBind;
    }

    /**
     * The binding sequence with every nested {@code loop} binding — and every
     * {@code if} binding — replaced, in place, by its own (recursively
     * flattened) body.
     *
     * <p>Only {@code collectLoopCarriedRebinds} uses this, and only to order
     * reads against rebindings. Neither replaced binding contributes a stack
     * slot that predicate reasons about, so dropping it loses nothing; splicing
     * the sub-body in at its position is what lets an enclosing loop see a
     * rebinding one level down.
     *
     * <p>{@code if} arms ARE spliced, in {@code then ++ else} order, even
     * though they are alternatives rather than a sequence. The predicate asks
     * only "is this name read, then rebound, then read again", and treating the
     * arms as a sequence can only ADD names to the carried set, never remove
     * one — conservative in the safe direction. Without it a local rebound ONLY
     * inside an {@code if} arm was bound at no index the predicate could see:
     * neither an outer ref ({@code collectDeepBindingNames} excludes it, since
     * the body does bind it, deeply) nor a carried rebind. The loop consumed it
     * and the next iteration had nothing to read, so
     * {@code for (i<2) { if (i<5) { acc = acc + step; } wacc = wacc + acc; }}
     * was REJECTED outright with {@code Value 'acc' not found on stack} — the
     * loud face of the same gap the merged-local protection in {@code lowerIf}
     * fixes silently at K&gt;=2.
     *
     * <p>The {@code if} binding itself is NOT re-appended after its arms.
     * Appending it would count the arms' reads a second time at an index past
     * every arm rebinding, making a local that BOTH arms rebind look "read
     * after its last rebinding" — which protected a K=1 alias that must stay
     * consumable.
     *
     * <p>A body with no nested loop and no {@code if} is returned
     * entry-for-entry unchanged, which is what makes this byte-neutral for
     * every flat loop.
     */
    static List<AnfBinding> flattenNestedLoopBodies(List<AnfBinding> body) {
        boolean nested = false;
        for (AnfBinding b : body) {
            if (b.value() instanceof Loop || b.value() instanceof If) {
                nested = true;
                break;
            }
        }
        if (!nested) return body;
        List<AnfBinding> flat = new ArrayList<>(body.size());
        for (AnfBinding b : body) {
            if (b.value() instanceof Loop l) {
                flat.addAll(flattenNestedLoopBodies(l.body()));
            } else if (b.value() instanceof If iv) {
                flat.addAll(flattenNestedLoopBodies(iv.thenBranch()));
                flat.addAll(flattenNestedLoopBodies(iv.elseBranch()));
            } else {
                flat.add(b);
            }
        }
        return flat;
    }

    /**
     * F-0032: which names a binding sequence reads and rebinds, path by path.
     *
     * <p>The two arms of an {@code if} are alternatives: a rebinding in one arm
     * only is not on every path, and a read in one arm does not see the other
     * arm's rebinding. A loop body counts as run once, which gives the same
     * three sets as running it any larger number of times; a loop with a zero
     * count binds nothing (its reads are still counted, as {@code collectRefs}
     * counts them).
     *
     * @param readFirst   read on some path before that path rebinds the name
     * @param alwaysBound rebound on every path
     * @param readLast    read on some path and not rebound after that read
     */
    record NameFlow(Set<String> readFirst, Set<String> alwaysBound, Set<String> readLast) {
        NameFlow() {
            this(new LinkedHashSet<>(), new LinkedHashSet<>(), new LinkedHashSet<>());
        }

        static NameFlow reads(List<String> refs) {
            return new NameFlow(new LinkedHashSet<>(refs), new LinkedHashSet<>(), new LinkedHashSet<>(refs));
        }

        /** Append the flow of the code that runs next. */
        void then(NameFlow next) {
            for (String n : next.readFirst) {
                if (!alwaysBound.contains(n)) readFirst.add(n);
            }
            alwaysBound.addAll(next.alwaysBound);
            readLast.removeAll(next.alwaysBound);
            readLast.addAll(next.readLast);
        }

        static NameFlow of(List<AnfBinding> bindings) {
            NameFlow flow = new NameFlow();
            for (AnfBinding b : bindings) {
                if (b.value() instanceof If iv) {
                    flow.then(reads(List.of(iv.cond())));
                    NameFlow arms = of(iv.thenBranch());
                    NameFlow e = of(iv.elseBranch());
                    arms.readFirst.addAll(e.readFirst);
                    arms.alwaysBound.retainAll(e.alwaysBound);
                    arms.readLast.addAll(e.readLast);
                    flow.then(arms);
                } else if (b.value() instanceof Loop l) {
                    NameFlow body = of(l.body());
                    if (l.count() == 0) body.alwaysBound.clear();
                    flow.then(body);
                } else {
                    flow.then(reads(collectRefs(b.value())));
                }
                flow.alwaysBound.add(b.name());
                flow.readLast.remove(b.name());
            }
            return flow;
        }
    }

    /**
     * F-0032: for each of {@code names}, the index of the last of
     * {@code bindings} that rebinds it on every path, or -1.
     */
    static Map<String, Integer> lastRebinds(Set<String> names, List<AnfBinding> bindings) {
        Map<String, Integer> last = new HashMap<>();
        if (names.isEmpty()) return last;
        for (String n : names) last.put(n, -1);
        for (int i = 0; i < bindings.size(); i++) {
            for (String n : NameFlow.of(bindings.subList(i, i + 1)).alwaysBound()) {
                if (names.contains(n)) last.put(n, i);
            }
        }
        return last;
    }

    /**
     * F-0032: the names whose LAST read in a loop body can consume the value the
     * lap ends with: the read is not followed by a rebinding on some path.
     *
     * <p>The last-use map knows nothing past the end of the body, so that read
     * ROLLs the slot away. When the next lap or the code after the loop still
     * reads the name, it finds the slot of an EARLIER value under the same name:
     * {@code for (i<2) { acc = step + i; w = w + acc; } assert(acc === e)}
     * checked {@code e} against the value {@code acc} had before the loop,
     * byte-identically in all seven tiers. {@code LoopTask} keeps such a slot
     * when the value is live at the end of the lap.
     *
     * <p>{@code x + x} is left out: a name read by both operands is copied for
     * each of them, so its slot survives anyway.
     */
    static Set<String> lastReadsReachingEnd(List<AnfBinding> body) {
        Set<String> reaching = new LinkedHashSet<>();
        Set<String> decided = new java.util.HashSet<>();
        for (int i = body.size() - 1; i >= 0; i--) {
            AnfBinding b = body.get(i);
            NameFlow f = NameFlow.of(List.of(b));
            boolean copied = b.value() instanceof BinOp bo && bo.left().equals(bo.right());
            for (String n : f.readLast()) {
                if (!decided.contains(n) && !copied) reaching.add(n);
            }
            decided.addAll(f.alwaysBound());
            decided.addAll(collectRefs(b.value()));
        }
        return reaching;
    }

    static List<String> collectRefs(AnfValue value) {
        List<String> refs = new ArrayList<>();
        if (value instanceof LoadParam lp) {
            refs.add(lp.name());
        } else if (value instanceof LoadProp || value instanceof GetStateScript) {
            // no refs
        } else if (value instanceof LoadConst lc) {
            if (lc.value() instanceof BytesConst bc
                && bc.hex().length() > 5
                && bc.hex().startsWith("@ref:")) {
                refs.add(bc.hex().substring(5));
            }
        } else if (value instanceof BinOp bo) {
            refs.add(bo.left());
            refs.add(bo.right());
        } else if (value instanceof UnaryOp uo) {
            refs.add(uo.operand());
        } else if (value instanceof Call c) {
            refs.addAll(c.args());
        } else if (value instanceof MethodCall mc) {
            refs.add(mc.object());
            refs.addAll(mc.args());
        } else if (value instanceof If iv) {
            refs.add(iv.cond());
            for (AnfBinding b : iv.thenBranch()) refs.addAll(collectRefs(b.value()));
            for (AnfBinding b : iv.elseBranch()) refs.addAll(collectRefs(b.value()));
        } else if (value instanceof Loop l) {
            for (AnfBinding b : l.body()) refs.addAll(collectRefs(b.value()));
        } else if (value instanceof Assert a) {
            refs.add(a.value());
        } else if (value instanceof UpdateProp up) {
            refs.add(up.value());
        } else if (value instanceof CheckPreimage cp) {
            refs.add(cp.preimage());
        } else if (value instanceof DeserializeState ds) {
            refs.add(ds.preimage());
        } else if (value instanceof AddOutput ao) {
            refs.add(ao.satoshis());
            refs.addAll(ao.stateValues());
            if (ao.preimage() != null && !ao.preimage().isEmpty()) refs.add(ao.preimage());
        } else if (value instanceof AddRawOutput ar) {
            refs.add(ar.satoshis());
            refs.add(ar.scriptBytes());
        } else if (value instanceof AddDataOutput ad) {
            refs.add(ad.satoshis());
            refs.add(ad.scriptBytes());
        } else if (value instanceof ArrayLiteral al) {
            refs.addAll(al.elements());
        } else if (value instanceof RawScript) {
            // Opaque byte span — no SSA operand refs.
        } else {
            // Exhaustiveness guard. Refusing to handle unknown ANF kinds here
            // is critical: silently returning [] would make last-use / liveness
            // analysis produce wrong PICK/ROLL placement and corrupt Stack IR.
            throw new UnknownAnfKindError(value.kind(), "stack-lower.collectRefs");
        }
        return refs;
    }

    // ------------------------------------------------------------------
    // Public API
    // ------------------------------------------------------------------

    public static StackProgram run(AnfProgram program) {
        Map<String, AnfMethod> privateMethods = privateMethodMap(program);
        refuseReturnedArrays(program, privateMethods);

        // R-010: the single script-level OP_CODESEPARATOR is a CONTRACT-level
        // decision, keyed on `_codePart` — not on "this method verifies a
        // preimage". It has to be known before any method is lowered, because
        // it decides whether that method emits a separator of its own. See
        // {@link #lowerCheckPreimage} and {@code Emit#runResultFull}.
        boolean scriptLevelCodeSeparator = false;
        for (AnfMethod m : program.methods()) {
            if ("constructor".equals(m.name()) || !m.isPublic()) continue;
            if (methodRequiresCodePart(m, program.properties(), privateMethods)) {
                scriptLevelCodeSeparator = true;
                break;
            }
        }

        List<StackMethod> out = new ArrayList<>();
        for (AnfMethod m : program.methods()) {
            if ("constructor".equals(m.name()) || !m.isPublic()) continue;
            out.add(lowerMethod(m, program.properties(), privateMethods, scriptLevelCodeSeparator));
        }

        pinCodePartLength(out, program.properties());

        return new StackProgram(program.contractName(), out);
    }

    /**
     * Refuse a method that uses the array a private method returned.
     *
     * An array has no stack slot: only the body that builds it knows the names of its
     * elements. Such a call used to reach checkMultiSig when a temporary of the caller
     * happened to have the name of an array in the helper, which could be another array
     * than the returned one: the wrong keys could sign. A call whose result is ignored
     * is legal.
     */
    private static void refuseReturnedArrays(AnfProgram program, Map<String, AnfMethod> privateMethods) {
        // The private methods whose last binding is an array. Repeated until it
        // stops growing, for a method that returns the result of another one.
        Set<String> returning = new HashSet<>();
        for (int size = -1; size != returning.size();) {
            size = returning.size();
            for (Map.Entry<String, AnfMethod> e : privateMethods.entrySet()) {
                if (!returning.contains(e.getKey()) && endsInArray(e.getValue().body(), returning)) returning.add(e.getKey());
            }
        }
        if (returning.isEmpty()) return;

        // N-264: explicit work lists, here and in endsInArray, not recursion.
        // `results` is binding -> the private method whose array it is.
        record Work(String method, List<AnfBinding> body, Map<String, String> results) {}
        List<Work> work = new ArrayList<>();
        for (int i = program.methods().size() - 1; i >= 0; i--) {
            AnfMethod m = program.methods().get(i);
            if (m.isPublic() && !"constructor".equals(m.name())) work.add(new Work(m.name(), m.body(), new HashMap<>()));
        }
        Set<String> seen = new HashSet<>();
        while (!work.isEmpty()) {
            Work next = work.remove(work.size() - 1);
            Map<String, String> results = next.results();
            for (AnfBinding b : next.body()) {
                AnfValue v = b.value();
                if (!results.isEmpty()) {
                    for (String ref : collectRefs(v)) {
                        if (results.containsKey(ref)) {
                            throw new RuntimeException("method '" + next.method() + "' uses the array that private method '"
                                + results.get(ref) + "' returns, but the elements of a returned array are not known at "
                                + "compile time: build the array in the method that uses it");
                        }
                    }
                }
                results.remove(b.name());
                if (v instanceof If i) {
                    work.add(new Work(next.method(), i.thenBranch(), new HashMap<>(results)));
                    work.add(new Work(next.method(), i.elseBranch(), new HashMap<>(results)));
                    String helper = helperArrayAtEnd(v, returning);
                    if (helper != null) results.put(b.name(), helper);
                } else if (v instanceof Loop l) {
                    work.add(new Work(next.method(), l.body(), new HashMap<>(results)));
                } else if (v instanceof MethodCall mc) {
                    if (returning.contains(mc.method())) results.put(b.name(), mc.method());
                    AnfMethod callee = privateMethods.get(mc.method());
                    if (callee != null && seen.add(mc.method())) {
                        work.add(new Work(mc.method(), callee.body(), new HashMap<>()));
                    }
                }
            }
        }
    }

    /** The private method whose array is the value of an arm of {@code value}, as in {@code c ? this.mk() : [a, b]}, or null. */
    private static String helperArrayAtEnd(AnfValue value, Set<String> returning) {
        List<AnfValue> work = new ArrayList<>(List.of(value));
        while (!work.isEmpty()) {
            AnfValue next = work.remove(work.size() - 1);
            if (next instanceof MethodCall mc && returning.contains(mc.method())) return mc.method();
            if (!(next instanceof If i)) continue;
            for (List<AnfBinding> arm : List.of(i.elseBranch(), i.thenBranch())) {
                if (!arm.isEmpty()) work.add(arm.get(arm.size() - 1).value());
            }
        }
        return null;
    }

    /** Binding {@code i} of {@code body}, which is an arm of the binding at {@code up}. */
    private record BindingPosition(List<AnfBinding> body, int i, BindingPosition up) {}

    /** Whether the last binding of {@code body} can be an array; {@code returning} are the methods that return one. */
    private static boolean endsInArray(List<AnfBinding> body, Set<String> returning) {
        List<BindingPosition> work = new ArrayList<>();
        work.add(new BindingPosition(body, body.size() - 1, null));
        Set<AnfBinding> seen = Collections.newSetFromMap(new IdentityHashMap<>());
        while (!work.isEmpty()) {
            BindingPosition at = work.remove(work.size() - 1);
            if (at.i() < 0 || !seen.add(at.body().get(at.i()))) continue;
            AnfValue v = at.body().get(at.i()).value();
            if (v instanceof ArrayLiteral || (v instanceof MethodCall mc && returning.contains(mc.method()))) return true;
            if (v instanceof If i) {
                work.add(new BindingPosition(i.thenBranch(), i.thenBranch().size() - 1, at));
                work.add(new BindingPosition(i.elseBranch(), i.elseBranch().size() - 1, at));
                continue;
            }
            String target = refTarget(v);
            for (BindingPosition scope = target == null ? null : at; scope != null; scope = scope.up()) {
                int j = scope.i() - 1;
                while (j >= 0 && !target.equals(scope.body().get(j).name())) j--;
                if (j < 0) continue;
                work.add(new BindingPosition(scope.body(), j, scope.up()));
                break;
            }
        }
        return false;
    }

    /**
     * Baked value width, in bytes, of every fixed-size constructor-arg type.
     * Mirrors the {@code raw}-encoded entries of the shared
     * {@code STATE_FIELD_WIDTHS} table.
     */
    private static Integer constructorSlotValueBytes(String type) {
        return switch (type) {
            case "PubKey" -> 33;
            case "Sha256" -> 32;
            case "Addr", "Ripemd160" -> 20;
            case "Point", "P256Point" -> 64;
            case "P384Point" -> 96;
            default -> null;
        };
    }

    /**
     * Byte length of the push header {@code encodePushData} puts in front of an
     * N-byte payload: the length byte itself up to 75, then
     * OP_PUSHDATA1 / 2 / 4.
     */
    private static int pushHeaderLen(int valueBytes) {
        if (valueBytes <= 75) return 1;
        if (valueBytes <= 0xff) return 2;
        if (valueBytes <= 0xffff) return 3;
        return 5;
    }

    /**
     * R-095 — deploy-time byte GROWTH of the single OP_0 placeholder a
     * constructor slot of this type occupies in the template, or {@code null}
     * when the type has no compile-time width.
     *
     * <p>Mirrors the SDK's {@code encodeArg}: a fixed-size data type bakes as
     * {@code <push header><N value bytes>} over a 1-byte placeholder, so it
     * grows the script by {@code pushHeaderLen(N) + N - 1}.
     *
     * <p>The header is NOT always one byte, and this method used to assume it
     * was. {@code P384Point} is 96 bytes — past the 75-byte direct-push
     * ceiling — so the SDK bakes it through OP_PUSHDATA1 as
     * {@code 4c 60 || <96>} and it grows the script by 97, not 96.
     * Under-counting by one emits an {@code exact} pin one byte short, and
     * every honest spend of such a contract fails OP_VERIFY with the funds
     * already locked. Deriving the header from the width keeps the next type
     * above 75 bytes from repeating that silently.
     *
     * <p>A boolean bakes as a single OP_TRUE/OP_0 opcode, the same width as the
     * placeholder, so it grows the script by nothing. {@code bigint}
     * (minimally-encoded Script number) and {@code ByteString}
     * (arbitrary-length data push) depend on the VALUE, which the compiler
     * never sees — those return {@code null} and turn the pin into a
     * deploy-time slot (N-051) that the SDK fills in.
     */
    private static Integer constructorSlotGrowth(String type) {
        if (type == null) return null;
        if (type.equals("boolean")) return 0;
        Integer valueBytes = constructorSlotValueBytes(type);
        if (valueBytes == null) return null;
        return pushHeaderLen(valueBytes) + valueBytes - 1;
    }

    /**
     * R-095 — resolve {@code delta} / {@code exact} on every
     * {@link VerifyCodePartLenOp}.
     *
     * <p>A constructor slot exists only where a property is actually LOADED,
     * and a method is lowered before the methods after it, so no single method
     * knows the contract's full placeholder set. This runs once the whole
     * program is lowered and counts the placeholders that were really emitted,
     * so an unused readonly property contributes nothing — over-counting would
     * inflate the pin and make every honest spend unspendable.
     *
     * <p>Methods {@code Emit} never writes (the constructor) are skipped: their
     * placeholders never become deploy-time slots. {@link #run(AnfProgram)}
     * already filters the constructor out of {@code methods}; the guard here
     * mirrors the TS / Go references so a caller that hands in a wider list
     * still gets the same answer.
     */
    static void pinCodePartLength(List<StackMethod> methods, List<AnfProperty> properties) {
        List<VerifyCodePartLenOp> pins = new ArrayList<>();
        List<Integer> placeholders = new ArrayList<>();

        for (StackMethod m : methods) {
            if ("constructor".equals(m.name())) continue;
            collectCodePartPins(m.ops(), pins, placeholders);
        }
        if (pins.isEmpty()) return;

        // Matches the paramIndex space lowerLoadProp assigns.
        List<AnfProperty> ctorProps = new ArrayList<>();
        for (AnfProperty p : properties) {
            if (p.initialValue() == null) ctorProps.add(p);
        }

        int delta = 0;
        boolean exact = true;
        for (int paramIndex : placeholders) {
            String type = (paramIndex >= 0 && paramIndex < ctorProps.size())
                ? ctorProps.get(paramIndex).type()
                : null;
            Integer growth = constructorSlotGrowth(type);
            if (growth == null) {
                // No compile-time width: the emitter records the length field as
                // a deploy-time codePartLenSlots entry (N-051) and the SDK
                // patches it.
                exact = false;
            } else {
                delta += growth;
            }
        }

        for (VerifyCodePartLenOp pin : pins) {
            pin.resolve(delta, exact);
        }
    }

    private static void collectCodePartPins(
        List<StackOp> ops,
        List<VerifyCodePartLenOp> pins,
        List<Integer> placeholders
    ) {
        // N-264: pre-order over nested if arms on an explicit stack — inlined
        // private methods nest D*K if-ops here, too deep to recurse on.
        java.util.ArrayDeque<java.util.Iterator<StackOp>> stack = new java.util.ArrayDeque<>();
        stack.push(ops.iterator());
        while (!stack.isEmpty()) {
            java.util.Iterator<StackOp> it = stack.peek();
            if (!it.hasNext()) {
                stack.pop();
                continue;
            }
            StackOp op = it.next();
            if (op instanceof IfOp ifo) {
                if (ifo.elseBranch() != null) stack.push(ifo.elseBranch().iterator());
                stack.push(ifo.thenBranch().iterator());
            } else if (op instanceof PlaceholderOp ph) {
                placeholders.add(ph.paramIndex().intValueExact());
            } else if (op instanceof VerifyCodePartLenOp v) {
                pins.add(v);
            }
        }
    }

    /**
     * Whether this method's unlocking script is prefixed with the implicit
     * {@code _codePart} parameter: true for continuation builders
     * (add_output / add_raw_output / computeStateOutput) AND for methods that
     * read a mutable variable-length (ByteString) state field, whose
     * deserialization needs the preimage-relative offset (issue #100). Always
     * false for methods that don't use checkPreimage at all.
     *
     * <p>R-007: exposed so the artifact assembler can publish it as
     * {@code abi.methods[].usesCodePart}, which is what the SDK reads to decide
     * whether to push {@code _codePart} — matching
     * {@code compilers/go/codegen/stack.go}'s {@code UsesCodePart}. Extracted
     * verbatim from {@link #lowerMethod}, which is still its only in-pass
     * caller, so the two can never disagree.
     */
    public static boolean methodRequiresCodePart(
        AnfMethod method,
        List<AnfProperty> properties,
        Map<String, AnfMethod> privateMethods
    ) {
        if (!methodUsesCheckPreimage(method.body(), privateMethods, new java.util.HashSet<>())) {
            return false;
        }
        // This predicate MUST agree with the branch lowerDeserializeState
        // actually takes, and that branch keys off a CONTRACT-level fact:
        // hasVariableLength — does ANY mutable property carry a push-data length
        // prefix. When one does, the state section can only be located via the
        // _codePart-relative offset, so the WHOLE deserialization is gated on
        // _codePart; without it the pass hits its "no _codePart" shortcut,
        // pushes NO mutable property, and every load_prop falls through to the
        // DEPLOY-TIME constructor placeholder instead of the live on-chain value.
        //
        // Two narrower versions of this question have already been wrong here:
        //   R-015 (CL-BUG-138) asked the wrong TYPE question — "is it literally
        //   ByteString" rather than what isVariableLengthStateType says.
        //   R-074 asked the wrong SCOPE question — "does this method read a
        //   var-length property", when reading the fixed-size SIBLING of one is
        //   just as gated. A terminal read of a bigint next to a ByteString
        //   authorised against the deploy-time value forever.
        // So ask the deserializer's own question: if the contract has
        // var-length state, EVERY mutable-property read needs _codePart.
        boolean hasVarLen = false;
        for (AnfProperty p : properties) {
            if (!p.readonly() && isVariableLengthStateType(p.type())) {
                hasVarLen = true;
                break;
            }
        }
        java.util.Set<String> readsNeedCodePart = new java.util.HashSet<>();
        if (hasVarLen) {
            for (AnfProperty p : properties) {
                if (!p.readonly()) readsNeedCodePart.add(p.name());
            }
        }
        return methodUsesCodePart(method.body())
            || methodReadsVarLenState(method.body(), readsNeedCodePart, privateMethods, new java.util.HashSet<>());
    }

    /**
     * Private methods reachable from inlining, keyed by name. Mirrors the map
     * {@link #run(AnfProgram)} builds; exposed so callers outside the pass
     * (the R-007 artifact assembler) can evaluate
     * {@link #methodRequiresCodePart} with the same inputs the pass used.
     */
    public static Map<String, AnfMethod> privateMethodMap(AnfProgram program) {
        Map<String, AnfMethod> privateMethods = new HashMap<>();
        for (AnfMethod m : program.methods()) {
            if (!m.isPublic() && !"constructor".equals(m.name())) {
                privateMethods.put(m.name(), m);
            }
        }
        return privateMethods;
    }

    private static StackMethod lowerMethod(
        AnfMethod method,
        List<AnfProperty> properties,
        Map<String, AnfMethod> privateMethods,
        boolean scriptLevelCodeSeparator
    ) {
        List<String> paramNames = new ArrayList<>();
        for (AnfParam p : method.params()) paramNames.add(p.name());

        if (methodUsesCheckPreimage(method.body(), privateMethods, new java.util.HashSet<>())) {
            // Implicit param pushed by the SDK before the developer's params.
            // Order matches the Python / Go / Rust references exactly:
            // the final paramNames layout is [_codePart, ...declared params...].
            //
            // BUG-100 fix: the OP_PUSH_TX signature is now derived on-chain from
            // the preimage (see lowerCheckPreimage), so NO _opPushTxSig witness
            // item is pushed. The unlocking script provides only the preimage.
            //
            // _codePart is provisioned for continuation builders
            // (add_output/add_raw_output/computeStateOutput) OR when the method
            // reads a mutable variable-length (ByteString) state field — the
            // var-length deserialization needs it for the preimage-relative
            // offset (issue #100).
            if (methodRequiresCodePart(method, properties, privateMethods)) {
                paramNames.add(0, "_codePart");
            }
        }

        LoweringContext ctx = new LoweringContext(paramNames, properties, privateMethods);
        ctx.slotsReadByPosition = popsSlots(method, privateMethods);
        ctx.scriptLevelCodeSeparator = scriptLevelCodeSeparator;

        // W3 / BoolBamboozle: a public method's `boolean` parameters arrive from
        // the unlocking script as arbitrary bytes. Pin each of them to the ABI
        // domain {empty, 0x01} before a single body opcode runs — see
        // emitBooleanParamGate. Constructor args are baked into the locking
        // script by the assembler, never pushed by a spender, so only public
        // methods need the gate.
        //
        // #180 / #213: likewise pin each fixed-width parameter to its declared
        // width (see emitFixedWidthParamGate / paramNeedsWidthGate). One loop,
        // in declaration order, so every tier and the Lean model agree on the
        // order.
        if (method.isPublic()) {
            for (AnfParam p : method.params()) {
                if ("boolean".equals(p.type())) {
                    ctx.emitBooleanParamGate(p.name());
                } else if (paramNeedsWidthGate(p.name(), p.type(), method, privateMethods)) {
                    ctx.emitFixedWidthParamGate(p.name(), p.type());
                }
            }
        }

        // F-0048: only a method holding a recordable call pays for the walk
        // (helpers are not searched: a call there is never recorded).
        if (someReachableBinding(method.body(), null, new java.util.HashSet<>(), StackLower::isGetStateScript)) {
            recordConsumableStateProps(method.body(), new java.util.HashSet<>(), properties,
                privateMethods == null ? Map.of() : privateMethods, ctx.gssConsumable);
        }
        ctx.lowerBindings(method.body(), method.isPublic());

        // Strip excess stack items below the top-of-stack boolean (CLEANSTACK).
        // Excess items can come from deserialize_state (stateful methods reading
        // mutable fields) or from readonly-field-binding patterns in all-readonly
        // terminal methods. The depth() > 1 guard keeps this a no-op for
        // already-clean methods.
        if (method.isPublic() && ctx.sm.depth() > 1) {
            int excess = ctx.sm.depth() - 1;
            for (int i = 0; i < excess; i++) {
                ctx.emitOp(new NipOp());
                ctx.sm.removeAtDepth(1);
            }
        }

        if (ctx.maxDepth > MAX_STACK_DEPTH) {
            throw new RuntimeException("method '" + method.name()
                + "' exceeds maximum stack depth of " + MAX_STACK_DEPTH
                + " (actual: " + ctx.maxDepth + ")");
        }

        return new StackMethod(method.name(), ctx.ops, ctx.maxDepth, scriptLevelCodeSeparator);
    }

    /**
     * Recursively check whether {@code body} (and any private methods it
     * calls, transitively) contains a CheckPreimage. 2026-04-30 audit
     * finding F7: previous shallow scan missed manual checkPreimage
     * calls inside if/loop bodies and private helpers, causing stack
     * lowering to fail with `Value '_opPushTxSig' not found on stack`.
     */
    private static boolean methodUsesCheckPreimage(
            List<AnfBinding> body,
            Map<String, AnfMethod> privateMethods,
            java.util.Set<String> seen) {
        return someReachableBinding(body, privateMethods, seen, v -> v instanceof CheckPreimage);
    }

    /**
     * True when {@code pred} holds for some binding reachable from
     * {@code body} through if arms, loop bodies and (when
     * {@code privateMethods} is non-null) the bodies of called private methods
     * not in {@code seen}. N-264: an explicit work list, not recursion — a
     * chain of D helpers each calling the next under K nested ifs is D*K levels
     * deep through those edges. The answer is plain reachability, exactly what
     * the recursive walk (which pruned a method only when it was already on
     * the current call path) computed.
     */
    private static boolean someReachableBinding(
            List<AnfBinding> body,
            Map<String, AnfMethod> privateMethods,
            java.util.Set<String> seen,
            java.util.function.Predicate<AnfValue> pred) {
        java.util.Set<String> visited = new java.util.HashSet<>(seen);
        java.util.ArrayDeque<List<AnfBinding>> work = new java.util.ArrayDeque<>();
        work.push(body);
        while (!work.isEmpty()) {
            for (AnfBinding b : work.pop()) {
                AnfValue v = b.value();
                if (pred.test(v)) return true;
                if (v instanceof If iv) {
                    work.push(iv.elseBranch());
                    work.push(iv.thenBranch());
                } else if (v instanceof Loop loop) {
                    work.push(loop.body());
                } else if (v instanceof MethodCall mc && privateMethods != null) {
                    AnfMethod target = privateMethods.get(mc.method());
                    if (target != null && visited.add(target.name())) {
                        work.push(target.body());
                    }
                }
            }
        }
        return false;
    }

    /**
     * N-055: the one diagnostic all seven tiers give an {@code --ir} program
     * whose {@code method_call} reaches a private method holding an output
     * intrinsic. The source frontend inlines such helpers before ANF, so the
     * intrinsic always sits in the public method; {@code --ir} has no
     * delegation support.
     */
    static final String IR_OUTPUT_DELEGATION_ERROR =
        "output intrinsics must be called from the public method or an inlined helper; "
        + "--ir method_call delegation is not supported";

    /** True if {@code body}, at any if / loop depth, holds an output intrinsic. */
    private static boolean containsOutputIntrinsic(List<AnfBinding> body) {
        for (AnfBinding b : body) {
            AnfValue v = b.value();
            if (v instanceof AddOutput || v instanceof AddRawOutput || v instanceof AddDataOutput) return true;
            if (v instanceof If iv && (containsOutputIntrinsic(iv.thenBranch()) || containsOutputIntrinsic(iv.elseBranch()))) {
                return true;
            }
            if (v instanceof Loop l && containsOutputIntrinsic(l.body())) return true;
        }
        return false;
    }

    private static boolean methodUsesCodePart(List<AnfBinding> body) {
        for (AnfBinding b : body) {
            AnfValue v = b.value();
            if (v instanceof AddOutput || v instanceof AddRawOutput || v instanceof AddDataOutput) return true;
            if (v instanceof Call c && ("computeStateOutput".equals(c.func()) || "computeStateOutputHash".equals(c.func()))) {
                return true;
            }
            if (v instanceof If iv) {
                if (methodUsesCodePart(iv.thenBranch()) || methodUsesCodePart(iv.elseBranch())) return true;
            }
            if (v instanceof Loop l && methodUsesCodePart(l.body())) return true;
        }
        return false;
    }

    /**
     * Issue #100: a terminal method that READS a mutable variable-length
     * (ByteString) state field needs {@code _codePart} on the stack so the
     * preimage-relative var-length deserialization can compute the state
     * offset. Narrowed to a live {@code load_prop} of a non-readonly ByteString
     * property: methods that only read readonly fields (baked into the locking
     * script) or fixed-size fields keep their original terminal codegen.
     *
     * <p>Deep-review finding C18: private methods are INLINED into the caller's
     * stack context, so the scan must recurse through private {@code method_call}
     * targets exactly like the sibling {@link #methodUsesCheckPreimage} does.
     * Without it a public method whose only read of a mutable ByteString field
     * happens inside a private helper never gets {@code _codePart}, the
     * var-length deserialization is skipped, and the {@code load_prop} silently
     * falls back to the deploy-time constant instead of the live state.
     */
    private static boolean methodReadsVarLenState(
            List<AnfBinding> body,
            java.util.Set<String> varLenProps,
            Map<String, AnfMethod> privateMethods,
            java.util.Set<String> seen) {
        return someReachableBinding(body, privateMethods, seen,
            v -> (v instanceof LoadProp lp && varLenProps.contains(lp.name()))
                // F-0048: getStateScript() reads every mutable property.
                || (!varLenProps.isEmpty() && isGetStateScript(v)));
    }

    /** True for a {@code this.getStateScript()} binding, in either ANF spelling. */
    private static boolean isGetStateScript(AnfValue v) {
        return v instanceof GetStateScript || (v instanceof MethodCall mc && "getStateScript".equals(mc.method()));
    }

    /**
     * F-0048: the mutable properties {@code bindings} read, at any if / loop
     * depth and through private helpers: a load_prop reads its property, a
     * getStateScript() reads every mutable property.
     */
    private static Set<String> stateReadsIn(
            List<AnfBinding> bindings, List<AnfProperty> properties, Map<String, AnfMethod> privateMethods) {
        List<String> mutable = new ArrayList<>();
        for (AnfProperty p : properties) if (!p.readonly()) mutable.add(p.name());
        Set<String> reads = new java.util.HashSet<>();
        someReachableBinding(bindings, privateMethods, new java.util.HashSet<>(), v -> {
            if (isGetStateScript(v)) reads.addAll(mutable);
            else if (v instanceof LoadProp lp && mutable.contains(lp.name())) reads.add(lp.name());
            return false;
        });
        return reads;
    }

    /**
     * F-0048: which mutable-property slots each getStateScript() may CONSUME.
     * Recorded only for a call in the method body or an if arm of it (any
     * depth): there "later" is well defined, and a property no later binding
     * reads ({@code readAfter} carries what the enclosing scopes read after the
     * arm) is consumed exactly as before. A call in a loop body runs again on
     * the next iteration and a call in a private helper can be inlined at
     * several sites, so those are not recorded and copy every slot; the
     * leftover slots are removed by the method's final cleanup.
     */
    private static void recordConsumableStateProps(
            List<AnfBinding> bindings, Set<String> readAfter, List<AnfProperty> properties,
            Map<String, AnfMethod> privateMethods, Map<AnfValue, Set<String>> out) {
        Set<String> after = new java.util.HashSet<>(readAfter);
        for (int i = bindings.size() - 1; i >= 0; i--) {
            AnfValue v = bindings.get(i).value();
            if (isGetStateScript(v)) {
                Set<String> consumable = new java.util.HashSet<>();
                for (AnfProperty p : properties) {
                    if (!p.readonly() && !after.contains(p.name())) consumable.add(p.name());
                }
                out.put(v, consumable);
            } else if (v instanceof If iv) {
                recordConsumableStateProps(iv.thenBranch(), after, properties, privateMethods, out);
                recordConsumableStateProps(iv.elseBranch(), after, properties, privateMethods, out);
            }
            after.addAll(stateReadsIn(List.of(bindings.get(i)), properties, privateMethods));
        }
    }

    // ------------------------------------------------------------------
    // N-264: iterative lowering
    // ------------------------------------------------------------------

    /**
     * A suspended step of the lowering. {@link #step} runs the task until it
     * either finishes ({@code null}) or needs a nested body lowered first: it
     * then returns that child task and is stepped again once the child is
     * done. {@code lowerBindings}, {@code lowerIf}, {@code lowerLoop} and
     * {@code inlineMethodCall} are such tasks; each place one used to CALL
     * another (an if's two arms, a loop body, an inlined private method's
     * body) now RETURNS the child instead, and {@link #runLowerTasks} keeps
     * the suspended parents on an explicit heap stack.
     *
     * <p>Why: private methods are inlined at every call site, so F-213's
     * per-method nesting bound (128) and N-180's call-depth bound (128)
     * compose multiplicatively — a chain of D helpers that each call the next
     * under K nested ifs is D*K nested ifs here, and the recursive lowering
     * threw StackOverflowError at D=16 x 120 (user decision R106: lower
     * iteratively). Every statement runs in the same order, against the same
     * state, as in the recursive version, so the emitted ops are unchanged.
     * An exception abandons the whole method's lowering, as before.
     */
    interface LowerTask {
        LowerTask step();
    }

    /** Run {@code root} and every child it returns, depth-first, on an explicit stack. */
    static void runLowerTasks(LowerTask root) {
        java.util.ArrayDeque<LowerTask> stack = new java.util.ArrayDeque<>();
        stack.push(root);
        while (!stack.isEmpty()) {
            LowerTask child = stack.peek().step();
            if (child == null) {
                stack.pop();
            } else {
                stack.push(child);
            }
        }
    }

    // ------------------------------------------------------------------
    // LoweringContext
    // ------------------------------------------------------------------

    static final class LoweringContext {
        final StackMap sm;
        final List<StackOp> ops = new ArrayList<>();
        int maxDepth;
        final List<AnfProperty> properties;
        Map<String, AnfMethod> privateMethods = new HashMap<>();
        Map<String, Boolean> localBindings = new HashMap<>();
        Set<String> outerProtectedRefs;
        /**
         * Memo for {@link #helperOuterReads}, per private method name; shared
         * by every branch-arm context of one contract (like privateMethods).
         */
        Map<String, Set<String>> helperReadsMemo = new HashMap<>();
        /**
         * F-0048: for each getStateScript() in the method body or an if arm of
         * it (keyed by the ANF value's identity: records compare by value), the
         * mutable properties it may CONSUME, those no later binding reads.
         * Shared by every arm context. A call not in the map (loop body,
         * inlined helper) copies every slot.
         */
        Map<AnfValue, Set<String>> gssConsumable = new java.util.IdentityHashMap<>();
        boolean insideBranch;
        /**
         * F-0130: also set on the arms of an {@code if} without results that is nested
         * in such an arm (its own, empty, results apply).
         *
         * F-0130: set on the arm of an {@code if} that declares results. Null
         * everywhere else, and while an inlined helper's body is lowered. See
         * {@link #dropRebindPredecessors}.
         */
        DeclaredArm declaredArm;
        /**
         * F-0130: true while an inlined helper's body is lowered, and in every
         * arm context created under it. An {@code if} there never sets
         * {@code declaredArm}: the helper's bindings are numbered from
         * {@code t0} again, so a name its loop body binds can also name a slot
         * of the CALLER that is live across the call.
         */
        boolean inInlinedHelper;
        /**
         * True when the public method being lowered reaches an {@code asm()}
         * span that pops slots ({@code raw_script} with {@code in_arity} above
         * 0), in every arm context too. Such a span finds its operands by
         * position, so an inlined helper may leave only its result. See
         * {@link #dropHelperLeftovers}.
         */
        boolean slotsReadByPosition;
        /**
         * Names of slots that hold an output of an {@code asm()} span, in the
         * method being lowered. A call or an {@code if} whose result is such a
         * slot adds its own name, so the output is still known after it was
         * renamed.
         */
        Set<String> spanOutputs = new java.util.HashSet<>();
        /**
         * Names of the slots that {@code asm()} spans popped in this context,
         * without the own slots of inlined helpers. {@code lowerIf} keeps those
         * the arm inherited.
         */
        final List<String> spanPops = new ArrayList<>();
        /**
         * While helpers are inlined in this context: the name a slot had in the
         * body the context lowers, or "" for a slot that one of the helpers owns.
         * A name that is not in the map stands for itself.
         */
        Map<String, String> slotOrigins = Map.of();
        /** How many outputs of {@code asm()} spans helpers left; numbers the next one. */
        int helperOutputs = 0;
        /**
         * F-0032: enclosing-loop locals whose value at the end of the sequence
         * being lowered is read again, by the next lap or after the loop. The
         * last-use map does not say so for a name the sequence does not read
         * last, so {@code lowerIf} checks this map before it lets a stale copy
         * of such a name win. Emits nothing.
         */
        Map<String, Integer> liveAtEnd = Map.of();
        /** In an {@code if} arm: how often the parent held each name when the arm began. */
        Map<String, Integer> parentCounts = Map.of();
        /**
         * R-010, contract-level: true when ANY public method of this contract
         * authenticates a {@code _codePart} witness, in which case the emitter
         * puts a single OP_CODESEPARATOR at offset 1 of the locking script and
         * {@link #lowerCheckPreimage} emits none of its own.
         */
        boolean scriptLevelCodeSeparator;
        /**
         * Method params whose names collide with a MUTABLE property. Maps the
         * param name to the reserved stack-slot name its witness value lives
         * under, so {@code lowerLoadParam} reads the param and not the
         * same-named deserialized property slot (issue #130). Empty for the
         * common no-collision case (byte-identical output).
         */
        Map<String, String> renamedParams = new HashMap<>();
        // Element counts for array_literal bindings (used by checkMultiSig).
        Map<String, Integer> arrayLengths = new HashMap<>();
        // Element refs for array_literal bindings (used by checkMultiSig).
        Map<String, List<String>> arrayElements = new HashMap<>();
        // GAP-002: current AnfBinding's sourceLoc, threaded onto every
        // StackOp emitted while that binding lowers. The Emit pass walks
        // op.sourceLoc() to build the artifact's sourceMap.
        runar.compiler.ir.ast.SourceLocation currentSourceLoc;

        LoweringContext(List<String> params, List<AnfProperty> properties) {
            this.sm = new StackMap(params);
            this.properties = properties;

            // Issue #130 (stack layer): a method param whose name collides with
            // a MUTABLE property gets a duplicate stackMap slot once
            // `deserialize_state` pushes that property under the same name. Name
            // lookups resolve to the shallowest match (the deserialized
            // property), so `load_param` would read the stale on-chain state
            // instead of the witness value. Rename the colliding param's slot to
            // a reserved, collision-proof name up front and remember the mapping
            // so `lowerLoadParam` targets the real param slot. Only mutable
            // properties are deserialized onto the stack, so readonly shadows
            // (handled purely by ANF resolution) never enter this map, and
            // non-colliding contracts get an empty map — byte-identical output.
            if (params != null && properties != null) {
                Set<String> mutablePropNames = new java.util.HashSet<>();
                for (AnfProperty p : properties) {
                    if (!p.readonly()) mutablePropNames.add(p.name());
                }
                for (String name : params) {
                    if (name != null && mutablePropNames.contains(name)) {
                        String renamed = "__param_" + name;
                        sm.renameAtDepth(sm.findDepth(name), renamed);
                        renamedParams.put(name, renamed);
                    }
                }
            }

            trackDepth();
        }

        LoweringContext(List<String> params, List<AnfProperty> properties, Map<String, AnfMethod> privateMethods) {
            this(params, properties);
            this.privateMethods = privateMethods;
        }

        void trackDepth() {
            if (sm.depth() > maxDepth) maxDepth = sm.depth();
        }

        /** The caller-scope slots {@code method} reads (see {@link #helperOuterReads}). */
        Set<String> helperReads(AnfMethod method) {
            Set<String> props = new java.util.HashSet<>();
            if (properties != null) for (AnfProperty p : properties) props.add(p.name());
            return helperOuterReads(method, privateMethods, props, helperReadsMemo);
        }

        /**
         * A {@code method_call} to a private method at binding {@code i}
         * (anywhere inside it, if arms and loop bodies included) is a use, at
         * {@code i}, of every caller-scope slot the helper reads, so the caller
         * keeps that slot on the stack through the call. Only ever moves a last
         * use LATER, and only for a slot a helper reads. Mirrors
         * extendLastUsesForHelpers.
         */
        void extendLastUsesForHelpers(List<AnfBinding> bindings, Map<String, Integer> lastUses) {
            // N-264: an explicit work list over the nesting, not recursion.
            for (int i = 0; i < bindings.size(); i++) {
                java.util.ArrayDeque<AnfValue> work = new java.util.ArrayDeque<>();
                work.push(bindings.get(i).value());
                while (!work.isEmpty()) {
                    AnfValue v = work.pop();
                    if (v instanceof MethodCall mc) {
                        AnfMethod callee = privateMethods.get(mc.method());
                        if (callee == null) continue;
                        for (String n : helperReads(callee)) {
                            Integer last = lastUses.get(n);
                            if (last == null || last < i) lastUses.put(n, i);
                        }
                    } else if (v instanceof If iff) {
                        if (iff.thenBranch() != null) for (AnfBinding b : iff.thenBranch()) work.push(b.value());
                        if (iff.elseBranch() != null) for (AnfBinding b : iff.elseBranch()) work.push(b.value());
                    } else if (v instanceof Loop lp) {
                        if (lp.body() != null) for (AnfBinding b : lp.body()) work.push(b.value());
                    }
                }
            }
        }

        void emitOp(StackOp op) {
            // GAP-002: re-stamp the op with the current source loc so the
            // Emit pass can read it back. Only re-stamp ops that don't
            // already carry one (e.g. those produced by upstream passes
            // before this LoweringContext was active).
            ops.add(stampSourceLoc(op, currentSourceLoc));
            trackDepth();
        }

        private static runar.compiler.ir.stack.StackOp stampSourceLoc(
            runar.compiler.ir.stack.StackOp op,
            runar.compiler.ir.ast.SourceLocation loc
        ) {
            if (loc == null) return op;
            runar.compiler.ir.stack.StackSourceLoc sl =
                new runar.compiler.ir.stack.StackSourceLoc(loc.file(), loc.line(), loc.column());
            if (op instanceof runar.compiler.ir.stack.OpcodeOp o) {
                if (o.sourceLoc() != null) return o;
                return new runar.compiler.ir.stack.OpcodeOp(o.code(), sl);
            }
            if (op instanceof runar.compiler.ir.stack.DupOp d) {
                if (d.sourceLoc() != null) return d;
                return new runar.compiler.ir.stack.DupOp(sl);
            }
            if (op instanceof runar.compiler.ir.stack.SwapOp d) {
                if (d.sourceLoc() != null) return d;
                return new runar.compiler.ir.stack.SwapOp(sl);
            }
            if (op instanceof runar.compiler.ir.stack.DropOp d) {
                if (d.sourceLoc() != null) return d;
                return new runar.compiler.ir.stack.DropOp(sl);
            }
            if (op instanceof runar.compiler.ir.stack.NipOp d) {
                if (d.sourceLoc() != null) return d;
                return new runar.compiler.ir.stack.NipOp(sl);
            }
            if (op instanceof runar.compiler.ir.stack.OverOp d) {
                if (d.sourceLoc() != null) return d;
                return new runar.compiler.ir.stack.OverOp(sl);
            }
            if (op instanceof runar.compiler.ir.stack.RotOp d) {
                if (d.sourceLoc() != null) return d;
                return new runar.compiler.ir.stack.RotOp(sl);
            }
            if (op instanceof runar.compiler.ir.stack.TuckOp d) {
                if (d.sourceLoc() != null) return d;
                return new runar.compiler.ir.stack.TuckOp(sl);
            }
            if (op instanceof runar.compiler.ir.stack.PushOp p) {
                if (p.sourceLoc() != null) return p;
                return new runar.compiler.ir.stack.PushOp(p.value(), sl);
            }
            if (op instanceof runar.compiler.ir.stack.PickOp p) {
                if (p.sourceLoc() != null) return p;
                return new runar.compiler.ir.stack.PickOp(p.depth(), sl);
            }
            if (op instanceof runar.compiler.ir.stack.RollOp p) {
                if (p.sourceLoc() != null) return p;
                return new runar.compiler.ir.stack.RollOp(p.depth(), sl);
            }
            if (op instanceof runar.compiler.ir.stack.IfOp i) {
                if (i.sourceLoc() != null) return i;
                return new runar.compiler.ir.stack.IfOp(i.thenBranch(), i.elseBranch(), sl);
            }
            if (op instanceof runar.compiler.ir.stack.PlaceholderOp p) {
                if (p.sourceLoc() != null) return p;
                return new runar.compiler.ir.stack.PlaceholderOp(p.paramIndex(), p.paramName(), sl);
            }
            if (op instanceof runar.compiler.ir.stack.PushCodeSepIndexOp p) {
                if (p.sourceLoc() != null) return p;
                return new runar.compiler.ir.stack.PushCodeSepIndexOp(sl);
            }
            if (op instanceof VerifyCodePartLenOp v) {
                // Mutable op: stamp in place (as the TS tier does) so
                // pinCodePartLength's later in-place resolve reaches the very
                // instance the method's op list holds.
                if (v.sourceLoc() == null) v.setSourceLoc(sl);
                return v;
            }
            if (op instanceof runar.compiler.ir.stack.RawBytesOp r) {
                // F-316: a raw_script span (asm({...})) is stamped like every
                // other op, matching the TS reference's generic emitOp.
                if (r.sourceLoc() != null) return r;
                return new runar.compiler.ir.stack.RawBytesOp(r.bytes(), r.inArity(), r.outArity(), sl);
            }
            return op;
        }

        LoweringContext subContext() {
            LoweringContext c = new LoweringContext(null, properties);
            c.sm.slots.addAll(this.sm.slots);
            c.privateMethods = this.privateMethods;
            c.helperReadsMemo = this.helperReadsMemo; // shared: one contract
            c.gssConsumable = this.gssConsumable; // F-0048
            c.slotsReadByPosition = this.slotsReadByPosition;
            c.helperOutputs = this.helperOutputs;
            // Issue #130: a `load_param` for a shadowed param inside a branch
            // body must resolve to the same reserved renamed slot the parent set
            // up (the parent copied its renamed slot names into c.sm above).
            c.renamedParams = this.renamedParams;
            // R-010: branch arms lower in a FRESH context, so the contract-level
            // OP_CODESEPARATOR decision has to be carried in explicitly. Without
            // this a checkPreimage inside an if-branch emits a stray per-method
            // separator, which executes AFTER the script-level one and
            // re-narrows scriptCode.
            c.scriptLevelCodeSeparator = this.scriptLevelCodeSeparator;
            // F-081: an array declared before the `if` is visible in the arm,
            // and `checkMultiSig(sigs, pks)` there needs its element refs; a
            // fresh context had none and threw "array_literal metadata
            // missing". Copies, so an arm-local array does not leak out.
            for (Map.Entry<String, List<String>> e : this.arrayElements.entrySet()) {
                c.arrayElements.put(e.getKey(), new ArrayList<>(e.getValue()));
            }
            c.arrayLengths.putAll(this.arrayLengths);
            // GAP-002 / N-158: an arm starts with NO loc, as in TS. Each arm
            // binding stamps its own; ops no arm statement owns (merge
            // results, residue drains) stay unmapped instead of being
            // attributed to the enclosing `if` line.
            c.currentSourceLoc = null;
            return c;
        }

        // ---------------- bring_to_top ----------------

        /**
         * W3 / BoolBamboozle — enforce the {@code boolean} ABI domain on-chain.
         *
         * <p>The source type {@code boolean} denotes {true, false}, but a
         * witness item is arbitrary bytes. Nothing used to check the domain,
         * and comparisons lower to OP_NUMEQUAL, so a raw spender pushing OP_2
         * matched neither {@code === true} nor {@code === false}: an
         * exhaustive-looking two-arm split took NEITHER arm and every guard
         * inside both arms was skipped.
         *
         * <p>Emitted once per {@code boolean} parameter of a PUBLIC method, at
         * the unlocking boundary, before any of the method body runs. Private
         * helpers inherit the guarantee because their arguments come from an
         * already-gated caller.
         *
         * <pre>
         * &lt;copy of param&gt;  OP_DUP OP_0 OP_EQUAL OP_SWAP OP_1 OP_EQUAL
         *                  OP_BOOLOR OP_VERIFY
         * </pre>
         *
         * <p>OP_EQUAL (bytewise), not OP_NUMEQUAL: the ABI encoding is exactly
         * the empty item or {0x01}, so non-minimal spellings of 0/1 are
         * rejected too, and an over-long witness item fails cleanly instead of
         * overflowing the script-number decoder.
         *
         * <p>Deliberately NOT OP_0NOTEQUAL: canonicalising to truthiness would
         * map 2 onto true and silently run an arm the author never authorised.
         *
         * <p>Net stack effect is zero.
         */
        void emitBooleanParamGate(String name) {
            String slot = renamedParams.getOrDefault(name, name);

            // Copy of the witness value on top; the original stays in its slot.
            bringToTop(slot, false);

            emitOp(new DupOp());
            sm.dup();

            emitOp(new PushOp(PushValue.of(0)));
            sm.push("");
            emitOp(new OpcodeOp("OP_EQUAL"));
            sm.pop();
            sm.pop();
            sm.push(""); // isFalse

            emitOp(new SwapOp());
            sm.swap();

            emitOp(new PushOp(PushValue.of(1)));
            sm.push("");
            emitOp(new OpcodeOp("OP_EQUAL"));
            sm.pop();
            sm.pop();
            sm.push(""); // isTrue

            emitOp(new OpcodeOp("OP_BOOLOR"));
            sm.pop();
            sm.pop();
            sm.push("");

            emitOp(new OpcodeOp("OP_VERIFY"));
            sm.pop();

            trackDepth();
        }

        /**
         * #180 / #213 — enforce a fixed-width parameter's declared width
         * on-chain.
         *
         * <p>A public method's witness items are arbitrary bytes. A
         * {@code Point} / {@code Sha256} / {@code Ripemd160} / ... parameter
         * that the body splices into a script ({@code cat} into
         * {@code addRawOutput}, a state write, the change output) could
         * otherwise carry extra bytes, opcodes included. The compiler-injected
         * {@code _changePKH} (Ripemd160) is such a parameter: without the gate
         * a spender extended it so the covenant's change output serialised as
         * the change output followed by an extra output of the spender's
         * choosing (#213).
         *
         * <p>Emitted at the unlocking boundary for each parameter
         * {@link StackLower#paramNeedsWidthGate} selects, in declaration order
         * together with the boolean gate:
         *
         * <pre>
         *   &lt;copy of param&gt;  OP_SIZE &lt;width&gt; OP_NUMEQUALVERIFY  OP_DROP
         * </pre>
         *
         * <p>Net stack effect is zero.
         */
        void emitFixedWidthParamGate(String name, String type) {
            String slot = renamedParams.getOrDefault(name, name);
            bringToTop(slot, false);
            emitFixedWidthCheck(type);
            emitOp(new DropOp());
            sm.pop();
            trackDepth();
        }

        void bringToTop(String name, boolean consume) {
            int depth = sm.findDepth(name);
            if (depth < 0) throw new RuntimeException("value '" + name + "' not found on stack");

            if (depth == 0) {
                if (!consume) {
                    emitOp(new DupOp());
                    sm.dup();
                }
                return;
            }

            if (depth == 1 && consume) {
                emitOp(new SwapOp());
                sm.swap();
                return;
            }

            if (consume) {
                if (depth == 2) {
                    emitOp(new RotOp());
                    String removed = sm.removeAtDepth(2);
                    sm.push(removed);
                } else {
                    emitOp(new PushOp(PushValue.of(depth)));
                    sm.push("");
                    emitOp(new RollOp(depth));
                    sm.pop();
                    String rolled = sm.removeAtDepth(depth);
                    sm.push(rolled);
                }
            } else {
                if (depth == 1) {
                    emitOp(new OverOp());
                    String picked = sm.peekAtDepth(1);
                    sm.push(picked);
                } else {
                    emitOp(new PushOp(PushValue.of(depth)));
                    sm.push("");
                    emitOp(new PickOp(depth));
                    sm.pop();
                    String picked = sm.peekAtDepth(depth);
                    sm.push(picked);
                }
            }
            trackDepth();
        }

        /**
         * Drain branch-private residue from below TOS at the end of a branch
         * body, so both branches converge to a layout the parent stack model
         * can faithfully describe before OP_ENDIF (issue #36).
         *
         * A slot is residue when its name is NOT in {@code preIfNames} (the
         * snapshot of the parent's named slots taken before the branch ran).
         * This catches both anonymous slots (empty-named, pushed by intrinsics
         * like substr's OP_SPLIT residue) and named branch-local bindings that
         * lingered past their last-use (e.g. dead-code load_const intermediates
         * the optimizer didn't fold). Slots whose name was already in
         * {@code preIfNames} are kept. Process deepest-first so removing a
         * deeper slot doesn't shift a shallower slot's depth-from-top.
         */
        /** Whether the slot {@code name} holds an output of an {@code asm()} span. */
        boolean isSpanOutput(String name) {
            return name != null && (name.endsWith(SPAN_OUTPUT_SUFFIX) || spanOutputs.contains(name));
        }

        /** Whether the top slot, the result an {@code if} arm or a helper leaves, is a span output. */
        boolean leavesSpanOutput() {
            return sm.depth() > 0 && isSpanOutput(sm.peekAtDepth(0));
        }

        /** An {@code asm()} span popped the slot {@code name}. */
        void noteSpanPop(String name) {
            String n = name == null ? "" : name;
            String origin = slotOrigins.getOrDefault(n, n);
            if (n.isEmpty() || !origin.isEmpty()) spanPops.add(origin);
        }

        /** What an arm's {@code asm()} spans do to the stack of the enclosing scope. */
        record SpanEffect(List<String> pops, int outputs) {}

        /**
         * An arm of an {@code if} in a method whose slots are read by position:
         * the slots of the enclosing scope ({@code parent}) that its {@code asm()}
         * spans popped, sorted, and how many span outputs it leaves.
         */
        SpanEffect armSpanEffect(StackMap parent) {
            List<String> pops = new ArrayList<>();
            for (String n : spanPops) {
                if (n.isEmpty() ? parent.slots.stream().anyMatch(s -> s == null || s.isEmpty()) : parent.has(n)) pops.add(n);
            }
            java.util.Collections.sort(pops);
            int outputs = 0;
            for (String n : new java.util.HashSet<>(sm.slots)) {
                if (isSpanOutput(n)) outputs += Math.max(0, sm.count(n) - parent.count(n));
            }
            return new SpanEffect(pops, outputs);
        }

        /**
         * OP_ENDIF needs the same slots from both arms. Where only one arm has an
         * {@code asm()} span that pops a slot of the enclosing scope or leaves an
         * output, the other would have to drop that slot or push a made-up
         * output, and the next span would pop a value the source never put there.
         * Refuse instead.
         */
        void refuseUnequalSpanEffects(LoweringContext thenCtx, LoweringContext elseCtx) {
            SpanEffect a = thenCtx.armSpanEffect(sm);
            SpanEffect b = elseCtx.armSpanEffect(sm);
            if (a.outputs() > 1 || b.outputs() > 1) throw new RuntimeException(ARM_OUTPUT_MESSAGE);
            if (!a.equals(b)) {
                throw new RuntimeException(
                    "the arms of an `if` have asm() spans with different effects on the stack: only one arm "
                    + "leaves an output, or the arms pop different slots of the enclosing scope (a missing `else` "
                    + "counts as an arm that does neither). The other path would get an operand the source does "
                    + "not have. Give both arms spans with the same effect, or move the span out of the `if`.");
            }
            for (String n : thenCtx.spanPops) noteSpanPop(n);
            helperOutputs = Math.max(thenCtx.helperOutputs, elseCtx.helperOutputs);
        }

        /**
         * Drop what an inlined helper leaves on the stack besides its result:
         * an unread parameter or local. Everywhere else the method epilogue
         * removes it, but an {@code asm()} span in the caller would pop it as if
         * it were a value the caller computed. The outputs of a span in the
         * helper stay: leaving them there is what the span declares.
         *
         * <p>{@code callerSlots} are the slots below the helper's arguments when
         * its body started. The body can consume some of them; what is left of
         * them is still at the bottom, in the same order.
         */
        void dropHelperLeftovers(List<String> callerSlots, boolean resultOnTop) {
            List<String> slots = new ArrayList<>(sm.slots);
            int own = 0;
            for (int c = 0; own < slots.size(); own++) {
                while (c < callerSlots.size() && !java.util.Objects.equals(callerSlots.get(c), slots.get(own))) c++;
                if (c >= callerSlots.size()) break;
                c++;
            }
            int end = slots.size() - (resultOnTop ? 1 : 0);
            for (int i = own; i < end; i++) {
                int depth = slots.size() - 1 - i;
                String n = slots.get(i) == null ? "" : slots.get(i);
                if (n.endsWith(SPAN_OUTPUT_SUFFIX)) continue;
                if (isSpanOutput(n)) {
                    sm.renameAtDepth(depth, n + "#" + ++helperOutputs + SPAN_OUTPUT_SUFFIX);
                } else {
                    dropSlotAtDepth(depth);
                }
            }
        }

        /**
         * The call or {@code if} {@code b} has just been lowered as a statement: refuse it when it
         * left a value on top that nothing reads (a returned value that is not used, or
         * the last local of a helper or an arm; ANF cannot tell the two apart). An {@code asm()}
         * span would pop it as an operand. An output of a span is meant to stay.
         */
        void refuseUnreadResult(AnfBinding b, Map<String, Integer> lastUses) {
            if (!slotsReadByPosition || !(b.value() instanceof MethodCall || b.value() instanceof If)) return;
            if (lastUses.containsKey(b.name()) || sm.depth() == 0 || !b.name().equals(sm.peekAtDepth(0))) return;
            if (leavesSpanOutput()) return;
            throw new RuntimeException(
                "nothing reads the value that a call or an `if` leaves here, and an asm() span in this method "
                + "pops its operands by position, so it could pop that value. To pass it to the span, assign it: "
                + "`const v = this.f(x);`. If not, remove the local that the called method or the arm ends with.");
        }

        /** The names of the slots of {@code c} above depth {@code base}, top first. */
        static List<String> slotsAbove(LoweringContext c, int base) {
            List<String> names = new ArrayList<>();
            for (int d = 0; d < c.sm.depth() - base; d++) {
                String n = c.sm.peekAtDepth(d);
                names.add(n == null ? "" : n);
            }
            return names;
        }

        /** Physically remove the stack slot {@code depth} places below the top. */
        void dropSlotAtDepth(int depth) {
            if (depth == 0) {
                emitOp(new DropOp());
                sm.pop();
                return;
            }
            if (depth == 1) {
                emitOp(new NipOp());
                sm.removeAtDepth(1);
                return;
            }
            emitOp(new PushOp(PushValue.of(depth)));
            sm.push("");
            emitOp(new RollOp(depth));
            sm.pop();
            String rolled = sm.removeAtDepth(depth);
            sm.push(rolled);
            emitOp(new DropOp());
            sm.pop();
        }

        void drainBranchPrivateResidue(Set<String> preIfNames) {
            List<Integer> drainDepths = new ArrayList<>();
            for (int d = 1; d < sm.depth(); d++) {
                String name = sm.peekAtDepth(d);
                if (name == null || name.isEmpty()) {
                    drainDepths.add(d);
                } else if (!preIfNames.contains(name)) {
                    drainDepths.add(d);
                }
            }
            if (drainDepths.isEmpty()) return;
            if (slotsReadByPosition && drainDepths.stream().anyMatch(d -> isSpanOutput(sm.peekAtDepth(d)))) {
                throw new RuntimeException(ARM_OUTPUT_MESSAGE);
            }
            drainDepths.sort((a, b) -> b - a);
            for (int depth : drainDepths) {
                if (depth == 1) {
                    emitOp(new NipOp());
                    sm.removeAtDepth(1);
                } else {
                    emitOp(new PushOp(PushValue.of(depth)));
                    sm.push("");
                    emitOp(new RollOp(depth));
                    sm.pop();
                    String rolled = sm.removeAtDepth(depth);
                    sm.push(rolled);
                    emitOp(new DropOp());
                    sm.pop();
                }
            }
        }

        /**
         * F-0130: a loop body in the arm of an {@code if} that declares results
         * has just bound {@code name}. When {@code name} is an enclosing name
         * that is not one of those results, drop the slots it supersedes, so
         * the arm goes on holding the name exactly as often as the parent does,
         * the new value on top.
         *
         * <p>An arm rebinds such a name in place when the rebinding consumes
         * the old slot. A loop body often cannot: a local it rebinds and reads
         * back ({@code acc += 1n; b = acc;}) is loop-carried, so the old slot
         * is COPIED, and a plain assignment ({@code x = i;}) never reads the old
         * slot at all. The arm then held the name once more than the parent,
         * the live value on top of the stale one. {@code inheritedSlots}
         * matches a name's DEEPEST occurrences to the parent, so the trim to
         * the declared results kept the stale slot and dropped the live one,
         * and everything after the {@code if} read the pre-{@code if} value: a
         * script that accepts what the source rejects, byte-identical in all
         * seven tiers.
         *
         * <p>Done here, at the rebinding, because this is the one place the new
         * slot is known to BE that name's new value: a block-scoped shadow has
         * its own ANF name ({@code x@1}), and an inlined helper's parameters
         * and locals, which can share a caller's name, are lowered with
         * {@code declaredArm} cleared (and an {@code if} inside the helper
         * never sets it, see {@code inInlinedHelper}). Dropping the extra same-named slots at
         * the end of the arm instead cannot tell a rebinding from such a helper
         * leftover.
         *
         * <p>Emits nothing outside such an arm, for a result, or for a name the
         * arm still holds no more often than the parent.
         */
        void dropRebindPredecessors(String name) {
            DeclaredArm arm = declaredArm;
            if (arm == null || arm.results().contains(name)) return;
            int held = arm.parentCounts().getOrDefault(name, 0);
            if (held == 0) return;
            dropSupersededSlots(name, held);
        }

        /**
         * {@code name} has just been bound, on top of the stack: drop the slots
         * under it that carry the same name, shallowest first, until
         * {@code held} are left. Emits nothing when {@code name} is not on top.
         */
        void dropSupersededSlots(String name, int held) {
            if (sm.depth() == 0 || !name.equals(sm.peekAtDepth(0))) return;
            while (true) {
                int count = 0;
                int predecessor = -1;
                for (int d = 0; d < sm.depth(); d++) {
                    if (!name.equals(sm.peekAtDepth(d))) continue;
                    count++;
                    if (count == 2) predecessor = d;
                }
                if (count <= held) return;
                dropSlotAtDepth(predecessor);
            }
        }

        /**
         * The slots this arm inherited from the parent, as arm stack indices
         * (bottom = 0) in the arm's current order. A slot is matched to the
         * parent by name and multiplicity: for each name, the deepest
         * {@code min(parent count, arm count)} occurrences. Everything else the
         * arm holds (its results, a rebound local's new value) is not inherited.
         */
        List<Integer> inheritedSlots(StackMap parent) {
            Map<String, Integer> parentCounts = parent.nameCounts();
            Map<String, Integer> seen = new HashMap<>();
            List<Integer> inherited = new ArrayList<>();
            for (int i = 0; i < sm.slots.size(); i++) {
                String n = sm.slots.get(i);
                if (n == null || n.isEmpty()) continue;
                int k = seen.getOrDefault(n, 0);
                seen.put(n, k + 1);
                if (k < parentCounts.getOrDefault(n, 0)) inherited.add(i);
            }
            return inherited;
        }

        /**
         * The parent's order for the slots this arm inherited: the parent's
         * named slots, bottom first, keeping for each name only its deepest
         * occurrences, as many as the arm inherited. Phase 2 drops the
         * SHALLOWEST occurrence of a name a sibling consumed, and the post-ENDIF
         * reconcile removes the parent's shallowest occurrence, so this is
         * exactly the order the parent goes on modelling after OP_ENDIF.
         */
        List<String> parentOrder(StackMap parent) {
            Map<String, Integer> want = new HashMap<>();
            for (int i : inheritedSlots(parent)) want.merge(sm.slots.get(i), 1, Integer::sum);
            List<String> order = new ArrayList<>();
            for (String n : parent.slots) {
                if (n == null || n.isEmpty()) continue;
                int left = want.getOrDefault(n, 0);
                if (left > 0) {
                    order.add(n);
                    want.put(n, left - 1);
                }
            }
            return order;
        }

        /**
         * The arm slots to roll to the top, in turn, so that the inherited
         * slots stand in {@code order} (names, bottom first) with everything
         * else above them in its current order. The longest run at the bottom
         * already in place stays. Same-named slots keep their relative order,
         * so a name held twice keeps its dead-below-live layout.
         */
        List<Integer> alignmentRolls(StackMap parent, List<String> order) {
            List<Integer> inherited = inheritedSlots(parent);
            Map<String, List<Integer>> byName = new HashMap<>();
            for (int i : inherited) {
                byName.computeIfAbsent(sm.slots.get(i), k -> new ArrayList<>()).add(i);
            }
            List<Integer> target = new ArrayList<>();
            Map<String, Integer> taken = new HashMap<>();
            for (String n : order) {
                int k = taken.getOrDefault(n, 0);
                taken.put(n, k + 1);
                target.add(byName.get(n).get(k));
            }
            Set<Integer> inSet = new HashSet<>(inherited);
            for (int i = 0; i < sm.slots.size(); i++) {
                if (!inSet.contains(i)) target.add(i);
            }
            // Slots never rolled keep their relative order and sink to the
            // bottom, so the longest increasing prefix of target stays and the
            // rest is rolled.
            int keep = 0;
            while (keep < target.size() && (keep == 0 || target.get(keep) > target.get(keep - 1))) keep++;
            return new ArrayList<>(target.subList(keep, target.size()));
        }

        /**
         * Put this arm's inherited slots in {@code order} (issue #178): see
         * {@code alignmentRolls}. Emits nothing when they already are.
         */
        void alignInheritedLayout(StackMap parent, List<String> order) {
            List<Integer> rolls = alignmentRolls(parent, order);
            for (int depth : rollSequence(sm.slots.size(), rolls)) {
                if (depth == 0) continue;
                if (depth == 1) {
                    emitOp(new SwapOp());
                    sm.swap();
                } else if (depth == 2) {
                    emitOp(new RotOp());
                    sm.push(sm.removeAtDepth(2));
                } else {
                    emitOp(new PushOp(PushValue.of(depth)));
                    sm.push("");
                    emitOp(new RollOp(depth));
                    sm.pop();
                    sm.push(sm.removeAtDepth(depth));
                }
            }
        }

        /**
         * Replay {@code rolls} (arm indices, in turn) over a stack of
         * {@code depth} slots and return the depth each one rolls from.
         */
        static List<Integer> rollSequence(int depth, List<Integer> rolls) {
            List<Integer> current = new ArrayList<>();
            for (int i = 0; i < depth; i++) current.add(i);
            List<Integer> depths = new ArrayList<>();
            for (int index : rolls) {
                int pos = current.indexOf(index);
                depths.add(current.size() - 1 - pos);
                current.remove(pos);
                current.add(index);
            }
            return depths;
        }

        boolean isLastUse(String ref, int currentIndex, Map<String, Integer> lastUses) {
            Integer last = lastUses.get(ref);
            if (last == null) return true;
            return last <= currentIndex;
        }

        /**
         * Consume-vs-copy decision for one operand of a multi-operand ANF value.
         *
         * <p>{@code operands} is the FULL operand-ref list of the value (including
         * {@code ref} itself). The load may consume (ROLL / move) the ref only when
         * this binding is the ref's last use AND the ref occurs exactly once in the
         * operand list. A ref read at more than one operand position of the same
         * value must be copied (PICK / DUP) at EVERY position: a consume-mode
         * bringToTop of a ref already on top of the stack is a no-op, so two
         * consume-mode loads of the same ref would leave a single slot for an opcode
         * that pops one item per operand (e.g. {@code t := x + x} underflowing
         * OP_ADD), or silently pair the opcode with the wrong slot. The original then
         * stays on the stack and the existing method epilogue cleans it up.
         * Unreachable from the frontend (every operand gets a fresh temp); reachable
         * via AnfLoader / CLI --ir hand-written ANF.
         */
        boolean operandConsume(String ref, List<String> operands, int currentIndex,
                               Map<String, Integer> lastUses) {
            if (!isLastUse(ref, currentIndex, lastUses)) return false;
            int occurrences = 0;
            for (String o : operands) {
                if (o.equals(ref)) occurrences++;
            }
            return occurrences <= 1;
        }

        // ---------------- lower_bindings ----------------

        void lowerBindings(List<AnfBinding> bindings, boolean terminalAssert) {
            lowerBindings(bindings, terminalAssert, null);
        }

        void lowerBindings(List<AnfBinding> bindings, boolean terminalAssert,
                           Map<String, List<String>> inheritedArrays) {
            runLowerTasks(new BindingsTask(bindings, terminalAssert, inheritedArrays));
        }

        /** {@code lowerBindings} as a resumable {@link LowerTask} (N-264). */
        final class BindingsTask implements LowerTask {
            private final List<AnfBinding> bindings;
            private final boolean terminalAssert;
            private final Map<String, List<String>> inheritedArrays;
            private boolean started;
            private Map<String, Integer> lastUses;
            private int lastAssertIdx = -1;
            private int terminalIfIdx = -1;
            private int i;
            /** The location to restore once the child task in flight is done. */
            private runar.compiler.ir.ast.SourceLocation prev;
            private boolean awaitingChild;

            BindingsTask(List<AnfBinding> bindings, boolean terminalAssert,
                         Map<String, List<String>> inheritedArrays) {
                this.bindings = bindings;
                this.terminalAssert = terminalAssert;
                this.inheritedArrays = inheritedArrays;
            }

            @Override
            public LowerTask step() {
                if (!started) {
                    started = true;
                    localBindings = new HashMap<>();
                    for (AnfBinding b : bindings) localBindings.put(b.name(), true);

                    lastUses = computeLastUses(bindings, inheritedArrays);
                    extendLastUsesForHelpers(bindings, lastUses);

                    if (outerProtectedRefs != null) {
                        for (String ref : outerProtectedRefs) {
                            lastUses.put(ref, bindings.size());
                        }
                    }

                    // Only an assert that IS the last binding may leave its value as
                    // the result (N-005): any later binding (e.g. a terminal asm()
                    // raw_script with out_arity 1) pushes its own result, the cleanup
                    // NIPs the assert's value away, and the check is never enforced.
                    // Such an assert gets OP_VERIFY.
                    if (terminalAssert && !bindings.isEmpty()) {
                        AnfBinding last = bindings.get(bindings.size() - 1);
                        if (last.value() instanceof If) {
                            terminalIfIdx = bindings.size() - 1;
                        } else if (last.value() instanceof Assert) {
                            lastAssertIdx = bindings.size() - 1;
                        }
                    }
                } else if (awaitingChild) {
                    awaitingChild = false;
                    if (i < bindings.size() - 1) refuseUnreadResult(bindings.get(i), lastUses);
                    currentSourceLoc = prev;
                    i++;
                }

                for (; i < bindings.size(); i++) {
                    AnfBinding b = bindings.get(i);
                    // GAP-002: stamp the binding's sourceLoc onto every StackOp
                    // emitted while it lowers. We deliberately keep the loc
                    // sticky AFTER the binding closes — nothing reads it until
                    // the next binding overwrites it — so peephole-survivable
                    // ops get a deterministic anchor.
                    prev = currentSourceLoc;
                    if (b.sourceLoc() != null) {
                        currentSourceLoc = b.sourceLoc();
                    }
                    LowerTask child;
                    try {
                        if (b.value() instanceof Assert a && i == lastAssertIdx) {
                            lowerAssert(a.value(), i, lastUses, true);
                            child = null;
                        } else if (b.value() instanceof If iv && i == terminalIfIdx) {
                            child = new IfTask(b.name(), iv.cond(), iv.thenBranch(), iv.elseBranch(),
                                iv.results() == null ? List.of() : iv.results(), i, lastUses, true);
                        } else {
                            child = lowerBinding(b, bindings.subList(i + 1, bindings.size()), i, lastUses);
                        }
                    } catch (RuntimeException | Error e) {
                        currentSourceLoc = prev;
                        throw e;
                    }
                    if (child != null) {
                        awaitingChild = true;
                        return child;
                    }
                    currentSourceLoc = prev;
                }
                return null;
            }
        }

        // ---------------- lower_binding dispatch ----------------

        /**
         * Lowers {@code b}, which {@code rest} follows in its sequence; for a binding that lowers a nested body (an inlined
         * private call, an if, a loop) returns the task that does so instead,
         * for the caller to run (N-264). Otherwise returns {@code null}.
         */
        LowerTask lowerBinding(AnfBinding b, List<AnfBinding> rest, int idx, Map<String, Integer> lastUses) {
            // R-144: the binding carries its own position — round-tripped
            // through the --ir JSON, so it is there even when this pass never
            // saw a source file. Published for the error path only.
            PassLocation.set(b.sourceLoc());
            String name = b.name();
            AnfValue v = b.value();
            forgetArrays(name, v instanceof ArrayLiteral || arrayElements.containsKey(refTarget(v)));

            if (v instanceof LoadParam lp) {
                lowerLoadParam(name, lp.name(), idx, lastUses);
            } else if (v instanceof LoadProp p) {
                lowerLoadProp(name, p.name());
            } else if (v instanceof LoadConst lc) {
                lowerLoadConst(name, lc, idx, lastUses);
            } else if (v instanceof BinOp bo) {
                lowerBinOp(name, bo.op(), bo.left(), bo.right(), idx, lastUses, bo.resultType());
            } else if (v instanceof UnaryOp uo) {
                lowerUnaryOp(name, uo.op(), uo.operand(), idx, lastUses);
            } else if (v instanceof Call c) {
                lowerCall(name, c.func(), c.args(), idx, lastUses);
            } else if (v instanceof MethodCall mc) {
                return lowerMethodCall(name, mc.object(), mc.method(), mc.args(), idx, lastUses, mc);
            } else if (v instanceof If iv) {
                return new IfTask(name, iv.cond(), iv.thenBranch(), iv.elseBranch(),
                    iv.results() == null ? List.of() : iv.results(), idx, lastUses, false);
            } else if (v instanceof Loop l) {
                return new LoopTask(name, l.count(), l.body(), l.iterVar(), l.start(), l.step(), idx, lastUses, rest);
            } else if (v instanceof Assert a) {
                lowerAssert(a.value(), idx, lastUses, false);
            } else if (v instanceof UpdateProp up) {
                lowerUpdateProp(up.name(), up.value(), idx, lastUses);
            } else if (v instanceof GetStateScript) {
                lowerGetStateScript(name, v);
            } else if (v instanceof CheckPreimage cp) {
                lowerCheckPreimage(name, cp.preimage(), cp.sighashFlag(), cp.bindingVariant(), idx, lastUses);
            } else if (v instanceof DeserializeState ds) {
                lowerDeserializeState(ds.preimage(), idx, lastUses);
            } else if (v instanceof AddOutput ao) {
                lowerAddOutput(name, ao.satoshis(), ao.stateValues(), ao.preimage(), idx, lastUses);
            } else if (v instanceof AddRawOutput ar) {
                lowerAddRawOutput(name, ar.satoshis(), ar.scriptBytes(), idx, lastUses);
            } else if (v instanceof AddDataOutput ad) {
                // wire shape matches add_raw_output
                lowerAddRawOutput(name, ad.satoshis(), ad.scriptBytes(), idx, lastUses);
            } else if (v instanceof ArrayLiteral al) {
                lowerArrayLiteral(name, al.elements(), idx, lastUses);
            } else if (v instanceof RawScript rs) {
                lowerRawScript(name, rs.bytes(), rs.inArity(), rs.outArity());
            } else {
                // Exhaustiveness guard. Silently skipping an unknown ANF kind
                // here would emit a script that omits the binding entirely —
                // passing type-check while producing wrong on-chain bytes.
                throw new UnknownAnfKindError(v.kind(), "stack-lower.lowerBinding");
            }
            return null;
        }

        // ---------------- load_param / load_prop / load_const ----------------

        void lowerLoadParam(String bindingName, String paramName, int idx, Map<String, Integer> lastUses) {
            // The parameter is already on the stack under its original name — or,
            // for a param that shadows a mutable property, under a reserved
            // renamed slot (issue #130) so it is not confused with the
            // deserialized property slot.
            String slotName = renamedParams.getOrDefault(paramName, paramName);
            if (sm.has(slotName)) {
                boolean isLast = isLastUse(paramName, idx, lastUses);
                bringToTop(slotName, isLast);
                sm.pop();
                sm.push(bindingName);
            } else {
                // Parameter no longer on the stack — a compiler invariant
                // violation (historically caused by unrolled loops consuming
                // outer refs; see lowerLoop). Silently emitting OP_0 here
                // produced scripts that compiled, passed the env-based
                // interpreter, and then failed on chain — fail loudly instead.
                throw new RuntimeException(
                    "Stack lowering: method parameter '" + paramName + "' is not on the stack "
                        + "at a post-consumption reference (stack: [" + sm.debugSlots() + "]). "
                        + "Refusing to emit a silent OP_0 placeholder.");
            }
        }

        void lowerLoadProp(String bindingName, String propName) {
            AnfProperty prop = null;
            for (AnfProperty p : properties) {
                if (p.name().equals(propName)) { prop = p; break; }
            }

            // N-016: only a MUTABLE property ever lives on the stack
            // (deserialize_state / update_prop). A readonly property is a
            // deploy-time constant, so a slot that merely shares its name is a
            // param, local or temp — reading it made `this.target` return
            // whatever that slot held.
            if ((prop == null || !prop.readonly()) && sm.has(propName)) {
                bringToTop(propName, false);
                sm.pop();
            } else if (prop != null && prop.initialValue() != null) {
                pushPropertyValue(prop.initialValue());
            } else {
                // Deployment-time constructor arg placeholder.
                //
                // #119 tail (H1): a property that reaches this fallback with no
                // matching constructor slot (paramIndex < 0) has no deploy-time
                // bytes of its own. The previous behaviour coerced it onto slot
                // 0, silently splicing an UNRELATED constructor argument's
                // placeholder into the locking script — a silent-wrong-code
                // path. Fail loudly instead. (A real constructor-param property
                // — readonly, or a mutable state field whose initial value is
                // spliced at deploy — is found and unaffected, so zero golden
                // churn.)
                List<String> ctorProps = new ArrayList<>();
                for (AnfProperty p : properties) {
                    if (p.initialValue() != null) continue;
                    ctorProps.add(p.name());
                }
                int paramIndex = ctorProps.indexOf(propName);
                if (paramIndex < 0) {
                    String loc = currentSourceLoc != null
                        ? " at " + currentSourceLoc.file() + ":" + currentSourceLoc.line()
                            + ":" + currentSourceLoc.column()
                        : "";
                    throw new RuntimeException(
                        "Stack lowering: property '" + propName + "'" + loc
                            + " is neither on the stack, initialized, nor a constructor "
                            + "parameter, so it has no deploy-time slot. Refusing to emit "
                            + "a placeholder for an unrelated constructor argument (slot 0). "
                            + "Known constructor-param properties: ["
                            + String.join(", ", ctorProps) + "].");
                }
                emitOp(new PlaceholderOp(paramIndex, propName));
            }
            sm.push(bindingName);
        }

        void pushPropertyValue(ConstValue v) {
            if (v instanceof BoolConst b) {
                emitOp(new PushOp(PushValue.of(b.value())));
            } else if (v instanceof BigIntConst i) {
                emitOp(new PushOp(PushValue.of(i.value())));
            } else if (v instanceof BytesConst bs) {
                emitOp(new PushOp(PushValue.ofHex(bs.hex())));
            } else {
                emitOp(new PushOp(PushValue.of(0)));
            }
        }

        void lowerLoadConst(String bindingName, LoadConst lc, int idx, Map<String, Integer> lastUses) {
            ConstValue cv = lc.value();
            if (cv instanceof BytesConst bc) {
                String raw = bc.hex();
                if (raw != null && raw.length() > 5 && raw.startsWith("@ref:")) {
                    String refName = raw.substring(5);
                    // Special case: aliasing an array_literal (metadata-only
                    // binding, not present in the stack-map). Copy the array
                    // metadata under the new binding name and emit no stack moves.
                    List<String> refElems = arrayElements.get(refName);
                    if (refElems != null) {
                        arrayElements.put(bindingName, new ArrayList<>(refElems));
                        Integer refLen = arrayLengths.get(refName);
                        if (refLen != null) arrayLengths.put(bindingName, refLen);
                        return;
                    }
                    if (sm.has(refName)) {
                        boolean consume = Boolean.TRUE.equals(localBindings.get(refName))
                            && isLastUse(refName, idx, lastUses);
                        bringToTop(refName, consume);
                        sm.pop();
                        sm.push(bindingName);
                    } else {
                        // Referenced value no longer on the stack — a compiler
                        // invariant violation (see lowerLoadParam for the
                        // loop-consumption history). Fail loudly instead of
                        // silently emitting OP_0.
                        throw new RuntimeException(
                            "Stack lowering: value '" + refName + "' referenced by '" + bindingName
                                + "' is not on the stack (stack: [" + sm.debugSlots() + "]). "
                                + "Refusing to emit a silent OP_0 placeholder.");
                    }
                    return;
                }
                if ("@this".equals(raw)) {
                    emitOp(new PushOp(PushValue.of(0)));
                    sm.push(bindingName);
                    return;
                }
                emitOp(new PushOp(PushValue.ofHex(raw)));
                sm.push(bindingName);
            } else if (cv instanceof BoolConst b) {
                emitOp(new PushOp(PushValue.of(b.value())));
                sm.push(bindingName);
            } else if (cv instanceof BigIntConst i) {
                emitOp(new PushOp(PushValue.of(i.value())));
                sm.push(bindingName);
            } else {
                emitOp(new PushOp(PushValue.of(0)));
                sm.push(bindingName);
            }
        }

        // ---------------- bin_op / unary_op ----------------

        void lowerBinOp(String bindingName, String op, String left, String right,
                        int idx, Map<String, Integer> lastUses, String resultType) {
            List<String> binOperands = List.of(left, right);
            bringToTop(left, operandConsume(left, binOperands, idx, lastUses));
            bringToTop(right, operandConsume(right, binOperands, idx, lastUses));
            sm.pop();
            sm.pop();

            if ("bytes".equals(resultType) && ("===".equals(op) || "!==".equals(op))) {
                emitOp(new OpcodeOp("OP_EQUAL"));
                if ("!==".equals(op)) emitOp(new OpcodeOp("OP_NOT"));
            } else if ("bytes".equals(resultType) && "+".equals(op)) {
                emitOp(new OpcodeOp("OP_CAT"));
            } else {
                List<String> opcodes = BINOP_OPCODES.get(op);
                if (opcodes == null) throw new RuntimeException("unknown binary operator: " + op);
                for (String c : opcodes) emitOp(new OpcodeOp(c));
            }

            sm.push(bindingName);
            trackDepth();
        }

        void lowerUnaryOp(String bindingName, String op, String operand, int idx, Map<String, Integer> lastUses) {
            bringToTop(operand, isLastUse(operand, idx, lastUses));
            sm.pop();

            List<String> opcodes = UNARYOP_OPCODES.get(op);
            if (opcodes == null) throw new RuntimeException("unknown unary operator: " + op);
            for (String c : opcodes) emitOp(new OpcodeOp(c));

            sm.push(bindingName);
            trackDepth();
        }

        // ---------------- call ----------------

        void lowerCall(String bindingName, String funcName, List<String> args,
                       int idx, Map<String, Integer> lastUses) {
            if ("assert".equals(funcName) || "exit".equals(funcName)) {
                if (!args.isEmpty()) {
                    bringToTop(args.get(0), isLastUse(args.get(0), idx, lastUses));
                    sm.pop();
                    emitOp(new OpcodeOp("OP_VERIFY"));
                    // No result slot: OP_VERIFY leaves nothing behind, and a
                    // model-only slot puts every later PICK/ROLL one item too
                    // deep (F-072). Same model as the dedicated assert lowering.
                }
                return;
            }
            if ("super".equals(funcName)) {
                // No opcode, so no stack slot either (F-072).
                return;
            }
            if ("checkMultiSig".equals(funcName) && args.size() == 2) {
                lowerCheckMultiSig(bindingName, args, idx, lastUses);
                return;
            }
            // pack(n) is the MINIMAL script-number encoding of n (#320). It is not a
            // cast: an unlocking argument is spender-chosen and may be padded, so
            // OP_BIN2NUM normalises it first; OP_SIZE OP_NUM2BIN then yields those bytes.
            if ("pack".equals(funcName)) {
                if (!args.isEmpty()) {
                    String arg = args.get(0);
                    bringToTop(arg, isLastUse(arg, idx, lastUses));
                    emitOp(new OpcodeOp("OP_BIN2NUM"));
                    emitOp(new OpcodeOp("OP_SIZE"));
                    sm.push("");
                    trackDepth();
                    emitOp(new OpcodeOp("OP_NUM2BIN"));
                    sm.pop();
                    sm.pop();
                    sm.push(bindingName);
                }
                return;
            }
            // toByteString is a type-level cast: a no-op at the script level.
            if ("toByteString".equals(funcName)) {
                if (!args.isEmpty()) {
                    String arg = args.get(0);
                    bringToTop(arg, isLastUse(arg, idx, lastUses));
                    sm.pop();
                    sm.push(bindingName);
                }
                return;
            }
            if ("buildChangeOutput".equals(funcName)) {
                lowerBuildChangeOutput(bindingName, args, idx, lastUses);
                return;
            }
            if ("computeStateOutput".equals(funcName)) {
                lowerComputeStateOutput(bindingName, args, idx, lastUses);
                return;
            }
            if ("computeStateOutputHash".equals(funcName)) {
                lowerComputeStateOutputHash(bindingName, args, idx, lastUses);
                return;
            }
            if ("extractOutputHash".equals(funcName)) {
                lowerExtractOutputHash(bindingName, args, idx, lastUses);
                return;
            }
            if (funcName.length() > 7 && funcName.startsWith("extract")) {
                lowerExtractor(bindingName, funcName, args, idx, lastUses);
                return;
            }

            // ------------------------------------------------------------------
            // M6: crypto builtins -- dispatch to dedicated codegen modules.
            // Each module emits a long, self-contained op sequence that leaves
            // a single named result on the stack.
            // ------------------------------------------------------------------
            if ("sha256Compress".equals(funcName)) {
                lowerSha256Compress(bindingName, args, idx, lastUses);
                return;
            }
            if ("sha256Finalize".equals(funcName)) {
                lowerSha256Finalize(bindingName, args, idx, lastUses);
                return;
            }
            if (runar.compiler.codegen.Ec.isEcBuiltin(funcName)) {
                lowerEcBuiltin(bindingName, funcName, args, idx, lastUses);
                return;
            }
            if (runar.compiler.codegen.P256P384.isNistEcBuiltin(funcName)
                || runar.compiler.codegen.P256P384.isVerifyEcdsaBuiltin(funcName)) {
                lowerNistEcBuiltin(bindingName, funcName, args, idx, lastUses);
                return;
            }
            if (runar.compiler.codegen.Blake3.isBlake3Builtin(funcName)) {
                lowerBlake3Builtin(bindingName, funcName, args, idx, lastUses);
                return;
            }
            if (runar.compiler.codegen.SlhDsa.isSlhDsaBuiltin(funcName)) {
                lowerVerifySlhDsa(bindingName, funcName, args, idx, lastUses);
                return;
            }
            if (runar.compiler.codegen.Wots.isWotsBuiltin(funcName)) {
                lowerWotsBuiltin(bindingName, funcName, args, idx, lastUses);
                return;
            }
            if (runar.compiler.codegen.Rabin.isRabinBuiltin(funcName)) {
                lowerRabinBuiltin(bindingName, funcName, args, idx, lastUses);
                return;
            }

            // ------------------------------------------------------------------
            // Go-only Mode-3 STARK / FRI / Groth16 verifier families:
            // BabyBear, KoalaBear, Poseidon2-KB, Poseidon2-Merkle, BN254/Groth16,
            // sha256-Merkle, FiatShamir-KB. Java tier carries presence-only stubs
            // for parity with the other 5 non-Go tiers; the dispatch methods
            // throw UnsupportedOperationException with a CLAUDE.md pointer.
            // Fixtures that exercise these primitives MUST carry a
            // "compilers": ["go"] allowlist in source.json. See CLAUDE.md
            // ("Go-only crypto codegen modules") and conformance/README.md.
            // ------------------------------------------------------------------
            if (runar.compiler.codegen.BabyBear.isBabyBearBuiltin(funcName)) {
                runar.compiler.codegen.BabyBear.dispatch(funcName, this::emitOp);
                return; // unreachable — dispatch always throws
            }
            if (runar.compiler.codegen.KoalaBear.isKoalaBearBuiltin(funcName)) {
                runar.compiler.codegen.KoalaBear.dispatch(funcName, this::emitOp);
                return; // unreachable
            }
            if (runar.compiler.codegen.Poseidon2KoalaBear.isPoseidon2KoalaBearBuiltin(funcName)) {
                runar.compiler.codegen.Poseidon2KoalaBear.dispatch(funcName, this::emitOp);
                return; // unreachable
            }
            if (runar.compiler.codegen.Poseidon2Merkle.isPoseidon2MerkleBuiltin(funcName)) {
                runar.compiler.codegen.Poseidon2Merkle.dispatch(funcName, this::emitOp);
                return; // unreachable
            }
            if (runar.compiler.codegen.Bn254.isBn254Builtin(funcName)) {
                runar.compiler.codegen.Bn254.dispatch(funcName, this::emitOp);
                return; // unreachable
            }
            if (runar.compiler.codegen.Merkle.isMerkleBuiltin(funcName)) {
                runar.compiler.codegen.Merkle.dispatch(funcName, this::emitOp);
                return; // unreachable
            }
            if (runar.compiler.codegen.FiatShamirKb.isFiatShamirKbBuiltin(funcName)) {
                runar.compiler.codegen.FiatShamirKb.dispatch(funcName, this::emitOp);
                return; // unreachable
            }

            // ------------------------------------------------------------------
            // Math + ByteString builtins: substr, safediv, safemod, percentOf.
            // Each emits a small fixed opcode sequence; mirror Python/Rust exactly.
            // ------------------------------------------------------------------
            if ("substr".equals(funcName)) {
                lowerSubstr(bindingName, args, idx, lastUses);
                return;
            }
            if ("right".equals(funcName)) {
                lowerRight(bindingName, args, idx, lastUses);
                return;
            }
            if ("__array_access".equals(funcName)) {
                lowerArrayAccess(bindingName, args, idx, lastUses);
                return;
            }
            if ("reverseBytes".equals(funcName)) {
                lowerReverseBytes(bindingName, args, idx, lastUses);
                return;
            }
            if ("safediv".equals(funcName) || "safemod".equals(funcName)) {
                lowerSafeDivMod(bindingName, funcName, args, idx, lastUses);
                return;
            }
            if ("percentOf".equals(funcName)) {
                lowerPercentOf(bindingName, args, idx, lastUses);
                return;
            }
            if ("clamp".equals(funcName)) {
                lowerClamp(bindingName, args, idx, lastUses);
                return;
            }
            if ("pow".equals(funcName)) {
                lowerPow(bindingName, args, idx, lastUses);
                return;
            }
            if ("mulDiv".equals(funcName)) {
                lowerMulDiv(bindingName, args, idx, lastUses);
                return;
            }
            if ("sqrt".equals(funcName)) {
                lowerSqrt(bindingName, args, idx, lastUses);
                return;
            }
            if ("gcd".equals(funcName)) {
                lowerGcd(bindingName, args, idx, lastUses);
                return;
            }
            if ("divmod".equals(funcName)) {
                lowerDivmod(bindingName, args, idx, lastUses);
                return;
            }
            if ("log2".equals(funcName)) {
                lowerLog2(bindingName, args, idx, lastUses);
                return;
            }
            if ("sign".equals(funcName)) {
                lowerSign(bindingName, args, idx, lastUses);
                return;
            }

            // General builtin path
            for (String a : args) {
                bringToTop(a, operandConsume(a, args, idx, lastUses));
            }
            for (int i = 0; i < args.size(); i++) sm.pop();

            List<String> opcodes = BUILTIN_OPCODES.get(funcName);
            if (opcodes == null) {
                // Go-only builtins are intercepted above via the BabyBear /
                // KoalaBear / Poseidon2KoalaBear / Poseidon2Merkle / Bn254 /
                // Merkle / FiatShamirKb dispatch chain, which throws
                // UnsupportedOperationException with a CLAUDE.md pointer.
                // Anything that reaches here is a genuinely unknown builtin.
                throw new IllegalStateException(
                    "unknown builtin: '" + funcName + "' is not a known Rúnar builtin. "
                    + "If this is a Rúnar built-in function, add it to StackLower.BUILTIN_OPCODES "
                    + "(or its dedicated lower* dispatch). If it is a user-defined helper, ensure it is "
                    + "declared as a private contract method so the inliner can resolve it.");
            }

            for (String c : opcodes) emitOp(new OpcodeOp(c));

            // Some builtins leave more on the runtime stack than the binding names.
            if ("split".equals(funcName)) {
                // OP_SPLIT leaves [left, right]. `split(data, index)` is single-valued -- it
                // binds the RIGHT half (spec/grammar.md, spec/type-system.md, and all seven
                // typecheckers) -- so the left half is dropped here, exactly as `substr`,
                // `right` and `__array_access` already drop the halves they do not bind.
                //
                // It used to be recorded as an anonymous slot instead. Nothing ever consumed
                // that slot -- it is unnameable, because no surface parser accepts array
                // destructuring -- so every later bringToTop had to step over it and any read
                // after a split resolved to the wrong slot.
                // conformance/split_residue_execution_test.go spends the result.
                emitOp(new OpcodeOp("OP_NIP"));
                sm.push(bindingName);
            } else if ("len".equals(funcName)) {
                emitOp(new OpcodeOp("OP_NIP"));
                sm.push(bindingName);
            } else {
                sm.push(bindingName);
            }

            trackDepth();
        }

        // sha256Compress: [state, block] -> [newState]. See Sha256.emitSha256Compress.
        void lowerSha256Compress(String bindingName, List<String> args, int idx,
                                 Map<String, Integer> lastUses) {
            if (args.size() < 2) {
                throw new RuntimeException(
                    "sha256Compress requires 2 arguments: state, block");
            }
            for (String a : args) {
                bringToTop(a, operandConsume(a, args, idx, lastUses));
            }
            for (int i = 0; i < 2; i++) sm.pop();

            runar.compiler.codegen.Sha256.emitSha256Compress(this::emitOp);

            sm.push(bindingName);
            trackDepth();
        }

        // verifySLHDSA_SHA2_*: 3-arg crypto builtin that emits a multi-hundred-KB
        // verification script via the dedicated SLH-DSA codegen module.
        void lowerVerifySlhDsa(String bindingName, String funcName, List<String> args,
                               int idx, Map<String, Integer> lastUses) {
            if (args.size() < 3) {
                throw new RuntimeException(
                    "verifySLHDSA requires 3 arguments: msg, sig, pubkey");
            }
            for (String a : args) {
                bringToTop(a, operandConsume(a, args, idx, lastUses));
            }
            for (int i = 0; i < 3; i++) sm.pop();

            String paramKey = runar.compiler.codegen.SlhDsa.paramKey(funcName);
            runar.compiler.codegen.SlhDsa.emitVerifySlhDsa(this::emitOp, paramKey);

            sm.push(bindingName);
            trackDepth();
        }

        // EC builtins: delegate to Ec.dispatch for secp256k1 primitives.
        void lowerEcBuiltin(String bindingName, String funcName, List<String> args,
                            int idx, Map<String, Integer> lastUses) {
            for (String a : args) {
                bringToTop(a, operandConsume(a, args, idx, lastUses));
            }
            for (int i = 0; i < args.size(); i++) sm.pop();

            runar.compiler.codegen.Ec.dispatch(funcName, this::emitOp);

            sm.push(bindingName);
            trackDepth();
        }

        // NIST EC builtins (P-256, P-384, verifyECDSA_*): delegate to P256P384.dispatch.
        void lowerNistEcBuiltin(String bindingName, String funcName, List<String> args,
                                int idx, Map<String, Integer> lastUses) {
            if (runar.compiler.codegen.P256P384.isVerifyEcdsaBuiltin(funcName)
                && args.size() < 3) {
                throw new RuntimeException(
                    funcName + " requires 3 arguments: msg, sig, pubkey");
            }
            for (String a : args) {
                bringToTop(a, operandConsume(a, args, idx, lastUses));
            }
            for (int i = 0; i < args.size(); i++) sm.pop();

            runar.compiler.codegen.P256P384.dispatch(funcName, this::emitOp);

            sm.push(bindingName);
            trackDepth();
        }

        // BLAKE3 builtins: delegate to Blake3.dispatch.
        // blake3Compress: [chainingValue, block] -> [hash].
        // blake3Hash:     [message]              -> [hash].
        void lowerBlake3Builtin(String bindingName, String funcName, List<String> args,
                                int idx, Map<String, Integer> lastUses) {
            int expected = "blake3Compress".equals(funcName) ? 2 : 1;
            if (args.size() < expected) {
                throw new RuntimeException(
                    funcName + " requires " + expected + " argument" + (expected == 1 ? "" : "s"));
            }
            for (String a : args) {
                bringToTop(a, operandConsume(a, args, idx, lastUses));
            }
            for (int i = 0; i < args.size(); i++) sm.pop();

            runar.compiler.codegen.Blake3.dispatch(funcName, this::emitOp);

            sm.push(bindingName);
            trackDepth();
        }

        // verifyWOTS(msg, sig, pubkey) -> bool. Bring all three to the top in
        // call order, drop them off the stack model (the emit sequence consumes
        // them), let the codegen module emit the verifier opcodes, then push
        // the resulting bool under the binding name.
        void lowerWotsBuiltin(String bindingName, String funcName, List<String> args,
                              int idx, Map<String, Integer> lastUses) {
            if (args.size() < 3) {
                throw new RuntimeException(funcName + " requires 3 arguments: msg, sig, pubkey");
            }
            for (String a : args) {
                bringToTop(a, operandConsume(a, args, idx, lastUses));
            }
            for (int i = 0; i < args.size(); i++) sm.pop();

            runar.compiler.codegen.Wots.dispatch(funcName, this::emitOp);

            sm.push(bindingName);
            trackDepth();
        }

        // verifyRabinSig(msg, sig, padding, pubkey) -> bool.
        void lowerRabinBuiltin(String bindingName, String funcName, List<String> args,
                               int idx, Map<String, Integer> lastUses) {
            if (args.size() < 4) {
                throw new RuntimeException(
                    funcName + " requires 4 arguments: msg, sig, padding, pubkey");
            }
            for (String a : args) {
                bringToTop(a, operandConsume(a, args, idx, lastUses));
            }
            for (int i = 0; i < args.size(); i++) sm.pop();

            runar.compiler.codegen.Rabin.dispatch(funcName, this::emitOp);

            sm.push(bindingName);
            trackDepth();
        }

        // sha256Finalize: [state, remaining, msgBitLen] -> [hash].
        void lowerSha256Finalize(String bindingName, List<String> args, int idx,
                                 Map<String, Integer> lastUses) {
            if (args.size() < 3) {
                throw new RuntimeException(
                    "sha256Finalize requires 3 arguments: state, remaining, msgBitLen");
            }
            for (String a : args) {
                bringToTop(a, operandConsume(a, args, idx, lastUses));
            }
            for (int i = 0; i < 3; i++) sm.pop();

            runar.compiler.codegen.Sha256.emitSha256Finalize(this::emitOp);

            sm.push(bindingName);
            trackDepth();
        }

        // Lower checkMultiSig([sig1..sigN], [pk1..pkM]).
        //
        // OP_CHECKMULTISIG expects the stack (bottom -> top):
        //   <dummy=OP_0> <sig1> ... <sigN> <N> <pk1> ... <pkM> <M>
        //
        // args[0] and args[1] are bindings produced by array_literal. Those
        // bindings are NOT physical stack slots — their element refs live on
        // the stack-map as individual named bindings. We pull each element to
        // TOS via bringToTop. computeLastUses propagates each element's
        // last-use through the array indirection to THIS binding.
        void lowerCheckMultiSig(String bindingName, List<String> args, int idx, Map<String, Integer> lastUses) {
            String sigsRef = args.get(0);
            String pksRef = args.get(1);
            List<String> sigElems = arrayElements.get(sigsRef);
            List<String> pkElems = arrayElements.get(pksRef);
            if (sigElems == null || pkElems == null) {
                throw new RuntimeException(
                    "checkMultiSig: array_literal metadata missing (sigs=" + sigsRef + ", pks=" + pksRef + ")");
            }

            // Degenerate thresholds are rejected here, not defended against with
            // extra opcodes — emitting a runtime guard would move bytes for every
            // existing valid contract. Checking in the lowerer (rather than the
            // typechecker) also covers the --ir input path, which never runs a
            // typecheck.
            if (sigElems.isEmpty()) {
                throw new RuntimeException(
                    "checkMultiSig requires at least one signature: the signature array is "
                    + "empty, which lowers to a 0-of-N check that OP_CHECKMULTISIG accepts "
                    + "unconditionally (anyone-can-spend)");
            }
            if (pkElems.isEmpty()) {
                throw new RuntimeException(
                    "checkMultiSig requires at least one public key: the public key array is empty");
            }
            if (sigElems.size() > pkElems.size()) {
                throw new RuntimeException(
                    "checkMultiSig signature count (" + sigElems.size() + ") cannot exceed public "
                    + "key count (" + pkElems.size() + "): the resulting script is unspendable");
            }

            // Dummy OP_0 (historical CHECKMULTISIG off-by-one).
            emitOp(new PushOp(PushValue.of(0)));
            sm.push("");

            // A ref repeated across the combined element list (e.g. the same
            // pubkey twice) must be copied at every position — see operandConsume.
            List<String> msigOperands = new ArrayList<>(sigElems);
            msigOperands.addAll(pkElems);

            // Bring each sig element to TOS in declaration order.
            for (String sig : sigElems) {
                bringToTop(sig, operandConsume(sig, msigOperands, idx, lastUses));
            }

            // Push nSigs.
            emitOp(new PushOp(PushValue.of(sigElems.size())));
            sm.push("");

            // Bring each pubkey element to TOS in declaration order.
            for (String pk : pkElems) {
                bringToTop(pk, operandConsume(pk, msigOperands, idx, lastUses));
            }

            // Push nPKs.
            emitOp(new PushOp(PushValue.of(pkElems.size())));
            sm.push("");

            // OP_CHECKMULTISIG consumes: dummy + N sigs + nSigs + M pks + nPKs.
            int consumed = 1 + sigElems.size() + 1 + pkElems.size() + 1;
            for (int i = 0; i < consumed; i++) {
                sm.pop();
            }

            emitOp(new OpcodeOp("OP_CHECKMULTISIG"));
            sm.push(bindingName);
            trackDepth();
        }

        // ------------------------------------------------------------------
        // substr(data, start, length): two OP_SPLIT passes with a NIP and a
        // DROP to extract the middle slice [start, start+length).
        // Mirrors compilers/python/runar_compiler/codegen/stack.py:_lower_substr
        // and compilers/rust/src/codegen/stack.rs::lower_substr.
        // Emitted opcodes (after stack is set up):
        //   OP_SPLIT OP_NIP OP_SPLIT OP_DROP
        // ------------------------------------------------------------------
        /**
         * right(data, n): the LAST n bytes of data.
         * OP_SWAP OP_SIZE OP_ROT OP_SUB OP_SPLIT OP_NIP — byte-identical to
         * 05-stack-lower.ts#lowerRight and its Go / Rust / Python / Ruby peers.
         */
        void lowerRight(String bindingName, List<String> args, int idx,
                        Map<String, Integer> lastUses) {
            if (args.size() < 2) {
                throw new RuntimeException("right requires 2 arguments");
            }
            String data = args.get(0);
            String length = args.get(1);

            bringToTop(data, operandConsume(data, args, idx, lastUses));
            bringToTop(length, operandConsume(length, args, idx, lastUses));

            // Stack: <data> <len>
            sm.pop(); // len
            sm.pop(); // data

            emitOp(new SwapOp());                    // <len> <data>
            emitOp(new OpcodeOp("OP_SIZE"));         // <len> <data> <size>
            emitOp(new RotOp());                     // <data> <size> <len>
            emitOp(new OpcodeOp("OP_SUB"));          // <data> <size-len>
            emitOp(new OpcodeOp("OP_SPLIT"));        // <left> <right>
            emitOp(new NipOp());                     // <right>

            sm.push(bindingName);
            trackDepth();
        }

        /**
         * reverseBytes(data): variable-length byte reversal via a bounded,
         * unrolled loop. Each iteration splits one byte off the front of the
         * remaining data and prepends it to an accumulator:
         *
         * <pre>
         *   OP_0 OP_SWAP
         *   520x [ OP_DUP OP_SIZE OP_NIP
         *          OP_IF OP_1 OP_SPLIT OP_SWAP OP_ROT OP_CAT OP_SWAP OP_ENDIF ]
         *   OP_0 OP_EQUALVERIFY        (D12 BM-F3: the remainder must be empty)
         * </pre>
         *
         * 520 = the maximum BSV stack-element size, so every legal ByteString
         * is fully drained. Byte-identical to 05-stack-lower.ts#lowerReverseBytes
         * and its Go / Rust / Python / Zig peers.
         */
        void lowerReverseBytes(String bindingName, List<String> args, int idx,
                               Map<String, Integer> lastUses) {
            if (args.isEmpty()) {
                throw new RuntimeException("reverseBytes requires 1 argument");
            }
            String arg = args.get(0);
            bringToTop(arg, isLastUse(arg, idx, lastUses));
            sm.pop();

            // Push the empty accumulator, then swap the data back on top.
            emitOp(new PushOp(PushValue.of(0)));
            emitOp(new SwapOp());

            for (int i = 0; i < REVERSE_BYTES_MAX_ITERATIONS; i++) {
                // Stack: [result, data] — test whether data still has bytes.
                emitOp(new DupOp());
                emitOp(new OpcodeOp("OP_SIZE"));
                emitOp(new NipOp());
                emitOp(new IfOp(List.of(
                    new PushOp(PushValue.of(1)),
                    new OpcodeOp("OP_SPLIT"),
                    new SwapOp(),
                    new RotOp(),
                    new OpcodeOp("OP_CAT"),
                    new SwapOp())));
            }

            // D12 BM-F3: the remainder is empty only when the input fit in the
            // 520 unrolled iterations. It used to be dropped unchecked, so a
            // longer input "reversed" to the reverse of its first 520 bytes and
            // the rest was silently discarded. Fail closed: the script aborts
            // unless the remainder is empty (OP_0 OP_EQUALVERIFY consumes it).
            emitOp(new PushOp(PushValue.of(0)));
            emitOp(new OpcodeOp("OP_EQUALVERIFY"));

            sm.push(bindingName);
            trackDepth();
        }

        /**
         * {@code __array_access(data, index)}: the unsigned value of the byte
         * of data at index (F-1420). OP_SPLIT fails when index is negative or
         * past the end, and the second one when index is the length.
         *
         * <pre>
         *   OP_SPLIT OP_NIP 1 OP_SPLIT OP_DROP &lt;00&gt; OP_CAT OP_BIN2NUM
         * </pre>
         */
        void lowerArrayAccess(String bindingName, List<String> args, int idx,
                              Map<String, Integer> lastUses) {
            if (args.size() < 2) {
                throw new RuntimeException("__array_access requires 2 arguments (object, index)");
            }
            String data = args.get(0);
            String index = args.get(1);

            bringToTop(data, operandConsume(data, args, idx, lastUses));
            bringToTop(index, operandConsume(index, args, idx, lastUses));

            // [data, index] -> [left, right]
            sm.pop();
            sm.pop();
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.push("");
            sm.push("");

            // [left, right] -> [right]
            emitOp(new NipOp());
            sm.pop();
            String rightPart = sm.pop();
            sm.push(rightPart);

            emitOp(new PushOp(PushValue.of(1)));
            sm.push("");

            // [right, 1] -> [byte, rest]
            sm.pop();
            sm.pop();
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.push("");
            sm.push("");

            // [byte, rest] -> [byte]
            emitOp(new DropOp());
            sm.pop();
            sm.pop();
            sm.push("");

            emitUnsignedBin2Num();
            sm.pop();

            sm.push(bindingName);
            trackDepth();
        }

        void lowerSubstr(String bindingName, List<String> args, int idx,
                         Map<String, Integer> lastUses) {
            if (args.size() < 3) {
                throw new RuntimeException("substr requires 3 arguments");
            }
            String data = args.get(0);
            String start = args.get(1);
            String length = args.get(2);

            bringToTop(data, operandConsume(data, args, idx, lastUses));
            bringToTop(start, operandConsume(start, args, idx, lastUses));

            // OP_SPLIT consumes [data, start] -> [left, right]
            sm.pop();
            sm.pop();
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.push(""); // left (will be discarded by NIP)
            sm.push(""); // right (kept)

            // NIP drops the left piece, leaving the right piece on top.
            emitOp(new NipOp());
            sm.pop();
            String rightPart = sm.pop();
            sm.push(rightPart);

            bringToTop(length, operandConsume(length, args, idx, lastUses));

            // OP_SPLIT consumes [right, length] -> [result, remainder]
            sm.pop();
            sm.pop();
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.push(""); // result (kept)
            sm.push(""); // remainder (will be dropped)

            // DROP the remainder.
            emitOp(new DropOp());
            sm.pop();
            sm.pop();

            sm.push(bindingName);
            trackDepth();
        }

        // ------------------------------------------------------------------
        // safediv(a, b) / safemod(a, b): a / b (or a % b) with a runtime
        // division-by-zero guard. Emits OP_DUP OP_0NOTEQUAL OP_VERIFY
        // followed by OP_DIV (safediv) or OP_MOD (safemod).
        // Matches compilers/python/runar_compiler/codegen/stack.py:_lower_safe_div_mod
        // and compilers/rust/src/codegen/stack.rs::lower_safediv / lower_safemod.
        // ------------------------------------------------------------------
        void lowerSafeDivMod(String bindingName, String funcName, List<String> args,
                             int idx, Map<String, Integer> lastUses) {
            if (args.size() < 2) {
                throw new RuntimeException(funcName + " requires 2 arguments");
            }
            String a = args.get(0);
            String b = args.get(1);

            bringToTop(a, operandConsume(a, args, idx, lastUses));
            bringToTop(b, operandConsume(b, args, idx, lastUses));

            // DUP b, assert b != 0, then divide / mod.
            // Stack: a b -> a b b -> a b (b!=0) -> [verify pops] -> a b -> a/b or a%b
            emitOp(new OpcodeOp("OP_DUP"));
            sm.push("");
            emitOp(new OpcodeOp("OP_0NOTEQUAL"));
            emitOp(new OpcodeOp("OP_VERIFY"));
            sm.pop();

            sm.pop();
            sm.pop();
            String opcode = "safediv".equals(funcName) ? "OP_DIV" : "OP_MOD";
            emitOp(new OpcodeOp(opcode));

            sm.push(bindingName);
            trackDepth();
        }

        // ------------------------------------------------------------------
        // percentOf(amount, bps): basis-point scaling, (amount * bps) / 10000.
        // Matches compilers/python/runar_compiler/codegen/stack.py:_lower_percent_of
        // and compilers/rust/src/codegen/stack.rs::lower_percent_of.
        // Emits: OP_MUL <10000> OP_DIV.
        // ------------------------------------------------------------------
        void lowerPercentOf(String bindingName, List<String> args, int idx,
                            Map<String, Integer> lastUses) {
            if (args.size() < 2) {
                throw new RuntimeException("percentOf requires 2 arguments");
            }
            String amount = args.get(0);
            String bps = args.get(1);

            bringToTop(amount, operandConsume(amount, args, idx, lastUses));
            bringToTop(bps, operandConsume(bps, args, idx, lastUses));

            sm.pop();
            sm.pop();
            emitOp(new OpcodeOp("OP_MUL"));
            sm.push(""); // amount * bps

            emitOp(new PushOp(PushValue.of(10000)));
            sm.push("");

            sm.pop();
            sm.pop();
            emitOp(new OpcodeOp("OP_DIV"));

            sm.push(bindingName);
            trackDepth();
        }

        // ------------------------------------------------------------------
        // clamp(val, lo, hi): clamp value to [lo, hi].
        // Mirrors compilers/go/codegen/stack.go::lowerClamp exactly.
        // Stack: <val> <lo> -> OP_MAX -> max(val,lo); push hi -> OP_MIN.
        // ------------------------------------------------------------------
        void lowerClamp(String bindingName, List<String> args, int idx,
                        Map<String, Integer> lastUses) {
            if (args.size() < 3) {
                throw new RuntimeException("clamp requires 3 arguments");
            }
            String val = args.get(0);
            String lo = args.get(1);
            String hi = args.get(2);

            bringToTop(val, operandConsume(val, args, idx, lastUses));
            bringToTop(lo, operandConsume(lo, args, idx, lastUses));
            sm.pop();
            sm.pop();
            emitOp(new OpcodeOp("OP_MAX"));
            sm.push(""); // intermediate max(val, lo)

            bringToTop(hi, operandConsume(hi, args, idx, lastUses));
            sm.pop();
            sm.pop();
            emitOp(new OpcodeOp("OP_MIN"));

            sm.push(bindingName);
            trackDepth();
        }

        // ------------------------------------------------------------------
        // pow(base, exp): exponentiation via 32-iteration conditional-multiply
        // unrolled loop. Mirrors compilers/go/codegen/stack.go::lowerPow.
        // Strategy: <base> <exp> swap, push 1; 32 rounds of:
        //   push 2, OP_PICK (get exp), push i, OP_GREATERTHAN,
        //   IF { over, OP_MUL }
        // Then nip nip to drop exp + base, leaving result.
        // ------------------------------------------------------------------
        void lowerPow(String bindingName, List<String> args, int idx,
                      Map<String, Integer> lastUses) {
            if (args.size() < 2) {
                throw new RuntimeException("pow requires 2 arguments");
            }
            String base = args.get(0);
            String exp = args.get(1);

            bringToTop(base, operandConsume(base, args, idx, lastUses));
            bringToTop(exp, operandConsume(exp, args, idx, lastUses));
            sm.pop();
            sm.pop();

            // THE DOMAIN IS ENFORCED, NOT DOCUMENTED (R-169, the pow half).
            // The 32 rounds below compute base^min(exp, 32). Before this guard
            // an exponent outside 0..32 returned that CLAMPED value with no
            // error, while ConstantFold computed the true power for exp <= 256
            // — so for 33 <= exp <= 256 the fold-ON and fold-OFF scripts
            // accepted mutually exclusive inputs. A negative exponent was a
            // third disagreement: script returned 1, interpreter threw, folder
            // declined. Six bytes per callsite refuse the whole outside.
            emitOp(new OpcodeOp("OP_DUP"));                     // base exp exp
            emitOp(new PushOp(PushValue.of(0)));                // base exp exp 0
            emitOp(new PushOp(PushValue.of(POW_EXPONENT_LIMIT + 1))); // ... 33
            emitOp(new OpcodeOp("OP_WITHIN"));                  // base exp (0<=exp<33)
            emitOp(new OpcodeOp("OP_VERIFY"));                  // base exp

            emitOp(new SwapOp());                          // exp base
            emitOp(new PushOp(PushValue.of(1)));           // exp base 1(acc)

            for (int i = 0; i < POW_EXPONENT_LIMIT; i++) {
                emitOp(new PushOp(PushValue.of(2)));
                emitOp(new OpcodeOp("OP_PICK"));            // exp base acc exp
                emitOp(new PushOp(PushValue.of(i)));
                emitOp(new OpcodeOp("OP_GREATERTHAN"));     // exp base acc (exp>i)
                List<StackOp> thenOps = new ArrayList<>();
                thenOps.add(new OverOp());                  // exp base acc base
                thenOps.add(new OpcodeOp("OP_MUL"));        // exp base (acc*base)
                emitOp(new IfOp(thenOps));
            }
            emitOp(new NipOp()); // exp result
            emitOp(new NipOp()); // result

            sm.push(bindingName);
            trackDepth();
        }

        // ------------------------------------------------------------------
        // mulDiv(a, b, c): (a * b) / c. Mirrors lowerMulDiv in Go.
        // Stack: <a> <b> -> OP_MUL -> (a*b); push c -> OP_DIV.
        // ------------------------------------------------------------------
        void lowerMulDiv(String bindingName, List<String> args, int idx,
                         Map<String, Integer> lastUses) {
            if (args.size() < 3) {
                throw new RuntimeException("mulDiv requires 3 arguments");
            }
            String a = args.get(0);
            String b = args.get(1);
            String c = args.get(2);

            bringToTop(a, operandConsume(a, args, idx, lastUses));
            bringToTop(b, operandConsume(b, args, idx, lastUses));
            sm.pop();
            sm.pop();
            emitOp(new OpcodeOp("OP_MUL"));
            sm.push(""); // a*b

            bringToTop(c, operandConsume(c, args, idx, lastUses));
            sm.pop();
            sm.pop();
            emitOp(new OpcodeOp("OP_DIV"));

            sm.push(bindingName);
            trackDepth();
        }

        // ------------------------------------------------------------------
        // sqrt(n): integer square root via 256-round Newton's method.
        //
        // Algorithm, identical to the constant folder and the reference
        // interpreter so that all three agree at every input (R-169):
        //
        //     guess = n
        //     repeat 256 times:
        //       next  = (guess + n / guess) / 2
        //       guess = min(guess, next)        // the convergence break
        //
        // OP_MIN IS the break. Bitcoin Script has no loops, so the rounds are
        // unrolled and unconditional; what stops them changing the answer is
        // that the Newton sequence seeded at guess = n is strictly DECREASING
        // while guess > isqrt(n) and non-decreasing once guess == isqrt(n).
        // Clamping each round to the running minimum makes isqrt(n) a fixed
        // point and every post-convergence round a no-op. Without the clamp the
        // iteration reaches isqrt(n) and then OSCILLATES between it and
        // isqrt(n)+1, so a fixed round count returns whichever side the parity
        // lands on — sqrt(8) = 3, sqrt(63) = 8.
        //
        // 256 matches the folder's bound, because seeded at guess = n the
        // iterate only halves per round until it nears sqrt(n): a correct
        // answer needs ~log2(n)/2 rounds (20 for 32-bit, 37 for 64-bit, 135 for
        // 256-bit). The previous 16 was short by an unbounded margin, not a
        // tuning margin — sqrt(10^12) came out as 15280627.
        //
        // DOMAIN: exact for every 0 <= n < 2^497, and both ends are ENFORCED,
        // because outside them the iteration returns a wrong number rather than
        // failing:
        //
        //     OP_DUP <0> OP_GREATERTHANOREQUAL OP_VERIFY    ; n >= 0
        //     OP_SIZE <63> OP_LESSTHAN OP_VERIFY            ; n fits in 62 bytes
        //
        // A minimally-encoded script number of at most 62 bytes is at most
        // 2^495 - 1, so the enforced domain is 0 <= n < 2^495. The upper guard
        // is not theoretical: a 500-byte n ran to completion on the real
        // ScriptVM and returned a wrong root with no error. A negative n is a
        // fixed point of the min-clamped recurrence and would come back as n
        // itself, so it is refused too — the folder declines and the
        // interpreter throws on the same bound, leaving all three in agreement.
        //
        // Guarded for n == 0 (skip Newton, leave 0): OP_DUP IF { ... } ENDIF
        // ------------------------------------------------------------------
        void lowerSqrt(String bindingName, List<String> args, int idx,
                       Map<String, Integer> lastUses) {
            if (args.size() < 1) {
                throw new RuntimeException("sqrt requires 1 argument");
            }
            String n = args.get(0);

            bringToTop(n, isLastUse(n, idx, lastUses));
            sm.pop();

            // Domain guards; both leave n on the stack.
            emitOp(new OpcodeOp("OP_DUP"));                        // n n
            emitOp(new PushOp(PushValue.of(0)));                   // n n 0
            emitOp(new OpcodeOp("OP_GREATERTHANOREQUAL"));         // n (n>=0)
            emitOp(new OpcodeOp("OP_VERIFY"));                     // n
            emitOp(new OpcodeOp("OP_SIZE"));                       // n size(n)
            emitOp(new PushOp(PushValue.of(63)));                  // n size(n) 63
            emitOp(new OpcodeOp("OP_LESSTHAN"));                   // n (size<63)
            emitOp(new OpcodeOp("OP_VERIFY"));                     // n

            emitOp(new OpcodeOp("OP_DUP")); // n n

            List<StackOp> newtonOps = new ArrayList<>();
            newtonOps.add(new OpcodeOp("OP_DUP")); // n guess(=n)
            final int sqrtIterations = 256;
            for (int i = 0; i < sqrtIterations; i++) {
                newtonOps.add(new OverOp());                       // n guess n
                newtonOps.add(new OverOp());                       // n guess n guess
                newtonOps.add(new OpcodeOp("OP_DIV"));             // n guess (n/guess)
                newtonOps.add(new OverOp());                       // n guess (n/guess) guess
                newtonOps.add(new OpcodeOp("OP_ADD"));             // n guess (guess + n/guess)
                newtonOps.add(new PushOp(PushValue.of(2)));        // n guess (...) 2
                newtonOps.add(new OpcodeOp("OP_DIV"));             // n guess next
                newtonOps.add(new OpcodeOp("OP_MIN"));             // n min(guess, next)
            }
            newtonOps.add(new NipOp()); // result (drop n)

            emitOp(new IfOp(newtonOps));

            sm.push(bindingName);
            trackDepth();
        }

        // ------------------------------------------------------------------
        // gcd(a, b): Euclidean algorithm, bounded to 256 iterations.
        // Mirrors lowerGcd in Go. Both operands forced to absolute value
        // first; each iteration: OP_DUP OP_0NOTEQUAL IF { OP_TUCK OP_MOD }
        // Final OP_NOT OP_VERIFY aborts unless the last remainder is 0 (F-0049).
        // ------------------------------------------------------------------
        void lowerGcd(String bindingName, List<String> args, int idx,
                      Map<String, Integer> lastUses) {
            if (args.size() < 2) {
                throw new RuntimeException("gcd requires 2 arguments");
            }
            String a = args.get(0);
            String b = args.get(1);

            bringToTop(a, operandConsume(a, args, idx, lastUses));
            bringToTop(b, operandConsume(b, args, idx, lastUses));
            sm.pop();
            sm.pop();

            // Stack: a b -> |a| swap |b| swap -> |a| |b|
            emitOp(new OpcodeOp("OP_ABS"));
            emitOp(new SwapOp());
            emitOp(new OpcodeOp("OP_ABS"));
            emitOp(new SwapOp());

            final int gcdIterations = 256;
            for (int i = 0; i < gcdIterations; i++) {
                emitOp(new OpcodeOp("OP_DUP"));        // a b b
                emitOp(new OpcodeOp("OP_0NOTEQUAL"));  // a b (b!=0)
                List<StackOp> thenOps = new ArrayList<>();
                thenOps.add(new OpcodeOp("OP_TUCK")); // b a b
                thenOps.add(new OpcodeOp("OP_MOD"));   // b (a%b)
                emitOp(new IfOp(thenOps));
            }
            // Stack: a b. b != 0 means 256 rounds were not enough, and a is a
            // partial remainder, not the gcd: abort (F-0049).
            emitOp(new OpcodeOp("OP_NOT"));     // a (b==0)
            emitOp(new OpcodeOp("OP_VERIFY"));  // a

            sm.push(bindingName);
            trackDepth();
        }

        // ------------------------------------------------------------------
        // divmod(a, b): returns quotient (drops remainder).
        // Mirrors lowerDivmod in Go. OP_2DUP OP_DIV OP_ROT OP_ROT OP_MOD drop.
        // ------------------------------------------------------------------
        void lowerDivmod(String bindingName, List<String> args, int idx,
                         Map<String, Integer> lastUses) {
            if (args.size() < 2) {
                throw new RuntimeException("divmod requires 2 arguments");
            }
            String a = args.get(0);
            String b = args.get(1);

            bringToTop(a, operandConsume(a, args, idx, lastUses));
            bringToTop(b, operandConsume(b, args, idx, lastUses));
            sm.pop();
            sm.pop();

            emitOp(new OpcodeOp("OP_2DUP")); // a b a b
            emitOp(new OpcodeOp("OP_DIV"));  // a b (a/b)
            emitOp(new OpcodeOp("OP_ROT"));  // b (a/b) a
            emitOp(new OpcodeOp("OP_ROT"));  // (a/b) a b
            emitOp(new OpcodeOp("OP_MOD"));  // (a/b) (a%b)
            emitOp(new DropOp());            // (a/b)

            sm.push(bindingName);
            trackDepth();
        }

        // ------------------------------------------------------------------
        // log2(n): exact floor(log2(n)) for every n > 0; n <= 0 aborts
        // (N-103, user decision R86). No iteration cap: the bit length is
        // read off the minimal Script-number encoding.
        //
        //   OP_BIN2NUM                              n        (minimal re-encoding)
        //   OP_DUP OP_0 OP_GREATERTHAN OP_VERIFY    n        (n <= 0 aborts)
        //   OP_SIZE OP_1SUB OP_TUCK                 s-1 n s-1
        //   OP_SPLIT OP_NIP OP_BIN2NUM              s-1 t    (t = top byte, 0..127)
        //   OP_SWAP OP_8 OP_MUL OP_1SUB             t b      (b = 8(s-1) - 1)
        //   7 x [OP_OVER <c> OP_GREATERTHANOREQUAL OP_ADD], c = 1,2,4,..,64
        //   OP_NIP                                  b + #{c : t >= c}
        //
        // t = 0 only as the sign-padding byte, where n's bit length is
        // exactly 8(s-1). Mirrors 05-stack-lower.ts#lowerLog2.
        // ------------------------------------------------------------------
        void lowerLog2(String bindingName, List<String> args, int idx,
                       Map<String, Integer> lastUses) {
            if (args.size() < 1) {
                throw new RuntimeException("log2 requires 1 argument");
            }
            String n = args.get(0);

            bringToTop(n, isLastUse(n, idx, lastUses));
            sm.pop();

            emitOp(new OpcodeOp("OP_BIN2NUM"));
            emitOp(new OpcodeOp("OP_DUP"));
            emitOp(new PushOp(PushValue.of(0)));
            emitOp(new OpcodeOp("OP_GREATERTHAN"));
            emitOp(new OpcodeOp("OP_VERIFY"));
            emitOp(new OpcodeOp("OP_SIZE"));
            emitOp(new OpcodeOp("OP_1SUB"));
            emitOp(new OpcodeOp("OP_TUCK"));
            emitOp(new OpcodeOp("OP_SPLIT"));
            emitOp(new OpcodeOp("OP_NIP"));
            emitOp(new OpcodeOp("OP_BIN2NUM"));
            emitOp(new OpcodeOp("OP_SWAP"));
            emitOp(new PushOp(PushValue.of(8)));
            emitOp(new OpcodeOp("OP_MUL"));
            emitOp(new OpcodeOp("OP_1SUB"));
            for (int c : new int[]{1, 2, 4, 8, 16, 32, 64}) {
                emitOp(new OpcodeOp("OP_OVER"));
                emitOp(new PushOp(PushValue.of(c)));
                emitOp(new OpcodeOp("OP_GREATERTHANOREQUAL"));
                emitOp(new OpcodeOp("OP_ADD"));
            }
            emitOp(new OpcodeOp("OP_NIP"));

            sm.push(bindingName);
            trackDepth();
        }

        // ------------------------------------------------------------------
        // sign(x): return -1/0/+1 without dividing by zero.
        // Mirrors lowerSign in Go. OP_DUP IF { OP_DUP OP_ABS swap OP_DIV }
        // For x == 0, the dup'd 0 is consumed by the IF and original 0 stays.
        // ------------------------------------------------------------------
        void lowerSign(String bindingName, List<String> args, int idx,
                       Map<String, Integer> lastUses) {
            if (args.size() < 1) {
                throw new RuntimeException("sign requires 1 argument");
            }
            String x = args.get(0);

            bringToTop(x, isLastUse(x, idx, lastUses));
            sm.pop();

            emitOp(new OpcodeOp("OP_DUP"));
            List<StackOp> thenOps = new ArrayList<>();
            thenOps.add(new OpcodeOp("OP_DUP"));
            thenOps.add(new OpcodeOp("OP_ABS"));
            thenOps.add(new SwapOp());
            thenOps.add(new OpcodeOp("OP_DIV"));
            emitOp(new IfOp(thenOps));

            sm.push(bindingName);
            trackDepth();
        }

        // ---------------- method_call ----------------

        /** Returns the inlining task for a private-method call (N-264), else {@code null}. */
        LowerTask lowerMethodCall(String bindingName, String obj, String method,
                             List<String> args, int idx, Map<String, Integer> lastUses) {
            return lowerMethodCall(bindingName, obj, method, args, idx, lastUses, null);
        }

        LowerTask lowerMethodCall(String bindingName, String obj, String method,
                             List<String> args, int idx, Map<String, Integer> lastUses, AnfValue value) {
            AnfMethod pm = privateMethods.get(method);
            if (pm != null) {
                if (sm.has(obj)) {
                    bringToTop(obj, true);
                    emitOp(new DropOp());
                    sm.pop();
                }
                return new InlineTask(bindingName, pm, args, idx, lastUses);
            }
            // F-0173: a method_call that names no private method used to fall
            // through to the builtin of that name, as if it were a call,
            // skipping every IR rule keyed on kind "call". The source path
            // reaches it too (this.<publicName>(...)), so it is refused here,
            // not only in the IR gate (MethodCallTargets). getStateScript is
            // not exempt: the frontend lowers this.getStateScript() to the
            // get_state_script kind.
            throw new RuntimeException(MethodCallTargets.message(method));
        }

        /**
         * {@code inlineMethodCall} as a resumable {@link LowerTask} (N-264): binds
         * the arguments, lowers the private method's body in THIS context as a
         * child task, then renames the result and restores the caller's
         * hidden names.
         */
        final class InlineTask implements LowerTask {
            private final String bindingName;
            private final AnfMethod m;
            private final List<String> args;
            private final int idx;
            private final Map<String, Integer> lastUses;
            /** X-0004 / X-0005: the names hidden from the helper (see hideCallerSlots). */
            private final Set<String> hiddenNames = new java.util.HashSet<>();
            private String hiddenSuffix = "";
            private final Set<String> ownNames = new java.util.HashSet<>();
            private Map<String, String> prevOrigins;
            private boolean bodyLowered;
            private Set<String> prevProtected;
            private DeclaredArm prevDeclaredArm;
            private boolean prevInInlinedHelper;
            private Map<String, Integer> prevLiveAtEnd;
            /** The caller's array metadata: the helper's arrays and the caller's share no names either way. */
            private Map<String, List<String>> prevArrayElements;
            private Map<String, Integer> prevArrayLengths;
            /**
             * The caller's own bindings, for its {@code @ref:} aliases after
             * the call: with the helper's names left here, each of them was
             * copied and the original stayed on the stack.
             */
            private Map<String, Boolean> prevLocalBindings;
            private Set<String> prevSpanOutputs;
            /** The slots below the helper's arguments (see {@link #dropHelperLeftovers}). */
            private List<String> callerSlots = List.of();

            InlineTask(String bindingName, AnfMethod m, List<String> args,
                       int idx, Map<String, Integer> lastUses) {
                this.bindingName = bindingName;
                this.m = m;
                this.args = args;
                this.idx = idx;
                this.lastUses = lastUses;
            }

            @Override
            public LowerTask step() {
                if (!bodyLowered) {
                    bodyLowered = true;
                    inlineMethodCallHead(bindingName, m, args, idx, lastUses);
                    // X-0004 / X-0005: the caller's slots that carry one of the
                    // helper's own names are out of the helper's sight while
                    // its body is lowered.
                    hiddenSuffix = hideCallerSlots(m, args.size(), hiddenNames, ownNames);
                    if (slotsReadByPosition) {
                        callerSlots = new ArrayList<>(sm.slots.subList(0, sm.depth() - args.size()));
                    }
                    // A caller-scope slot the helper reads and the caller reads
                    // again after this call must survive the helper's body:
                    // protect it exactly as lowerIf protects a parent-scope ref
                    // still needed after the `if`. One whose last caller use IS
                    // this call may be consumed by the helper's own last read.
                    prevProtected = outerProtectedRefs;
                    Set<String> protectedRefs = new java.util.HashSet<>();
                    if (prevProtected != null) protectedRefs.addAll(prevProtected);
                    for (String n : helperReads(m)) {
                        Integer last = lastUses.get(n);
                        if (last != null && last > idx && sm.has(n)) protectedRefs.add(n);
                    }
                    // An enclosing `if` protects names of its own scope. A
                    // parameter or local of the helper that shares one gives up
                    // its slot at its last read as always; kept, it would be an
                    // operand of the next asm() span.
                    if (slotsReadByPosition) protectedRefs.removeAll(ownNames);
                    if (!protectedRefs.isEmpty() || slotsReadByPosition) outerProtectedRefs = protectedRefs;
                    // F-0130: the helper's own bindings are not rebindings of
                    // the caller's names, even where they share one. See
                    // dropRebindPredecessors.
                    prevDeclaredArm = declaredArm;
                    prevInInlinedHelper = inInlinedHelper;
                    declaredArm = null;
                    inInlinedHelper = true;
                    prevLiveAtEnd = liveAtEnd; // F-0032
                    liveAtEnd = Map.of();
                    prevLocalBindings = localBindings;
                    prevSpanOutputs = spanOutputs;
                    spanOutputs = new java.util.HashSet<>();
                    prevOrigins = slotOrigins;
                    slotOrigins = new HashMap<>(prevOrigins);
                    for (String n : hiddenNames) slotOrigins.put(n + hiddenSuffix, prevOrigins.getOrDefault(n, n));
                    for (String n : ownNames) slotOrigins.put(n, "");
                    prevArrayElements = arrayElements;
                    prevArrayLengths = arrayLengths;
                    arrayElements = new HashMap<>();
                    arrayLengths = new HashMap<>();
                    return new BindingsTask(m.body(), false, null);
                }
                localBindings = prevLocalBindings;
                arrayElements = prevArrayElements;
                arrayLengths = prevArrayLengths;
                liveAtEnd = prevLiveAtEnd;
                inInlinedHelper = prevInInlinedHelper;
                declaredArm = prevDeclaredArm;
                outerProtectedRefs = prevProtected;
                slotOrigins = prevOrigins;
                inlineMethodCallTail(bindingName, m, hiddenNames, hiddenSuffix, callerSlots, prevSpanOutputs);
                return null;
            }
        }

        void inlineMethodCallHead(String bindingName, AnfMethod m, List<String> args,
                                  int idx, Map<String, Integer> lastUses) {

            // N-055: see IR_OUTPUT_DELEGATION_ERROR.
            if (containsOutputIntrinsic(m.body())) {
                throw new RuntimeException(IR_OUTPUT_DELEGATION_ERROR);
            }

            // N-111: arity is checked HERE, for the same reason lowerCheckMultiSig
            // checks its own -- checking in the lowerer rather than the typechecker also
            // covers the `--ir` input path, which never runs a typecheck.
            //
            // The binding loop below skips every argument past the last parameter. Skipped
            // is not the same as ignored: a surplus argument never reaches
            // operandConsume/bringToTop, so a ref that would otherwise have been CONSUMED
            // at this call site stays live on the stack and every later depth shifts under
            // it. The emitted script changes, with no diagnostic.
            //
            // Measured on the checked-in `multi-method` golden, whose `computeThreshold`
            // takes two parameters:
            //
            //   args ["t0","t1"]        76009c637552958b5aa06900ac67519d00ac68
            //   args ["t0","t1","t0"]   76009c637552787c958b5aa0697c00ac7767519d00ac68
            //
            // All seven tiers agreed on BOTH, which is why no parity gate saw it -- the
            // tiers were identical and identically wrong. A surplus ref naming a binding
            // that does not exist at all (`tZZZ`) was likewise accepted silently.
            //
            // Only the surplus side is checked. Too FEW arguments already fails, naming
            // the unbound parameter ("method parameter 'b' is not on the stack at a
            // post-consumption reference"); that path works and is pinned by existing
            // tests.
            if (args.size() > m.params().size()) {
                throw new RuntimeException(
                    "method_call to '" + m.name() + "' passes " + args.size()
                    + " arguments but '" + m.name() + "' declares " + m.params().size()
                    + " parameter" + (m.params().size() == 1 ? "" : "s")
                    + ": surplus arguments are not bound to any parameter, and leaving"
                    + " them unconsumed on the stack silently changes the emitted script");
            }

            // X-0004: each bound argument waits under a placeholder until every
            // argument is on top, so a later argument that names a caller slot
            // (`h(a, i)` with the caller's `i`) can never resolve to an earlier
            // parameter of the same name.
            for (int i = 0; i < args.size() && i < m.params().size(); i++) {
                String paramName = m.params().get(i).name();
                String arg = args.get(i);
                bringToTop(arg, operandConsume(arg, args, idx, lastUses));
                sm.pop();
                sm.push(paramName + "#@arg");
            }
            for (int i = 0; i < args.size() && i < m.params().size(); i++) {
                sm.renameAtDepth(Math.min(args.size(), m.params().size()) - 1 - i, m.params().get(i).name());
            }

        }

        void inlineMethodCallTail(String bindingName, AnfMethod m,
                                  Set<String> hiddenNames, String hiddenSuffix,
                                  List<String> callerSlots, Set<String> prevSpanOutputs) {
            // The last binding's result should be on top of the stack. It is
            // identified here, by position, before any renaming below.
            boolean resultOnTop = !m.body().isEmpty() && sm.depth() > 0
                && m.body().get(m.body().size() - 1).name().equals(sm.peekAtDepth(0));
            boolean topIsSpanOutput = leavesSpanOutput();
            if (slotsReadByPosition) dropHelperLeftovers(callerSlots, resultOnTop);
            spanOutputs = prevSpanOutputs;
            if (resultOnTop && topIsSpanOutput) spanOutputs.add(bindingName);

            // X-0004 / X-0005: what the helper left below its result under a
            // name it hid from the caller (an unread parameter, an unread
            // local) must not answer the caller's later read of that name once
            // the caller's slots are back under their names. It is renamed to
            // a name no source identifier can spell; the epilogue still
            // removes it as before.
            for (int d = resultOnTop ? 1 : 0; d < sm.depth(); d++) {
                String n = sm.peekAtDepth(d);
                if (n != null && hiddenNames.contains(n)) sm.renameAtDepth(d, n + "#" + m.name());
            }

            // Rename the result to the calling binding name.
            if (resultOnTop) {
                sm.pop();
                sm.push(bindingName);
            }

            // The caller's hidden slots get their names back.
            for (int d = 0; d < sm.depth(); d++) {
                String n = sm.peekAtDepth(d);
                if (n != null && n.endsWith(hiddenSuffix)) {
                    sm.renameAtDepth(d, n.substring(0, n.length() - hiddenSuffix.length()));
                }
            }
        }

        /**
         * X-0004 / X-0005: rename, for the duration of an inlined helper's
         * body, every CALLER slot whose name is also one of the helper's own
         * names (its parameters, its bindings including temporaries and
         * arm-local ones, its loops' iteration variables; see
         * {@link #inlinedHelperNames}). Fills {@code names} with the names
         * hidden and returns the suffix that hid them.
         *
         * <p>Private helpers are inlined into the caller's stack, and slots
         * are found by name, shallowest first. While the two methods shared
         * one namespace, a name of the helper could resolve to, consume, or
         * "rebind" a caller slot: an arm-local {@code let i} of the helper was
         * merged as a rebind of the caller's {@code i} and consumed it
         * (X-0005), and after the call a helper slot left under its name (an
         * unread parameter or local) answered the caller's later read
         * (X-0004). Hiding the caller's slot removes the collision before the
         * body is lowered instead of repairing it afterwards. This replaces
         * the old {@code __shadowed_} renaming, which only covered the topmost
         * caller slot named like a parameter.
         *
         * <p>Exempt (still visible) unless the name is one of the helper's
         * parameters: a name the helper reads from its caller's scope
         * ({@code helperReads}, e.g. {@code txPreimage}) and a contract
         * property name, both of which the body has to find on the caller's
         * side. The {@code argCount} parameter slots on top are the helper's
         * own and are never hidden.
         *
         * <p>The hidden name is the original plus {@code #@<level>}, where
         * level is one more than the deepest level already on the stack, so a
         * helper inlined inside another helper (or inside one of its arms,
         * whose stack is a copy) can never confuse its hidden slots with the
         * outer call's. Only names change: no opcode is emitted. With no
         * shared name nothing is renamed. Mirrors {@code hideCallerSlots} in
         * 05-stack-lower.ts. {@code ownNames} receives the names the helper owns.
         */
        String hideCallerSlots(AnfMethod m, int argCount, Set<String> names, Set<String> ownNames) {
            Set<String> helperNames = new java.util.HashSet<>(inlinedHelperNames(m));
            Set<String> params = new java.util.HashSet<>();
            if (m.params() != null) for (var p : m.params()) params.add(p.name());
            Set<String> exempt = new java.util.HashSet<>(helperReads(m));
            if (properties != null) for (AnfProperty p : properties) exempt.add(p.name());
            for (String n : helperNames) {
                if (params.contains(n) || !exempt.contains(n)) ownNames.add(n);
            }
            long level = 0;
            for (int d = 0; d < sm.depth(); d++) {
                String n = sm.peekAtDepth(d);
                if (n == null) continue;
                int i = n.lastIndexOf("#@");
                if (i < 0) continue;
                String digits = n.substring(i + 2);
                if (!digits.isEmpty() && digits.chars().allMatch(c -> c >= '0' && c <= '9')) {
                    level = Math.max(level, Long.parseLong(digits));
                }
            }
            String suffix = "#@" + (level + 1);
            for (int d = argCount; d < sm.depth(); d++) {
                String n = sm.peekAtDepth(d);
                if (n == null || !helperNames.contains(n)) continue;
                if (!params.contains(n) && exempt.contains(n)) continue;
                sm.renameAtDepth(d, n + suffix);
                names.add(n);
            }
            return suffix;
        }

        // ---------------- if ----------------


        /**
         * {@code results} is the {@code if} node's declared result slots,
         * deepest first (see {@link If#results()}). Empty for an {@code if}
         * that carries at most one result, and then every path below behaves
         * exactly as it did before the multi-result contract existed.
         */
        /** The state {@code lowerIf}'s three phases share across its two arms (N-264). */
        /**
         * F-0130: what the arm of an {@code if} that declares results knows
         * about that {@code if}: how often the parent holds each name, and the
         * declared results.
         */
        record DeclaredArm(Map<String, Integer> parentCounts, List<String> results) {}

        static final class IfFrame {
            String bindingName;
            String cond;
            List<AnfBinding> thenB;
            List<AnfBinding> elseB;
            List<String> results;
            int idx;
            Map<String, Integer> lastUses;
            boolean terminalAssert;
            /** Names an enclosing loop reads again after this {@code if} (F-0032). */
            final Set<String> liveAfter = new LinkedHashSet<>();
            /** {@code protectedRefs}, and what an enclosing loop reads again (F-0032). */
            Set<String> readLater;
            Set<String> protectedRefs;
            Set<String> preIfNames;
            LoweringContext thenCtx;
            LoweringContext elseCtx;
        }

        /**
         * {@code lowerIf} as a resumable {@link LowerTask} (N-264): the head
         * prepares the then-arm context, each arm is lowered as a child task,
         * and the tail reconciles the arms exactly as the recursive version did.
         */
        final class IfTask implements LowerTask {
            private final IfFrame f = new IfFrame();
            private int phase;

            IfTask(String bindingName, String cond,
                   List<AnfBinding> thenB, List<AnfBinding> elseB,
                   List<String> results,
                   int idx, Map<String, Integer> lastUses,
                   boolean terminalAssert) {
                f.bindingName = bindingName;
                f.cond = cond;
                f.thenB = thenB;
                f.elseB = elseB;
                f.results = results;
                f.idx = idx;
                f.lastUses = lastUses;
                f.terminalAssert = terminalAssert;
            }

            @Override
            public LowerTask step() {
                switch (phase++) {
                    case 0:
                        lowerIfHead(f);
                        return f.thenCtx.new BindingsTask(f.thenB, f.terminalAssert, arrayElements);
                    case 1:
                        lowerIfMid(f);
                        return f.elseCtx.new BindingsTask(f.elseB, f.terminalAssert, arrayElements);
                    default:
                        lowerIfTail(f);
                        for (String name : collectDeepBindingNames(f.thenB)) forgetArrays(name, false);
                        for (String name : collectDeepBindingNames(f.elseB)) forgetArrays(name, false);
                        return null;
                }
            }
        }

        void lowerIfHead(IfFrame f) {
            String bindingName = f.bindingName;
            String cond = f.cond;
            List<AnfBinding> thenB = f.thenB;
            List<AnfBinding> elseB = f.elseB;
            List<String> results = f.results;
            int idx = f.idx;
            Map<String, Integer> lastUses = f.lastUses;
            // The ANF wire format has no version field, and --ir / --ir-parity
            // are documented surfaces that feed a checked-in ANF JSON straight
            // into this pass. An ANF produced BEFORE the multi-result node
            // carries the trailing `__merge$` block WITHOUT results — back then
            // the block was a naming CONVENTION this pass recognised, and no
            // tier recognises it any more. It deserialises cleanly, the declared
            // count is 0, and the result count falls back to
            // thenDepth - parentDepth, which counts the arm's untrimmed block
            // residue as results. Refuse it: the block can only be emitted by
            // appendBranchResults, which only runs for an `if` that declares
            // results. Emits no opcodes.
            if (results == null || results.isEmpty()) {
                List<AnfBinding> arms = new ArrayList<>();
                if (thenB != null) arms.addAll(thenB);
                if (elseB != null) arms.addAll(elseB);
                for (AnfBinding b : arms) {
                    if (b.name().startsWith(AnfValue.MERGED_LOCAL_TEMP_PREFIX)) {
                        throw new IllegalStateException(
                            "ANF produced by a pre-multi-result compiler: the "
                            + "conditional's arm carries a '"
                            + AnfValue.MERGED_LOCAL_TEMP_PREFIX + "' block but the node "
                            + "declares no results (binding '" + b.name() + "'). That "
                            + "block used to be a naming convention this pass inferred "
                            + "results from; it is now a declared contract, and no tier "
                            + "reads the convention any more. Recompile the source with "
                            + "the current compiler instead of reusing the stored ANF. "
                            + "binding='" + bindingName + "'.");
                    }
                }
            }

            // Result slots are identified BY NAME — two identically-named
            // results are indistinguishable, so the layout assertion would be
            // satisfied by coincidence while one value silently replaced the
            // other. ANF lowering refuses the source shape; this guards the
            // --ir path, where the list arrives as data.
            if (results != null && results.size() > 1
                && new LinkedHashSet<>(results).size() != results.size()) {
                throw new IllegalStateException(
                    "Internal codegen error: the conditional declares duplicate result "
                    + "names [" + String.join(", ", results) + "]. Result slots are "
                    + "matched by name, so duplicates cannot be told apart and one "
                    + "value would silently replace the other. binding='"
                    + bindingName + "'.");
            }

            // NEW-015: does an ARM read the condition again?
            //
            // lastUses is keyed by the index of the ENCLOSING binding, and
            // collectRefs deliberately recurses into thenBranch / elseBranch so
            // an arm-only ref is not dropped early. Both facts together mean an
            // arm's read of the condition lands on THIS binding's index —
            // indistinguishable from a ref used only as the condition.
            // isLastUse then said "yes, consume it", bringToTop ROLLed the slot
            // away, and the arm looked for a value that was no longer there:
            //
            //     let f: boolean = c > 0n;
            //     assert(f ? c > 10n : !f);
            //     //  Value 'f' not found on stack (stack has 1 items: [c])
            //
            // Legal source, accepted by validate and typecheck, rejected here —
            // so there was no diagnostic a developer could act on. It only ever
            // bit when the condition local was DEAD after the `if`; one that
            // stayed live was already covered by the `> idx` rule below, which
            // is why the shape looked like it worked. && / || desugar to this
            // node, so `f || !f` routes through the same path.
            boolean condReadInArms = false;
            for (AnfBinding b : thenB) {
                if (collectRefs(b.value()).contains(cond)) { condReadInArms = true; break; }
            }
            if (!condReadInArms) {
                for (AnfBinding b : elseB) {
                    if (collectRefs(b.value()).contains(cond)) { condReadInArms = true; break; }
                }
            }

            bringToTop(cond, !condReadInArms && isLastUse(cond, idx, lastUses));
            sm.pop();

            Set<String> protectedRefs = new LinkedHashSet<>();
            for (Map.Entry<String, Integer> e : lastUses.entrySet()) {
                if (e.getValue() > idx && sm.has(e.getKey())) {
                    protectedRefs.add(e.getKey());
                }
            }

            // A condition the arms re-read was PICKed just above, so the slot
            // survived OP_IF. Protect it for the same reason the merged-local
            // block below is protected: only ONE arm may hold the read, so
            // letting that arm consume the slot would leave the two arms at
            // different depths over a name the parent still models.
            if (condReadInArms && sm.has(cond)) protectedRefs.add(cond);

            // The K>=2 merged-local block reads every merged local in BOTH
            // arms, and that read is RECONCILIATION, not a use: it is what
            // makes each arm leave exactly K equally-named result slots for the
            // N>=2 reconcile below to adopt. So the merged locals must be
            // copied, never consumed — regardless of whether the ENCLOSING
            // scope reads them again.
            //
            // appendMergedLocalResults (ANF lowering) states that as its
            // premise: "pass 1 always COPIES ... because a local live after the
            // `if` is in outerProtectedRefs". Enclosing-scope liveness is the
            // wrong question, and the premise silently failed for every merged
            // local whose last enclosing use IS this `if` — which is EVERY
            // merged local of an `if` in a loop body, since the body's last-use
            // map ends at the `if` itself.
            //
            // What happened then: pass 1 ROLLED instead of picking, the arm's
            // stack effect stopped being +K, the arms ended at different
            // depths, phase 3 padded the shortfall with EMPTY pushes, the
            // N-result layout check saw an unnamed slot where it needed the
            // merged name, and control fell through to the single-slot fallback
            // push(bindingName) — ONE stackMap name registered for K physical
            // results, with acc/wacc still naming the dead pre-`if` slots.
            // `for (i<2) { if (i<5) { acc = acc + step; wacc = wacc + acc; } }`
            // with step = 3 produced wacc = 3 where the source says 9: silently
            // in a stateless contract, and as a permanently unspendable UTXO in
            // a stateful one.
            //
            // Byte-neutral for every program whose merged locals were already
            // live after the `if`: those names are already protected above,
            // which is precisely why those programs compiled correctly.
            //
            // Now driven by the node's DECLARED results instead of by
            // recognising a trailing `__merge$` block, so an arm-written
            // property is protected on the same footing as a rebound local.
            for (String name : results) {
                if (sm.has(name)) protectedRefs.add(name);
            }

            Set<String> preIfNames = sm.namedSlots();

            LoweringContext thenCtx = subContext();
            thenCtx.outerProtectedRefs = protectedRefs;
            thenCtx.insideBranch = true;
            // F-0130: see dropRebindPredecessors. An `if` that declares
            // results trims its arms down to them; the other cases are below,
            // where `declaredArm` is set. The else-arm takes the same value in lowerIfMid.
            thenCtx.inInlinedHelper = inInlinedHelper;
            // F-0032: names an enclosing loop reads again although nothing after
            // this `if` in its body does, unless the rest of the body rebinds them.
            for (Map.Entry<String, Integer> e : liveAtEnd.entrySet()) {
                if (e.getValue() <= idx) f.liveAfter.add(e.getKey());
            }
            f.readLater = new LinkedHashSet<>(protectedRefs);
            f.readLater.addAll(f.liveAfter);
            thenCtx.liveAtEnd = lastRebinds(f.liveAfter, thenB);
            thenCtx.parentCounts = sm.nameCounts();
            // An `if` WITHOUT results nested in such an arm gets the rule too,
            // against its own parent's counts: whatever its arms leave behind
            // flows straight into the enclosing arm's trim, results of the
            // enclosing `if` included. So does an `if` with an else-arm (issue
            // #280): its arms must leave the same slots, and only the arm with
            // the loop holds the extra copy.
            if ((!results.isEmpty() || (f.elseB != null && !f.elseB.isEmpty()) || declaredArm != null) && !f.terminalAssert && !inInlinedHelper) {
                thenCtx.declaredArm = new DeclaredArm(thenCtx.parentCounts, results);
            }
            f.protectedRefs = protectedRefs;
            f.preIfNames = preIfNames;
            f.thenCtx = thenCtx;
        }

        void lowerIfMid(IfFrame f) {
            boolean terminalAssert = f.terminalAssert;
            Set<String> protectedRefs = f.protectedRefs;
            Set<String> preIfNames = f.preIfNames;
            LoweringContext thenCtx = f.thenCtx;

            thenCtx.drainBranchPrivateResidue(preIfNames);

            if (terminalAssert && thenCtx.sm.depth() > 1) {
                int excess = thenCtx.sm.depth() - 1;
                for (int i = 0; i < excess; i++) {
                    thenCtx.emitOp(new NipOp());
                    thenCtx.sm.removeAtDepth(1);
                }
            }
            // N-072: under a terminal assert the arm's one remaining slot is
            // its VERDICT, which nothing reads by name. It must not keep the
            // name of the parent local it asserted (`const x = a; if (c)
            // { assert(x); } else { assert(b); }`): phase 1 below would then
            // see "the else-arm consumed `x`, the then-arm did not", DROP the
            // verdict to match, and phase 3 pad the depth back with OP_0 -- an
            // arm that always fails.
            if (terminalAssert && thenCtx.sm.depth() >= 1) {
                thenCtx.sm.pop();
                thenCtx.sm.push("");
            }

            LoweringContext elseCtx = subContext();
            elseCtx.outerProtectedRefs = protectedRefs;
            elseCtx.insideBranch = true;
            elseCtx.declaredArm = thenCtx.declaredArm; // F-0130, see thenCtx
            elseCtx.inInlinedHelper = inInlinedHelper;
            elseCtx.liveAtEnd = lastRebinds(f.liveAfter, f.elseB); // F-0032, see thenCtx
            elseCtx.parentCounts = thenCtx.parentCounts;
            f.elseCtx = elseCtx;
        }

        void lowerIfTail(IfFrame f) {
            String bindingName = f.bindingName;
            String cond = f.cond;
            List<AnfBinding> thenB = f.thenB;
            List<AnfBinding> elseB = f.elseB;
            List<String> results = f.results;
            int idx = f.idx;
            Map<String, Integer> lastUses = f.lastUses;
            boolean terminalAssert = f.terminalAssert;
            Set<String> protectedRefs = f.protectedRefs;
            Set<String> preIfNames = f.preIfNames;
            LoweringContext thenCtx = f.thenCtx;
            LoweringContext elseCtx = f.elseCtx;

            elseCtx.drainBranchPrivateResidue(preIfNames);

            if (terminalAssert && elseCtx.sm.depth() > 1) {
                int excess = elseCtx.sm.depth() - 1;
                for (int i = 0; i < excess; i++) {
                    elseCtx.emitOp(new NipOp());
                    elseCtx.sm.removeAtDepth(1);
                }
            }
            // N-072, see thenCtx above
            if (terminalAssert && elseCtx.sm.depth() >= 1) {
                elseCtx.sm.pop();
                elseCtx.sm.push("");
            }

            if (slotsReadByPosition && !terminalAssert) refuseUnequalSpanEffects(thenCtx, elseCtx);

            // Phase 1: consumed-name analysis.
            //
            // NEW-018: counted by MULTIPLICITY, not by name-set membership.
            //
            // A parent stack legitimately holds the same name in more than one
            // slot — a loop rebinding a local leaves one slot per unrolled
            // iteration, all named `acc`, of which only the shallowest is ever
            // read (the model resolves a name to its shallowest slot). When an
            // arm ROLLs that live slot away, the name is STILL in the arm's name
            // SET because the dead residue slot beneath it carries the same name
            // — so the set-difference this phase used to compute saw nothing
            // consumed, emitted no matching drop in the sibling, and left the
            // two arms one slot apart.
            //
            // Phase 3 then "fixed" the depth with an anonymous pad. A pad
            // restores the COUNT but not the POSITION: the arm that lost a slot
            // from the middle of the region gets a placeholder next to its
            // result, while the sibling still holds the real value in the
            // original slot. The two arms leave positionally different stacks,
            // the parent adopts one of them, and every slot the other arm holds
            // below the result is off by one:
            //
            //     let acc = p; let wacc = 0n;
            //     for (…) for (…) { acc = acc + p; wacc = wacc + acc; }
            //     let br0 = 0n; const sib0 = p;
            //     if (p === 0n) { br0 = p; }
            //     assert((p >= 0n ? acc >= 0n : false) ? (br0 < sib0) : false);
            //
            // The inner conditional is the CONDITION of the outer one. Its
            // then-arm consumes the live `acc`; the parent holds `acc` twice, so
            // phase 1 missed it and the arms came back as `[t · br0 sib0 …]`
            // against `[t br0 sib0 acc …]`. With p = 1 the source ACCEPTS and
            // the AST interpreter accepts; the script engines reject the spend
            // with "The top stack element must be truthy after script
            // evaluation" — an ordinary contract deployed to a permanently
            // unspendable UTXO. It needs no `&&`: a plain nested ternary reaches
            // it, and `a && b && c` is left-associative, so it is also what
            // blocked the short-circuit desugar.
            //
            // Counting occurrences instead makes the sibling drop its matching
            // slot, both arms end at the same depth with the same layout, and no
            // pad is needed at all. Byte-neutral for every parent stack with no
            // duplicated name: for a name held once, "parent has 1, arm has 0"
            // is exactly the old `!postThenNames.contains(n)`, and the drop
            // depths are the same list.
            Map<String, Integer> preIfCounts = sm.nameCounts();
            Map<String, Integer> thenCounts = thenCtx.sm.nameCounts();
            Map<String, Integer> elseCounts = elseCtx.sm.nameCounts();
            List<String> consumedNames = new ArrayList<>();
            List<String> elseConsumedNames = new ArrayList<>();
            for (Map.Entry<String, Integer> e : preIfCounts.entrySet()) {
                String n = e.getKey();
                int held = e.getValue();
                // An arm can also hold MORE copies of a name than the parent: two
                // conditionals in a row that rebind it leave a slot each. The sibling
                // then drops every copy beyond the ones the other arm still has, not one
                // per slot the other arm lost. The same number unless the arm has extras.
                int inThen = thenCounts.getOrDefault(n, 0);
                int inElse = elseCounts.getOrDefault(n, 0);
                if (inThen < Math.min(held, inElse)) {
                    for (int i = inThen; i < inElse; i++) consumedNames.add(n);
                } else if (inElse < Math.min(held, inThen)) {
                    for (int i = inElse; i < inThen; i++) elseConsumedNames.add(n);
                }
            }

            // F-0032: matching the arms drops the SHALLOWEST slot of the name in
            // the sibling, its live value. That is only right for a name nothing
            // reads again. Checked rather than assumed. Emits no opcodes.
            for (List<String> names : List.of(consumedNames, elseConsumedNames)) {
                for (String n : names) {
                    if (f.readLater.contains(n)) {
                        throw new IllegalStateException(
                            "Internal codegen error: one arm of the conditional gives up a slot of '"
                            + n + "', which is read after it, so the other arm would lose the live "
                            + "value and keep an earlier copy. binding='" + bindingName + "'.");
                    }
                }
            }

            if (!consumedNames.isEmpty()) {
                for (int d : elseCtx.sm.dropDepthsFor(consumedNames)) dropAtDepth(elseCtx, d);
            }
            if (!elseConsumedNames.isEmpty()) {
                for (int d : thenCtx.sm.dropDepthsFor(elseConsumedNames)) dropAtDepth(thenCtx, d);
            }

            // Issue #178: both arms now hold the same inherited slots, but not
            // necessarily in the parent's ORDER. Rebinding a local that is dead
            // after the `if` consumes its slot and pushes the new value on top
            // (`w = w - 1n` turns [w k] into [k w]); a nested `if` without
            // `else` that rebinds a live local leaves the new value on top of
            // its neighbours. Everything below reads the arms by position and
            // the parent goes on modelling its own order, so a read of a moved
            // slot on that path took its neighbour's value.
            //
            // Roll each arm's inherited slots back into the parent's pre-`if`
            // order: the same contract the #149 sinkBelow repair keeps for
            // declared results, one layer earlier, so the parent's model of
            // every slot it does not adopt stays "the depth it recorded before
            // the branch" on every path. Emits nothing for an arm already in
            // that order. Before the result trim, which removes the slots just
            // beneath the results and so needs every inherited slot below them.
            List<String> inheritedOrder = thenCtx.parentOrder(sm);
            List<String> elseInheritedOrder = elseCtx.parentOrder(sm);
            if (!inheritedOrder.equals(elseInheritedOrder)) {
                throw new RuntimeException(
                    "Internal codegen error: the conditional's arms inherit different parent slots ("
                    + inheritedOrder + " after the then-arm, " + elseInheritedOrder
                    + " after the else-arm). binding='" + bindingName + "'.");
            }
            thenCtx.alignInheritedLayout(sm, inheritedOrder);
            elseCtx.alignInheritedLayout(sm, inheritedOrder);

            // Branch-merged locals: trim each arm down to exactly its K
            // result slots.
            //
            // ANF lowering ends both arms with an identical K-binding block
            // that rebinds every merged local from a `__merge$<i>` temp (see
            // appendMergedLocalResults). That block leaves the K live values on
            // top in the same canonical order in both arms — but BENEATH them
            // each arm still holds whatever its own body produced, and those
            // differ per arm, which is exactly what the N>=2 reconcile further
            // down compares. Everything beneath the K results is dead: the
            // block copied each merged local before rebinding it, and a
            // branch-local binding is not visible after the `if`.
            //
            // Runs AFTER the phase-2 consumption drops, so both arms have given
            // up the same parent slots and share one base depth.
            //
            // NEW-018: counted by MULTIPLICITY, for the same reason phase 1 is.
            // Phase 1 now makes both arms give up the same slot of a name the
            // parent holds twice, so the base depth has to count that slot as
            // given up too — otherwise targetDepth is one too high, the trim
            // below does nothing, and the layout assertion fires on a program
            // that is actually well-formed.
            int nDeclared = results.size();
            if (nDeclared >= 1) {
                Map<String, Integer> stillHeldCounts = thenCtx.sm.nameCounts();
                int consumedFromParent = 0;
                for (Map.Entry<String, Integer> e : preIfCounts.entrySet()) {
                    consumedFromParent +=
                        Math.max(0, e.getValue() - stillHeldCounts.getOrDefault(e.getKey(), 0));
                }
                int targetDepth = sm.depth() - consumedFromParent + nDeclared;
                for (LoweringContext armCtx : List.of(thenCtx, elseCtx)) {
                    while (armCtx.sm.depth() > targetDepth) {
                        // X-0032: the trim assumes every slot beneath the results
                        // is dead. A local the arm reassigns only inside a NESTED
                        // conditional is not among `results`, its new value sits
                        // here and an earlier copy stays deeper; dropping it leaves
                        // every later read on the earlier copy. Refuse (emits no
                        // opcodes). Same rule as the TS reference.
                        String doomed = armCtx.sm.peekAtDepth(nDeclared);
                        if (doomed != null && !doomed.isEmpty() && f.readLater.contains(doomed)
                                && !results.contains(doomed) && armCtx.sm.count(doomed) > 1) {
                            throw new RuntimeException(
                                "conditional reassigns local '" + doomed + "' only inside a nested "
                                + "conditional of one arm, so '" + doomed + "' is not among the values the "
                                + "conditional merges and its new value would be discarded in favour "
                                + "of an earlier copy. Refusing rather than emit a script that checks "
                                + "the wrong value: also assign '" + doomed + "' directly in that arm, after "
                                + "the nested conditional.");
                        }
                        armCtx.dropSlotAtDepth(nDeclared);
                    }
                }

                // The declared contract, checked rather than assumed: after the
                // trim, each arm's top N slots must BE the declared results, in
                // the declared order (results[0] deepest). appendBranchResults
                // is what makes this true; if it ever stops being true the arms
                // disagree on layout, which is precisely the failure that
                // produced the 2026-08 miscompile family. Emits no opcodes.
                String[] labels = { "then", "else" };
                List<LoweringContext> arms = List.of(thenCtx, elseCtx);
                for (int ai = 0; ai < arms.size(); ai++) {
                    LoweringContext armCtx = arms.get(ai);
                    if (armCtx.sm.depth() != targetDepth) {
                        throw new IllegalStateException(
                            "Internal codegen error: branch result layout mismatch — the "
                            + labels[ai] + "-arm of the conditional ends at depth "
                            + armCtx.sm.depth() + ", but its " + nDeclared
                            + " declared result(s) require depth " + targetDepth
                            + ". binding='" + bindingName + "'.");
                    }
                    for (int i = 0; i < nDeclared; i++) {
                        String want = results.get(nDeclared - 1 - i);
                        String got = armCtx.sm.peekAtDepth(i);
                        if (!want.equals(got)) {
                            throw new IllegalStateException(
                                "Internal codegen error: branch result layout mismatch — the "
                                + labels[ai] + "-arm of the conditional holds '" + got
                                + "' where the node declares '" + want + "' (slot "
                                + (nDeclared - 1 - i) + " of [" + String.join(", ", results)
                                + "]). Every later operand would resolve to the wrong slot. "
                                + "binding='" + bindingName + "'.");
                        }
                    }
                }
            }

            // Besides its value, an arm can leave unread locals of a private
            // method called there: the last one is on top when the method returns
            // nothing, and one named like a leftover of an earlier call is not
            // drained. When the arms leave different ones, phase 3 or the depth
            // check after OP_ENDIF refuses, so drop them. The value is the slot
            // named like the arm's last binding. When only one arm has one, the
            // conditional has no value: drop that slot too. A slot of a property is
            // state, which no use list names: leave it to the checks.
            if (nDeclared == 0 && !terminalAssert && !slotsReadByPosition && !thenB.isEmpty() && !elseB.isEmpty()) {
                Map<String, Integer> armCounts = thenCtx.sm.nameCounts();
                int base = sm.depth();
                for (Map.Entry<String, Integer> e : preIfCounts.entrySet()) {
                    base -= Math.max(0, e.getValue() - armCounts.getOrDefault(e.getKey(), 0));
                }
                List<String> a = slotsAbove(thenCtx, base);
                List<String> b = slotsAbove(elseCtx, base);
                boolean differ = a.size() != b.size() || (a.size() >= 2 && (a.contains("") || !a.equals(b)));
                int keep = !a.isEmpty() && !b.isEmpty()
                    && a.get(0).equals(thenB.get(thenB.size() - 1).name())
                    && b.get(0).equals(elseB.get(elseB.size() - 1).name()) ? 1 : 0;
                if (differ && (keep == 1 || !lastUses.containsKey(bindingName))
                        && java.util.stream.Stream.concat(a.stream().skip(keep), b.stream().skip(keep))
                            .noneMatch(n -> !n.isEmpty() && (f.readLater.contains(n)
                                || properties != null && properties.stream().anyMatch(p -> p.name().equals(n))))) {
                    for (LoweringContext armCtx : List.of(thenCtx, elseCtx)) {
                        while (armCtx.sm.depth() > base + keep) armCtx.dropSlotAtDepth(keep);
                    }
                }
            }

            // Phase 3: depth-balance reconciliation after ALL drops.
            //
            // Compensate the FULL depth difference between the branches — NOT
            // just a single item. A conditional write of N state fields leaves
            // N result values on the then-branch, so the (empty) else-branch
            // must preserve N old values. Issue #99 Bug 1: the previous
            // single-shot check only balanced a 1-item difference, leaving
            // N>=2 conditional writes imbalanced by (N-1) and the update branch
            // unspendable. For each missing slot, when the then-branch
            // reassigned a variable (if-without-else), push a COPY of that
            // same-named (old) value in the else-branch; otherwise push a
            // generic placeholder. Process deepest-to-top so copies land in
            // the same order.
            while (thenCtx.sm.depth() > elseCtx.sm.depth()) {
                int resultDepth = thenCtx.sm.depth() - elseCtx.sm.depth() - 1;
                String thenName = thenCtx.sm.peekAtDepth(resultDepth);
                if (elseB.isEmpty() && thenName != null && !thenName.isEmpty() && elseCtx.sm.has(thenName)) {
                    int varDepth = elseCtx.sm.findDepth(thenName);
                    if (varDepth == 0) {
                        elseCtx.emitOp(new DupOp());
                    } else {
                        elseCtx.emitOp(new PushOp(PushValue.of(varDepth)));
                        elseCtx.sm.push("");
                        elseCtx.emitOp(new PickOp(varDepth));
                        elseCtx.sm.pop();
                    }
                    elseCtx.sm.push(thenName);
                } else {
                    // N-262: padding an EMPTY else arm is the legitimate #99
                    // fallback; padding a NON-EMPTY one writes a placeholder
                    // the post-ENDIF code reads as a value. Same sentence as
                    // Go's R-161 guard.
                    if (!elseB.isEmpty()) {
                        throw new RuntimeException(
                            "internal codegen error: conditional needs "
                            + (thenCtx.sm.depth() - elseCtx.sm.depth())
                            + " placeholder push(es) to balance a NON-EMPTY else arm (then depth "
                            + thenCtx.sm.depth() + " != else depth " + elseCtx.sm.depth()
                            + "); an empty push there becomes a value the post-ENDIF code reads "
                            + "(see GitHub issue #99 and the OP_0-in-the-taken-arm shape); binding=\""
                            + bindingName + "\"");
                    }
                    elseCtx.emitOp(new PushOp(PushValue.ofHex("")));
                    elseCtx.sm.push("");
                }
            }
            while (elseCtx.sm.depth() > thenCtx.sm.depth()) {
                if (!thenB.isEmpty()) {
                    throw new RuntimeException(
                        "internal codegen error: conditional needs "
                        + (elseCtx.sm.depth() - thenCtx.sm.depth())
                        + " placeholder push(es) to balance a NON-EMPTY then arm (else depth "
                        + elseCtx.sm.depth() + " != then depth " + thenCtx.sm.depth()
                        + "); binding=\"" + bindingName + "\"");
                }
                thenCtx.emitOp(new PushOp(PushValue.ofHex("")));
                thenCtx.sm.push("");
            }

            // Layer B — branch-balance invariant (#99 Bug 1 guard).
            // After reconciliation the two arms of an OP_IF/OP_ELSE MUST leave
            // the stack at identical depth; otherwise the code after OP_ENDIF
            // (generated against a single assumed depth) is only correct for
            // whichever branch the spender does not take, producing a silently
            // unspendable script. The Script VM does not enforce branch
            // balance, so this is the compiler's responsibility. A failure here
            // is a codegen bug, never a user error — fail loudly at compile
            // time instead of on-chain.
            if (thenCtx.sm.depth() != elseCtx.sm.depth()) {
                throw new RuntimeException(
                    "Internal codegen error: conditional in method emitted stack-imbalanced "
                    + "branches (then depth " + thenCtx.sm.depth() + " != else depth "
                    + elseCtx.sm.depth() + "). This would produce an unspendable script "
                    + "(see GitHub issue #99). binding='" + bindingName + "'.");
            }

            // Layer D: equal depth is not enough, the arms must agree slot by
            // slot on every name the parent can read after OP_ENDIF. A slot only
            // one arm names is skipped: a phase-3 placeholder, or the `if`'s own
            // value, which each arm binds under its own temporary. Two different
            // parent names at the same depth mean one path reads its
            // neighbour's value (#178). Emits no opcodes.
            for (int d = 0; d < thenCtx.sm.depth(); d++) {
                String tn = thenCtx.sm.peekAtDepth(d);
                String en = elseCtx.sm.peekAtDepth(d);
                if (tn == null || tn.isEmpty() || en == null || en.isEmpty() || tn.equals(en)) continue;
                if (preIfNames.contains(tn) && preIfNames.contains(en)) {
                    throw new RuntimeException(
                        "Internal codegen error: conditional arms leave different stack layouts "
                        + "(depth " + d + " holds '" + tn + "' after the then-arm and '" + en
                        + "' after the else-arm), so every later read of either slot would take "
                        + "the wrong value on one path (see GitHub issue #178). binding='"
                        + bindingName + "'.");
                }
            }

            // NEW-018 needs the arms' post-branch name MULTISET. Snapshotted here
            // because the arms' op lists are consumed immediately after this point.
            Map<String, Integer> postBranchCounts = thenCtx.sm.nameCounts();

            IfOp ifOp;
            if (!elseCtx.ops.isEmpty()) {
                ifOp = new IfOp(thenCtx.ops, elseCtx.ops);
            } else {
                ifOp = new IfOp(thenCtx.ops);
            }
            emitOp(ifOp);

            // Physical slots this method drops AFTER OP_ENDIF, while
            // reconciling the parent stackMap against the arms' results.
            // Counted because the invariant at the end of lowerIf cannot compare
            // the two depths directly: the post-ENDIF reconcile legitimately
            // ROLL/DROPs stale slots out from under the results, so those drops
            // have to be added back before comparing.
            int postEndifDrops = 0;

            // Reconcile parent stackMap with consumed names in both branches.
            //
            // NEW-018: counted by MULTIPLICITY, for the same reason phase 1 is.
            // When the arms consume the live slot of a name the parent holds
            // twice, the parent must give up one slot too — the set test kept
            // both, so the parent modelled one more slot than the arms
            // physically left and the adopt below saw armDepth == parentDepth
            // and pushed nothing at all.
            for (Map.Entry<String, Integer> e : preIfCounts.entrySet()) {
                String n = e.getKey();
                int excess = e.getValue() - postBranchCounts.getOrDefault(n, 0);
                while (excess > 0 && sm.has(n)) {
                    sm.removeAtDepth(sm.findDepth(n));
                    excess--;
                }
            }

            // #178: what the parent still models is exactly the slots both arms
            // inherited, and the arms were rolled into the parent's order above.
            // Checked rather than assumed. Emits no opcodes.
            {
                List<String> modelled = new ArrayList<>();
                for (String n : sm.slots) if (n != null && !n.isEmpty()) modelled.add(n);
                if (!modelled.equals(inheritedOrder)) {
                    throw new RuntimeException(
                        "Internal codegen error: after OP_ENDIF the parent models " + modelled
                        + " but both arms leave their inherited slots as " + inheritedOrder
                        + ". binding='" + bindingName + "'.");
                }
            }

            // C27: the N>=2 result reconcile below also applies when the else-
            // branch is PRESENT and BOTH arms wrote the same N mutable fields
            // (e.g. each branch runs `this.a = ...; this.b = ...`). This is the
            // else-present twin of the empty-else fix (#99 Bug 1). Without it,
            // lowerIf falls through to `push(bindingName)` further down —
            // registering ONE stackMap name for N physical results — so the
            // state serialization emits against the wrong slot (OP_NUM2BIN on a
            // byte string) and the continuation is unspendable (a funds-safety
            // bug). Only fire when both arms leave the identical top-N property
            // names in the identical order, so a single post-ENDIF reconcile is
            // valid regardless of which branch the spender takes. The single-
            // field same-property case (N==1, "turn flip") is unaffected — it
            // still takes the dedicated path below.
            int nResults = thenCtx.sm.depth() - sm.depth();
            boolean elseMatchesThenNResultLayout =
                !elseB.isEmpty()
                && nResults >= 2
                && elseCtx.sm.depth() - sm.depth() == nResults;
            if (elseMatchesThenNResultLayout) {
                for (int i = 0; i < nResults; i++) {
                    String tn = thenCtx.sm.peekAtDepth(i);
                    if (tn == null || tn.isEmpty() || !tn.equals(elseCtx.sm.peekAtDepth(i))) {
                        elseMatchesThenNResultLayout = false;
                        break;
                    }
                }
            }

            // X-0032, zero-result route: the fallback below registers the arms'
            // top slot under the `if`'s own name. When that slot is a local an
            // arm reassigned only inside a nested conditional, the parent keeps
            // the earlier copy under the local's name and every later read takes
            // it. Refuse (emits no opcodes). Same rule as the TS reference.
            Runnable refuseStaleFallbackAdopt = () -> {
                for (LoweringContext armCtx : List.of(thenCtx, elseCtx)) {
                    String top = armCtx.sm.depth() > 0 ? armCtx.sm.peekAtDepth(0) : null;
                    if (top != null && !top.isEmpty() && !top.equals(bindingName)
                            && f.readLater.contains(top) && sm.has(top)) {
                        throw new RuntimeException(
                            "conditional reassigns local '" + top + "' only inside a nested "
                            + "conditional of one arm, so '" + top + "' is not among the values the "
                            + "conditional merges and its new value would be discarded in favour "
                            + "of an earlier copy. Refusing rather than emit a script that checks "
                            + "the wrong value: also assign '" + top + "' directly in that arm, after "
                            + "the nested conditional.");
                    }
                }
            };

            // If expression may produce a result value on top
            if (nDeclared >= 1) {
                // DECLARED RESULTS. Both arms were normalised by
                // appendBranchResults and the layout check above proved they
                // hold exactly `results`, so the parent adopts them BY THE
                // DECLARED ORDER — no counting of trailing `__merge$` bindings,
                // no comparison of arm depths, no inference of which names are
                // still live. results[0] is the deepest slot, matching the order
                // pass 2 of the normalisation rebound them in.
                //
                // Then each parent slot the block shadows (the pre-`if` binding
                // of a merged local, the stale value of a written property) is
                // physically rolled out from under the results, exactly as the
                // pre-existing N>=2 reconcile did — which is why the four
                // `__merge$` goldens keep their bytes.
                for (String name : results) {
                    sm.push(name);
                }
                // How far below the result block the deepest stale slot sat.
                // Adopting a result puts it ON TOP, but its pre-`if` binding
                // lived at depth `d`, i.e. BENEATH the `d - nDeclared` slots in
                // between. Removing the stale copy does not reorder those, so
                // the adopted result has crossed them: the layout is rotated
                // even though the NAME SET and the DEPTH are both unchanged.
                // Invisible to the reconcile's name-set check and to Layer C's
                // depth check — the whole of issue #149.
                int sinkBelow = 0;
                for (int i = nDeclared - 1; i >= 0; i--) {
                    String name = results.get(i);
                    for (int d = nDeclared; d < sm.depth(); d++) {
                        if (name.equals(sm.peekAtDepth(d))) {
                            emitOp(new PushOp(PushValue.of(d)));
                            sm.push("");
                            emitOp(new RollOp(d));
                            sm.pop();
                            String rolled = sm.removeAtDepth(d);
                            sm.push(rolled);
                            emitOp(new DropOp());
                            sm.pop();
                            postEndifDrops++;
                            int crossed = d - nDeclared;
                            if (crossed < sinkBelow) {
                                sinkBelow--;
                            } else {
                                sinkBelow = crossed;
                            }
                            break;
                        }
                    }
                }

                // Restore the inherited layout: sink the result block back
                // under the `sinkBelow` slots it just crossed, so BOTH paths of
                // the enclosing `if` leave the same slot order and every
                // post-OP_ENDIF read resolves against the layout it was
                // generated for. Rolling the deepest item of the
                // (nDeclared + sinkBelow) window to the top, `sinkBelow` times,
                // lifts those slots back above the results while preserving
                // their own relative order.
                //
                // Applied unconditionally, NOT gated on this `if`'s own else:
                // the asymmetry belongs to the ENCLOSING `if`, which lowerIf
                // cannot see from here. Gating on an empty else was measured in
                // the TS tier and is WRONG — the #149 inner `if` HAS a real
                // else, so the gate disables the repair exactly where it is
                // needed.
                if (sinkBelow > 0) {
                    int windowSize = nDeclared + sinkBelow;
                    // F-0031: the lift is only sound for slots the results do not shadow.
                    // `x = x + 1n` copies `x` when the name is read again later, so the
                    // previous value stays behind as a dead slot still NAMED `x`. Lifted
                    // above the adopted result `x` it would win every later read. Leave the
                    // results on top then: the stack map already describes that layout, and
                    // an enclosing arm rolls its inherited slots back into its parent's
                    // order itself (#178).
                    int lifts = sinkBelow;
                    for (int d = nDeclared; d < windowSize; d++) {
                        if (results.contains(sm.peekAtDepth(d))) lifts = 0;
                    }
                    for (int j = 0; j < lifts; j++) {
                        emitOp(new PushOp(PushValue.of(windowSize - 1)));
                        sm.push("");
                        emitOp(new RollOp(windowSize - 1));
                        sm.pop();
                        String lifted = sm.removeAtDepth(windowSize - 1);
                        sm.push(lifted);
                    }
                }
            } else if (thenCtx.sm.depth() > sm.depth()
                && nResults >= 2
                && (elseB.isEmpty() || elseMatchesThenNResultLayout)) {
                // #99 Bug 1: a conditional write of N>=2 state fields leaves N
                // result values on top (new values if taken, preserved old
                // values if skipped). Record the N results in their on-stack
                // order, then physically remove the N stale old property values
                // that now sit beneath the result block.
                int resultCount = thenCtx.sm.depth() - sm.depth();
                for (int i = resultCount - 1; i >= 0; i--) {
                    String nm = thenCtx.sm.peekAtDepth(i);
                    sm.push((nm == null || nm.isEmpty()) ? bindingName : nm);
                }
                List<String> resultNames = new ArrayList<>();
                for (int i = 0; i < resultCount; i++) resultNames.add(sm.peekAtDepth(i));
                for (String name : resultNames) {
                    if (name == null || name.isEmpty()) continue;
                    for (int d = resultCount; d < sm.depth(); d++) {
                        if (name.equals(sm.peekAtDepth(d))) {
                            emitOp(new PushOp(PushValue.of(d)));
                            sm.push("");
                            emitOp(new RollOp(d));
                            sm.pop();
                            String rolled = sm.removeAtDepth(d);
                            sm.push(rolled);
                            emitOp(new DropOp());
                            sm.pop();
                            postEndifDrops++;
                            break;
                        }
                    }
                }
            } else if (thenCtx.sm.depth() > sm.depth()) {
                String thenTop = thenCtx.sm.peekAtDepth(0);
                String elseTop = elseCtx.sm.depth() > 0 ? elseCtx.sm.peekAtDepth(0) : "";
                boolean isProperty = false;
                for (AnfProperty p : properties) if (p.name().equals(thenTop)) { isProperty = true; break; }
                if (isProperty && thenTop != null && !thenTop.isEmpty() && thenTop.equals(elseTop)
                    && !thenTop.equals(bindingName) && sm.has(thenTop)) {
                    sm.push(thenTop);
                    postEndifDrops += rebalanceDuplicate(thenTop);
                } else if (thenTop != null && !thenTop.isEmpty() && !isProperty
                    && elseB.isEmpty() && !thenTop.equals(bindingName) && sm.has(thenTop)) {
                    sm.push(thenTop);
                    postEndifDrops += rebalanceDuplicate(thenTop);
                } else {
                    refuseStaleFallbackAdopt.run();
                    sm.push(bindingName);
                }
            } else if (elseCtx.sm.depth() > sm.depth()) {
                refuseStaleFallbackAdopt.run();
                sm.push(bindingName);
            } else {
                // Otherwise a void if — don't push a phantom.
            }

            // Layer C — branch result-depth invariant.
            //
            // The stackMap is the compiler's ONLY model of the stack, so a
            // stackMap that names FEWER slots than the arms physically left is
            // not detectable anywhere downstream: every later operand silently
            // resolves N slots off. That single failure mode produced the whole
            // 2026-08 branch/loop miscompile family — wrong-but-accepted state
            // continuations at best, and scripts the interpreter rejects
            // outright (locked funds) at worst.
            //
            // What must hold when lowerIf returns: the parent stackMap describes
            // exactly the physical stack. Both arms ended at armDepth (the
            // branch-balance guard above proves they agree), OP_ENDIF changes
            // nothing, and the only physical effect after it is the
            // postEndifDrops stale-slot drops the reconcile emitted. So:
            //
            //     sm.depth() + postEndifDrops == armDepth
            //
            // The naive sm.depth() == armDepth is WRONG — the reconcile
            // legitimately ROLL/DROPs stale slots out from under the results,
            // which is exactly what postEndifDrops counts.
            //
            // A failure here is always a codegen bug, never a user error. Emits
            // no opcodes: byte-neutral by construction. Same genre as the
            // branch-balance guard (#99), added for the same reason.
            int armDepth = thenCtx.sm.depth();
            if (sm.depth() + postEndifDrops != armDepth) {
                throw new IllegalStateException(
                    "Internal codegen error: branch result depth mismatch — the parent stack "
                    + "model does not describe the physical stack after OP_ENDIF (stackMap depth "
                    + sm.depth() + " + " + postEndifDrops + " post-ENDIF drop(s) != arm depth "
                    + armDepth + "). The arms leave " + (armDepth - sm.depth() - postEndifDrops)
                    + " more physical slot(s) than the compiler recorded, so every later operand "
                    + "would resolve to the wrong slot and the script would be wrong or "
                    + "unspendable. binding='" + bindingName + "'.");
            }

            if (sm.depth() > 0 && bindingName.equals(sm.peekAtDepth(0))
                && (thenCtx.leavesSpanOutput() || elseCtx.leavesSpanOutput())) {
                spanOutputs.add(bindingName);
            }

            trackDepth();

            if (thenCtx.maxDepth > maxDepth) maxDepth = thenCtx.maxDepth;
            if (elseCtx.maxDepth > maxDepth) maxDepth = elseCtx.maxDepth;
        }

        /** Drops the stale duplicate of {@code name}; returns the number of
         *  physical slots removed (0 or 1) so lowerIf can count post-ENDIF
         *  drops for its result-depth invariant. */
        private int rebalanceDuplicate(String name) {
            for (int d = 1; d < sm.depth(); d++) {
                if (name.equals(sm.peekAtDepth(d))) {
                    if (d == 1) {
                        emitOp(new NipOp());
                        sm.removeAtDepth(1);
                    } else {
                        emitOp(new PushOp(PushValue.of(d)));
                        sm.push("");
                        emitOp(new RollOp(d));
                        sm.pop();
                        String rolled = sm.removeAtDepth(d);
                        sm.push(rolled);
                        emitOp(new DropOp());
                        sm.pop();
                    }
                    return 1;
                }
            }
            return 0;
        }

        private static void dropAtDepth(LoweringContext ctx, int depth) {
            if (depth == 0) {
                ctx.emitOp(new DropOp());
                ctx.sm.pop();
            } else if (depth == 1) {
                ctx.emitOp(new NipOp());
                ctx.sm.removeAtDepth(1);
            } else {
                ctx.emitOp(new PushOp(PushValue.of(depth)));
                ctx.sm.push("");
                ctx.emitOp(new RollOp(depth));
                ctx.sm.pop();
                String rolled = ctx.sm.removeAtDepth(depth);
                ctx.sm.push(rolled);
                ctx.emitOp(new DropOp());
                ctx.sm.pop();
            }
        }

        // ---------------- loop ----------------

        /**
         * {@code lowerLoop} as a resumable {@link LowerTask} (N-264): the loop is
         * unrolled exactly as before, but a body binding that lowers a nested
         * body (if / inlined call / inner loop) runs as a child task.
         */
        final class LoopTask implements LowerTask {
            private final String bindingName;
            private final int count;
            private final List<AnfBinding> body;
            private final String iterVar;
            private final BigInteger start;
            private final int step;
            private final Integer loopBindingIndex;
            private final Map<String, Integer> enclosingLastUses;
            private boolean started;
            private Set<String> outerRefs;
            private Map<String, List<String>> outerArrays;
            private Map<String, Boolean> prevLocal;
            /** Current iteration, and body index within it ({@code -1}: not begun). */
            private int i;
            private int j = -1;
            private Map<String, Integer> lastUses;
            private runar.compiler.ir.ast.SourceLocation loopLoc;
            private boolean awaitingChild;
            /** F-0165: slots named like the iterator before this lap pushed it. */
            private int shadowed;
            /** What follows the loop in its sequence (F-0032). */
            private final List<AnfBinding> rest;
            /** F-0032: see the set-up in {@link #step}. */
            private Set<String> reaching;
            private final Set<String> liveMid = new LinkedHashSet<>();
            private final Set<String> liveFinal = new LinkedHashSet<>();
            private final Map<String, Integer> dropSuperseded = new HashMap<>();
            private Map<String, Integer> endOfMidLap;
            private Map<String, Integer> endOfFinalLap;
            private Map<String, Integer> prevLiveAtEnd;

            LoopTask(String bindingName, int count, List<AnfBinding> body, String iterVar,
                     BigInteger start, int step,
                     Integer loopBindingIndex, Map<String, Integer> enclosingLastUses,
                     List<AnfBinding> rest) {
                this.rest = rest;
                this.bindingName = bindingName;
                this.count = count;
                this.body = body;
                this.iterVar = iterVar;
                this.start = start;
                this.step = step;
                this.loopBindingIndex = loopBindingIndex;
                this.enclosingLastUses = enclosingLastUses;
            }

            /** F-0032: the body binding {@code name} has just been lowered. */
            private void dropSuperseded(String name) {
                Integer held = dropSuperseded.get(name);
                if (held != null) dropSupersededSlots(name, held);
            }

            @Override
            public LowerTask step() {
                if (!started) {
                    started = true;
                    // Names (re)defined anywhere inside the loop body, nested branches
                    // included. A name the body itself binds is NOT an outer ref —
                    // reassigned locals (e.g. `off = off + ...` inside an if) flow
                    // through lowerIf's branch-reassignment reconciliation, not through
                    // protection here.
                    Set<String> deepBodyBindingNames = collectDeepBindingNames(body);

                    Map<String, Boolean> bodyNames = new HashMap<>();
                    for (AnfBinding b : body) bodyNames.put(b.name(), true);

                    // Collect ALL outer-scope refs used anywhere in the body — including
                    // refs that only occur inside nested if-branches (collectRefs
                    // recurses). The previous top-level-only scan missed nested
                    // references: a const defined before the loop and referenced only
                    // inside an if-branch was consumed by the first iteration, making
                    // iteration 2 fail with "Value 'X' not found on stack".
                    outerRefs = new LinkedHashSet<>();
                    for (AnfBinding b : body) {
                        for (String ref : collectRefs(b.value())) {
                            if (!ref.equals(iterVar) && !deepBodyBindingNames.contains(ref)) {
                                outerRefs.add(ref);
                            }
                        }
                    }
                    // An inlined helper's caller-scope reads are outer refs of the
                    // body too (see extendLastUsesForHelpers): the next iteration
                    // reads them again.
                    Map<String, Integer> helperUses = new HashMap<>();
                    extendLastUsesForHelpers(body, helperUses);
                    for (String ref : helperUses.keySet()) {
                        if (!ref.equals(iterVar) && !deepBodyBindingNames.contains(ref)) outerRefs.add(ref);
                    }

                    // A local the body REBINDS and then READS AGAIN in the same
                    // iteration is carried across iterations through the rebound slot,
                    // so it must survive the body exactly like an outer ref.
                    // deepBodyBindingNames above excludes it precisely because the body
                    // binds it — which is what made the updated value consumable. See
                    // collectLoopCarriedRebinds.
                    for (String ref : collectLoopCarriedRebinds(body)) {
                        if (!ref.equals(iterVar)) {
                            outerRefs.add(ref);
                        }
                    }

                    // F-0032: the body's rebound locals whose value is still read
                    // once a lap ends, by the next lap (liveMid) or after the last
                    // one (liveFinal). What the enclosing scope reads is asked
                    // precisely: a read that comes after a rebinding there does not
                    // see this loop's value.
                    NameFlow flow = NameFlow.of(body);
                    NameFlow after = NameFlow.of(rest);
                    int enclosingSize = (loopBindingIndex == null ? 0 : loopBindingIndex + 1) + rest.size();
                    for (String n : deepBodyBindingNames) {
                        if (n.equals(iterVar)) continue;
                        boolean readAfterLoop = after.readFirst().contains(n)
                            || (!after.alwaysBound().contains(n)
                                && (liveAtEnd.containsKey(n)
                                    || (enclosingLastUses != null
                                        && enclosingLastUses.getOrDefault(n, -1) >= enclosingSize)));
                        if (readAfterLoop) liveFinal.add(n);
                        if (readAfterLoop || flow.readFirst().contains(n)) liveMid.add(n);
                    }
                    endOfMidLap = lastRebinds(liveMid, body);
                    endOfFinalLap = lastRebinds(liveFinal, body);
                    reaching = lastReadsReachingEnd(body);
                    // A name collectLoopCarriedRebinds already protects keeps the
                    // slot each rebinding shadows, as it always did. For the others
                    // the superseded slot is dropped at the rebinding, so that a
                    // later `if` cannot pick a stale copy. An arm goes on holding
                    // the name as often as its parent does: the reconcile in
                    // lowerIf counts same-named slots.
                    for (String n : reaching) {
                        if (!outerRefs.contains(n)
                            && (liveFinal.contains(n) || (count > 1 && liveMid.contains(n)))) {
                            dropSuperseded.put(n, Math.max(1, parentCounts.getOrDefault(n, 0)));
                        }
                    }

                    // F-081: an outer array_literal binding is metadata only — its
                    // ELEMENTS are the stack slots. Protecting the array name protects
                    // nothing, so the first iteration consumed the elements and the
                    // second failed with "value 't0' not found on stack". Protect the
                    // elements themselves.
                    outerArrays = new HashMap<>(arrayElements);
                    for (String ref : new ArrayList<>(outerRefs)) {
                        List<String> elems = outerArrays.get(ref);
                        if (elems != null) outerRefs.addAll(elems);
                    }

                    prevLocal = localBindings;
                    Map<String, Boolean> newLocal = new HashMap<>(prevLocal);
                    newLocal.putAll(bodyNames);
                    localBindings = newLocal;
                } else if (awaitingChild) {
                    awaitingChild = false;
                    refuseUnreadResult(body.get(j), lastUses);
                    dropRebindPredecessors(body.get(j).name()); // F-0130
                    dropSuperseded(body.get(j).name());
                    currentSourceLoc = loopLoc;
                    j++;
                }

                while (true) {
                    if (j < 0) {
                        if (i >= count) break;
                        // Push the iteration variable value (in case the loop body uses
                        // it). Iteration `i` binds `start + i*step` (issue #121);
                        // zero-start counting-up loops (start=0, step=1) reduce to
                        // BigInteger.valueOf(i), preserving the historical byte-for-byte
                        // lowering.
                        // F-0165: slots already carrying the iterator's name belong to an
                        // enclosing scope (an inlined helper's loop named like a caller local).
                        shadowed = sm.count(iterVar);
                        emitOp(new PushOp(PushValue.of(
                            start.add(BigInteger.valueOf((long) i * step)))));
                        sm.push(iterVar);
                        lastUses = computeLastUses(body, outerArrays);
                        extendLastUsesForHelpers(body, lastUses);

                        // Prevent outer-scope refs from being consumed by setting their
                        // last-use beyond any body binding index:
                        //  - non-final iterations: always (the next iteration re-reads them);
                        //  - the FINAL iteration: when the enclosing scope still references
                        //    them AFTER the loop. Previously the final iteration consumed
                        //    every outer ref at its last body use, so a method param (or
                        //    const) referenced after the loop was gone from the stack and
                        //    was silently lowered to an OP_0/empty push — compilation
                        //    succeeded, the env-based interpreter passed, but the emitted
                        //    Script failed at runtime (silent interpreter <-> Script
                        //    divergence).
                        boolean isFinalIteration = i == count - 1;
                        for (String ref : outerRefs) {
                            boolean usedAfterLoop = enclosingLastUses != null
                                && loopBindingIndex != null
                                && enclosingLastUses.getOrDefault(ref, -1) > loopBindingIndex;
                            if (!isFinalIteration || usedAfterLoop) {
                                lastUses.put(ref, body.size());
                            }
                        }
                        Set<String> live = isFinalIteration ? liveFinal : liveMid;
                        for (String n : reaching) {
                            if (live.contains(n)) lastUses.put(n, body.size());
                        }
                        prevLiveAtEnd = liveAtEnd;
                        liveAtEnd = isFinalIteration ? endOfFinalLap : endOfMidLap;

                        // F-259: each body binding's ops carry that binding's own
                        // location (a binding without one keeps the loop's). The
                        // iteration-variable push above and the cleanup below stay on
                        // the loop's location.
                        loopLoc = currentSourceLoc;
                        j = 0;
                    }
                    while (j < body.size()) {
                        AnfBinding b = body.get(j);
                        if (b.sourceLoc() != null) {
                            currentSourceLoc = b.sourceLoc();
                        }
                        LowerTask child;
                        try {
                            child = lowerBinding(b, body.subList(j + 1, body.size()), j, lastUses);
                        } catch (RuntimeException | Error e) {
                            currentSourceLoc = loopLoc;
                            throw e;
                        }
                        if (child != null) {
                            awaitingChild = true;
                            return child;
                        }
                        dropRebindPredecessors(b.name()); // F-0130
                        dropSuperseded(b.name());
                        currentSourceLoc = loopLoc;
                        j++;
                    }
                    liveAtEnd = prevLiveAtEnd;

                    // Clean up the iteration variable if it was not consumed by the body.
                    //
                    // R-186 / R-292: it is not always on TOP when that happens. A body
                    // whose last binding LEAVES a value — the accumulator
                    // `sum = sum + x`, which rebinds `sum` in place and ends holding it
                    // — buries the iteration variable one slot down. Dropping only at
                    // depth 0 left one slot behind per iteration, until the leak alone
                    // crossed MAX_STACK_DEPTH and the compiler refused a contract with
                    // a working set of three. Removing it wherever it sits is the same
                    // operation drainBranchPrivateResidue performs, spelled the same
                    // way.
                    //
                    // F-0165: inside an inlined helper, only when the body left the
                    // iterator's OWN slot. A name lookup alone also finds an enclosing
                    // slot of the same name — the caller's local — and dropped it once
                    // the body had consumed the iterator. The iterator is pushed above
                    // every such slot and every lookup of the name resolves to it while
                    // it lives, so when the count exceeds `shadowed` the shallowest
                    // match is the iterator. With no collision `shadowed` is 0: the old
                    // condition. Outside a helper the name test is kept as it was: the
                    // frontend alpha-renames a same-method collision (N-046), so only
                    // hand-built --ir reaches one, and its pinned bytes (F-0092) stay put.
                    boolean ownSlotLeft = inInlinedHelper
                        ? sm.count(iterVar) > shadowed
                        : sm.has(iterVar);
                    if (ownSlotLeft) {
                        int d = sm.findDepth(iterVar);
                        if (d == 0) {
                            emitOp(new DropOp());
                            sm.pop();
                        } else if (d == 1) {
                            emitOp(new NipOp());
                            sm.removeAtDepth(1);
                        } else {
                            emitOp(new PushOp(PushValue.of(d)));
                            sm.push("");
                            emitOp(new RollOp(d));
                            sm.pop();
                            String rolled = sm.removeAtDepth(d);
                            sm.push(rolled);
                            emitOp(new DropOp());
                            sm.pop();
                        }
                    }
                    i++;
                    j = -1;
                }

                localBindings = prevLocal;
                trackDepth();
                return null;
            }
        }

        // ---------------- assert ----------------

        void lowerAssert(String valueRef, int idx, Map<String, Integer> lastUses, boolean terminal) {
            bringToTop(valueRef, isLastUse(valueRef, idx, lastUses));
            if (!terminal) {
                sm.pop();
                emitOp(new OpcodeOp("OP_VERIFY"));
            }
            trackDepth();
        }

        // ---------------- update_prop ----------------

        void lowerUpdateProp(String propName, String valueRef, int idx, Map<String, Integer> lastUses) {
            bringToTop(valueRef, isLastUse(valueRef, idx, lastUses));
            sm.pop();
            sm.push(propName);

            if (!insideBranch) {
                for (int d = 1; d < sm.depth(); d++) {
                    if (propName.equals(sm.peekAtDepth(d))) {
                        if (d == 1) {
                            emitOp(new NipOp());
                            sm.removeAtDepth(1);
                        } else {
                            emitOp(new PushOp(PushValue.of(d)));
                            sm.push("");
                            emitOp(new RollOp(d));
                            sm.pop();
                            String rolled = sm.removeAtDepth(d);
                            sm.push(rolled);
                            emitOp(new DropOp());
                            sm.pop();
                        }
                        break;
                    }
                }
            }
            trackDepth();
        }

        // ---------------- get_state_script ----------------

        void lowerGetStateScript(String bindingName, AnfValue value) {
            List<AnfProperty> stateProps = new ArrayList<>();
            for (AnfProperty p : properties) if (!p.readonly()) stateProps.add(p);

            if (stateProps.isEmpty()) {
                emitOp(new PushOp(PushValue.ofHex("")));
                sm.push(bindingName);
                return;
            }

            // F-0048: a slot is consumed only when nothing after this call
            // reads the property. That always holds for the auto-injected
            // continuation (the last reader), so its bytes are unchanged; a
            // user call followed by a read copies, or every later read fell
            // back to the deploy-time placeholder and the continuation to a
            // literal 0.
            Set<String> consumable = value == null ? null : gssConsumable.get(value);
            boolean first = true;
            for (AnfProperty prop : stateProps) {
                if (sm.has(prop.name())) {
                    bringToTop(prop.name(), consumable != null && consumable.contains(prop.name()));
                } else if (prop.initialValue() != null) {
                    pushPropertyValue(prop.initialValue());
                    sm.push("");
                } else {
                    emitOp(new PushOp(PushValue.of(0)));
                    sm.push("");
                }

                // N-045: a fixed-width byte value must have its declared width.
                emitFixedWidthCheck(prop.type());

                // The width MUST come from numericStateTypeWidth — the same
                // table the reader splits on — or this continuation cannot be
                // re-read.
                int numericWidth = numericStateTypeWidth(prop.type());
                if (numericWidth > 0) {
                    emitOp(new PushOp(PushValue.of(numericWidth)));
                    sm.push("");
                    emitOp(new OpcodeOp("OP_NUM2BIN"));
                    sm.pop();
                } else if (isVariableLengthStateType(prop.type())) {
                    // Prepend the push-data length prefix (matching the SDK
                    // format). MUST classify exactly what the deserializer
                    // decodes, or the continuation this method builds cannot be
                    // read by the next spend: the reader would take the value's
                    // own first byte (a DER 0x30, say) as a push length.
                    emitPushDataEncode();
                }

                if (!first) {
                    sm.pop();
                    sm.pop();
                    emitOp(new OpcodeOp("OP_CAT"));
                    sm.push("");
                }
                first = false;
            }
            sm.pop();
            sm.push(bindingName);
            trackDepth();
        }

        // ---------------- check_preimage (OP_PUSH_TX) ----------------

        /**
         * Strip the BIP-143 scriptCode varint length prefix.
         *
         * <p>{@code [..., varint || scriptCode]} -&gt; {@code [..., scriptCode]}
         *
         * <p>All four varint shapes must be handled; stripping only the 1- and
         * 3-byte forms corrupts extraction for scripts whose scriptCode exceeds
         * 65,535 bytes (e.g. embedded BN254 verifiers) and surfaces as
         * {@code Invalid OP_SPLIT range} on regtest.
         */
        void emitStripScriptCodeVarint() {
            emitOp(new PushOp(PushValue.of(1)));
            sm.push("");
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop(); sm.pop();
            sm.push(""); // firstByte
            sm.push(""); // rest
            emitOp(new SwapOp());
            sm.swap();
            // Zero-pad firstByte before BIN2NUM so 0xfd/0xfe/0xff aren't
            // interpreted as negative script numbers.
            emitOp(new PushOp(PushValue.ofHex("00")));
            sm.push("");
            emitOp(new OpcodeOp("OP_CAT"));
            sm.pop(); sm.pop();
            sm.push("");
            emitOp(new OpcodeOp("OP_BIN2NUM"));
            // Stack: [..., rest, fb_num]

            // IF fb_num < 253: 1-byte varint, drop fb_num.
            emitOp(new DupOp());
            sm.dup();
            emitOp(new PushOp(PushValue.of(253)));
            sm.push("");
            emitOp(new OpcodeOp("OP_LESSTHAN"));
            sm.pop(); sm.pop();
            sm.push("");
            emitOp(new OpcodeOp("OP_IF"));
            sm.pop();
            StackMap smAt1ByteIf = sm.clone0();
            emitOp(new DropOp());
            sm.pop();
            emitOp(new OpcodeOp("OP_ELSE"));
            sm.slots.clear();
            sm.slots.addAll(smAt1ByteIf.slots);
            // ELSE: fb_num >= 253. Check 0xfe (5-byte varint) next.
            emitOp(new DupOp());
            sm.dup();
            emitOp(new PushOp(PushValue.of(254)));
            sm.push("");
            emitOp(new OpcodeOp("OP_NUMEQUAL"));
            sm.pop(); sm.pop();
            sm.push("");
            emitOp(new OpcodeOp("OP_IF"));
            sm.pop();
            StackMap smAtFEIf = sm.clone0();
            // THEN: 5-byte varint (0xfe + 4 bytes LE).
            emitOp(new DropOp());
            sm.pop();
            emitDropMoreVarintBytes(4);
            emitOp(new OpcodeOp("OP_ELSE"));
            sm.slots.clear();
            sm.slots.addAll(smAtFEIf.slots);
            // ELSE: fb_num != 254. Check 0xff (9-byte varint) next.
            // NOTE: 0xff is physically unreachable on BSV (it signifies a
            // scriptCode > 4 GiB, which no transaction policy permits). We
            // handle it explicitly here anyway so that any future change to
            // max-script-size doesn't turn this code path into silent
            // corruption.
            emitOp(new DupOp());
            sm.dup();
            emitOp(new PushOp(PushValue.of(255)));
            sm.push("");
            emitOp(new OpcodeOp("OP_NUMEQUAL"));
            sm.pop(); sm.pop();
            sm.push("");
            emitOp(new OpcodeOp("OP_IF"));
            sm.pop();
            StackMap smAtFFIf = sm.clone0();
            // THEN: 9-byte varint (0xff + 8 bytes LE).
            emitOp(new DropOp());
            sm.pop();
            emitDropMoreVarintBytes(8);
            emitOp(new OpcodeOp("OP_ELSE"));
            sm.slots.clear();
            sm.slots.addAll(smAtFFIf.slots);
            // ELSE: fb_num must be 253 (0xfd) — 3-byte varint.
            emitOp(new DropOp());
            sm.pop();
            emitDropMoreVarintBytes(2);
            emitOp(new OpcodeOp("OP_ENDIF"));
            emitOp(new OpcodeOp("OP_ENDIF"));
            emitOp(new OpcodeOp("OP_ENDIF"));
        }

        /**
         * Whether the deployed locking script carries a trailing
         * {@code OP_RETURN || state} section at all (R-010).
         *
         * <p>NOT the same question as "is the state section empty". A
         * StatefulSmartContract with zero mutable properties compiles to an
         * artifact with no state fields, and the SDK's {@code getLockingScript}
         * appends neither the separator nor any payload — the deployed script
         * IS the code part. {@link #fixedStateSectionLength} answers 0 for that
         * shape, which reads as "a fixed section of length zero" and made
         * clause 8a pin {@code SIZE(rest) == 1} for a remainder that is always
         * empty, locking the contract's funds.
         */
        boolean hasStateSection() {
            for (AnfProperty prop : properties) {
                if (!prop.readonly()) return true;
            }
            return false;
        }

        /**
         * Byte length of the serialized state section (excluding the OP_RETURN
         * separator) when every mutable property is fixed-size, and {@code -1}
         * otherwise. Mirrors the size table in {@link #lowerDeserializeState};
         * a ByteString property makes the section variable-length and its exact
         * length un-pinnable at compile time.
         *
         * <p>Only meaningful when {@link #hasStateSection()} is true: with no
         * mutable properties the sum is vacuously 0, which means "no section",
         * not "an empty section".
         */
        int fixedStateSectionLength() {
            int total = 0;
            for (AnfProperty prop : properties) {
                if (prop.readonly()) continue;
                switch (prop.type()) {
                    case "bigint", "RabinSig", "RabinPubKey" -> total += 8;
                    case "boolean" -> total += 1;
                    case "PubKey" -> total += 33;
                    case "Addr", "Ripemd160" -> total += 20;
                    case "Sha256" -> total += 32;
                    case "Point", "P256Point" -> total += 64;
                    case "P384Point" -> total += 96;
                    default -> {
                        return -1;
                    }
                }
            }
            return total;
        }

        /**
         * Bind the spender-supplied {@code _codePart} witness to the script that
         * is actually executing (R-010 / CL-BUG-091).
         *
         * <p>{@code _codePart} is the locking script minus the trailing
         * {@code OP_RETURN || state} section. It is pushed by the spender and
         * OP_CAT'd verbatim as the script prefix of every reconstructed
         * state-continuation output, so an unauthenticated {@code _codePart} is
         * a complete break: the spender picks the script the contract's own
         * funds move to.
         *
         * <p>With the OP_CODESEPARATOR hoisted to offset 1 of the locking
         * script, the BIP-143 scriptCode carried in the (already tx-bound)
         * preimage is
         *
         * <pre>scriptCode = lockingScript[2:] = codePart[2:] || 0x6a || state</pre>
         *
         * so the whole of {@code _codePart} is recoverable from it:
         *
         * <pre>codePart == 0x61ab || scriptCode[0 : SIZE(codePart) - 2]</pre>
         *
         * plus a pin on the split point, without which a spender could claim a
         * SHORTER code part whose bytes are a genuine prefix — in the degenerate
         * case just the two prologue bytes, which turns the continuation output
         * into a bare OP_RETURN that anyone can spend.
         *
         * <p>Consumes nothing: {@code [..., preimage]} in,
         * {@code [..., preimage]} out, aborting the script via OP_EQUALVERIFY
         * when the witness does not match.
         */
        void emitCodePartAuthentication() {
            // 1. Work on a copy — the caller still needs the preimage.
            emitOp(new DupOp());
            sm.dup();

            // 2. Drop the fixed 104-byte BIP-143 header.
            emitOp(new PushOp(PushValue.of(104)));
            sm.push("");
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop(); sm.pop();
            sm.push(""); sm.push("");
            emitOp(new NipOp());
            sm.pop(); sm.pop();
            sm.push("");

            // 3. Drop the fixed 52-byte tail (amount 8 + nSequence 4 +
            //    hashOutputs 32 + nLocktime 4 + sighashType 4).
            emitOp(new OpcodeOp("OP_SIZE"));
            sm.push("");
            emitOp(new PushOp(PushValue.of(52)));
            sm.push("");
            emitOp(new OpcodeOp("OP_SUB"));
            sm.pop(); sm.pop();
            sm.push("");
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop(); sm.pop();
            sm.push(""); sm.push("");
            emitOp(new DropOp());
            sm.pop();

            // 4. Strip the length varint. Stack: [..., preimage, scriptCode]
            emitStripScriptCodeVarint();

            // 5. Copy the witness code part up.
            bringToTop("_codePart", false);
            sm.renameAtDepth(0, "");

            // 6. n = SIZE(codePart) - 2 (the two prologue bytes scriptCode
            //    excludes).
            emitOp(new OpcodeOp("OP_SIZE"));
            sm.push("");

            // 6a. R-095 — pin SIZE(codePart) itself on the VARIABLE-length-state
            //     path.
            //
            //     Clause 8a below pins the split point through the REMAINDER's
            //     length, which only works while the state section is a
            //     compile-time constant. With a ByteString state field it is
            //     not, 8a is skipped, and the only surviving constraint on where
            //     the code part ENDS is 8b's `rest[0] == 0x6a` — which a genuine
            //     PREFIX of the executing script satisfies at any offset whose
            //     byte happens to be 0x6a.
            //
            //     The state's length is unknown at compile time; the CODE's is
            //     not. The emitted template's byte length is fixed once emit
            //     finishes, and the only thing deployment adds is the growth of
            //     the OP_0 placeholders. So the emitter back-patches
            //     `emittedLength + delta` and pins SIZE(codePart) against it
            //     directly, which no truncation can satisfy.
            //
            //     Stack effect is NET ZERO — the stack map is untouched.
            if (hasStateSection() && fixedStateSectionLength() < 0) {
                // delta / exact are refined by pinCodePartLength once every
                // method has been lowered; the defaults are the SAFE ones:
                // exact=false makes the length a deploy-time slot (N-051) that
                // the SDK fills with the real deployed code-part length, so no
                // truncated _codePart can satisfy it.
                emitOp(new VerifyCodePartLenOp(0, false));
            }

            emitOp(new PushOp(PushValue.of(2)));
            sm.push("");
            emitOp(new OpcodeOp("OP_SUB"));
            sm.pop(); sm.pop();
            sm.push("");

            // 7. Reorder to [..., codePart, scriptCode, n].
            emitOp(new RotOp());
            String rotated = sm.removeAtDepth(2);
            sm.push(rotated);
            emitOp(new SwapOp());
            sm.swap();

            // 8. Split scriptCode at n into the claimed code tail and the
            //    remainder.
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop(); sm.pop();
            sm.push(""); sm.push("");

            // 8a. Pin the split point. R-010: with no mutable properties there
            //     is no state section and no separator — the deployed script is
            //     exactly the code part, so the remainder must be EMPTY.
            boolean hasState = hasStateSection();
            int fixedStateLen = hasState ? fixedStateSectionLength() : 0;
            if (fixedStateLen >= 0) {
                int restLen = hasState ? 1 + fixedStateLen : 0;
                emitOp(new OpcodeOp("OP_SIZE"));
                sm.push("");
                emitOp(new PushOp(PushValue.of(restLen)));
                sm.push("");
                emitOp(new OpcodeOp("OP_NUMEQUALVERIFY"));
                sm.pop(); sm.pop();
            }
            // 8b. When a state section exists, the byte immediately after the
            //     code part must be the OP_RETURN separator. With no state
            //     section clause 8a has already pinned the remainder to zero
            //     bytes, which is strictly stronger than any byte test.
            if (hasState) {
                emitOp(new PushOp(PushValue.of(1)));
                sm.push("");
                emitOp(new OpcodeOp("OP_SPLIT"));
                sm.pop(); sm.pop();
                sm.push(""); sm.push("");
                emitOp(new DropOp());
                sm.pop();
                emitOp(new PushOp(PushValue.ofHex("6a")));
                sm.push("");
                emitOp(new OpcodeOp("OP_EQUALVERIFY"));
                sm.pop(); sm.pop();
            } else {
                // Clause 8a consumed the remainder's SIZE but not the
                // remainder; with 8b skipped it is dead and must still be
                // dropped so the stack shape matches the state-bearing path.
                emitOp(new DropOp());
                sm.pop();
            }

            // 9. Prepend the two prologue bytes (OP_NOP, OP_CODESEPARATOR).
            emitOp(new PushOp(PushValue.ofHex("61ab")));
            sm.push("");
            emitOp(new SwapOp());
            sm.swap();
            emitOp(new OpcodeOp("OP_CAT"));
            sm.pop(); sm.pop();
            sm.push("");

            // 10. Byte-for-byte or the script dies here.
            emitOp(new OpcodeOp("OP_EQUALVERIFY"));
            sm.pop(); sm.pop();
        }

        void lowerCheckPreimage(String bindingName, String preimage, Integer sighashFlag,
                                String bindingVariant, int idx, Map<String, Integer> lastUses) {
            // OP_PUSH_TX: verify the pushed BIP-143 sighash preimage is bound to
            // the current spending transaction. The signature is DERIVED FROM THE
            // PREIMAGE ON CHAIN (Optimal OP_PUSH_TX): s = (hash256(preimage) + r)*
            // k⁻¹ mod n, with fixed nonce k and privkey d=1 (pubkey = G).
            // OP_CHECKSIG(sig, G) then passes iff hash256(preimage) equals the
            // node's real tx sighash — closing BUG-100. The unlocking script
            // pushes ONLY <preimage> (no witness signature). See
            // emitCheckPreimageBinding for the construction.

            if (!scriptLevelCodeSeparator) {
                // No `_codePart` anywhere in this contract, so nothing needs
                // authenticating: keep the pre-R-010 layout — a separator right
                // here, at the method's entry, which keeps scriptCode (and the
                // preimage) small.
                //
                // This is not just an optimisation. Widening scriptCode to the
                // whole script would move the separator IN FRONT of any user
                // `checkSig` in the method, and `packages/runar-sdk` signs a
                // stateless contract's user signature over the FULL locking
                // script — the node would then verify it against `script[2:]`
                // and the spend would fail (`examples/ts/covenant-vault`).
                emitOp(new OpcodeOp("OP_CODESEPARATOR"));
            }
            // Otherwise NO OP_CODESEPARATOR is emitted here. R-010 /
            // CL-BUG-091: a per-method separator left the dispatch preamble and
            // every preceding method body invisible to the running script, and
            // those are exactly the bytes the spender-supplied `_codePart`
            // claims to reproduce. The separator is emitted once instead, at
            // offset 1 of the locking script (see Emit#runResultFull).

            // Bring the preimage to the top (kept for field extractors below).
            bringToTop(preimage, isLastUse(preimage, idx, lastUses));

            // Derive + verify the signature on-chain (single opaque raw_bytes
            // blob). For the default ALL|FORKID (sighashFlag null) the blob is
            // byte-identical to the pinned cross-tier constant; issue #123 lets a
            // method declare a different mode, which only changes the appended
            // sighash flag byte. Net stack effect is zero.
            emitCheckPreimageBinding(sighashFlag, bindingVariant);

            // R-010: the preimage is now proven to be THIS transaction's
            // preimage, so its scriptCode field is authentic. Pin the
            // spender-supplied `_codePart` to it before any continuation output
            // is built from it.
            if (sm.has("_codePart")) {
                emitCodePartAuthentication();
            }

            // Preimage remains on top. Rename for field extractors.
            sm.pop();
            sm.push(bindingName);
            trackDepth();
        }

        /**
         * Emit the on-chain preimage binding as one opaque raw_bytes op. Net
         * stack effect is 0 (preimage in → preimage out), declared as in=1/out=1
         * so the static analyzer keeps the depth consistent. The bytes are the
         * canonical construction shared byte-for-byte by all seven tiers for the
         * default ALL|FORKID mode; issue #123 swaps only the appended sighash
         * flag byte for a non-default declared mode.
         */
        void emitCheckPreimageBinding(Integer sighashFlag, String bindingVariant) {
            emitOp(new RawBytesOp(Emit.hexToBytes(checkPreimageBindingHex(sighashFlag, bindingVariant)), 1, 1));
        }

        // ---------------- deserialize_state ----------------

        void lowerDeserializeState(String preimageRef, int idx, Map<String, Integer> lastUses) {
            List<AnfProperty> stateProps = new ArrayList<>();
            List<Integer> propSizes = new ArrayList<>();
            boolean hasVariableLength = false;
            for (AnfProperty p : properties) {
                if (p.readonly()) continue;
                stateProps.add(p);
                int sz;
                switch (p.type()) {
                    case "bigint", "RabinSig", "RabinPubKey" -> sz = 8;
                    case "boolean" -> sz = 1;
                    case "PubKey" -> sz = 33;
                    case "Addr", "Ripemd160" -> sz = 20;
                    case "Sha256" -> sz = 32;
                    case "Point", "P256Point" -> sz = 64;
                    case "P384Point" -> sz = 96;
                    case "ByteString", "Sig", "SigHashPreimage" -> {
                        sz = -1;
                        hasVariableLength = true;
                    }
                    default -> throw new RuntimeException("deserialize_state: unsupported type: " + p.type());
                }
                propSizes.add(sz);
            }

            if (stateProps.isEmpty()) return;

            bringToTop(preimageRef, isLastUse(preimageRef, idx, lastUses));

            // Skip first 104 bytes (header), drop prefix
            emitOp(new PushOp(PushValue.of(104)));
            sm.push("");
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop(); sm.pop();
            sm.push(""); sm.push("");
            emitOp(new NipOp());
            sm.pop(); sm.pop();
            sm.push("");

            // Drop tail 44 bytes
            emitOp(new OpcodeOp("OP_SIZE"));
            sm.push("");
            emitOp(new PushOp(PushValue.of(44)));
            sm.push("");
            emitOp(new OpcodeOp("OP_SUB"));
            sm.pop(); sm.pop();
            sm.push("");
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop(); sm.pop();
            sm.push(""); sm.push("");
            emitOp(new DropOp());
            sm.pop();

            // Drop amount (last 8 bytes)
            emitOp(new OpcodeOp("OP_SIZE"));
            sm.push("");
            emitOp(new PushOp(PushValue.of(8)));
            sm.push("");
            emitOp(new OpcodeOp("OP_SUB"));
            sm.pop(); sm.pop();
            sm.push("");
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop(); sm.pop();
            sm.push(""); sm.push("");
            emitOp(new DropOp());
            sm.pop();

            if (!hasVariableLength) {
                int stateLen = 0;
                for (int s : propSizes) stateLen += s;
                // Extract last stateLen bytes
                emitOp(new OpcodeOp("OP_SIZE"));
                sm.push("");
                emitOp(new PushOp(PushValue.of(stateLen)));
                sm.push("");
                emitOp(new OpcodeOp("OP_SUB"));
                sm.pop(); sm.pop();
                sm.push("");
                emitOp(new OpcodeOp("OP_SPLIT"));
                sm.pop(); sm.pop();
                sm.push(""); sm.push("");
                emitOp(new NipOp());
                sm.pop(); sm.pop();
                sm.push("");

                splitFixedStateFields(stateProps, propSizes);
            } else if (!sm.has("_codePart")) {
                // Variable-length state but _codePart not available (terminal
                // method). Skip deserialization — the method body doesn't use
                // mutable state. Drop the varint+scriptCode from the stack.
                emitOp(new DropOp());
                sm.pop();
            } else {
                // Variable-length path: ByteString / Sig / SigHashPreimage
                // fields present. We need _codePart to compute the state
                // offset at runtime.
                //
                // After the steps above we have [varint || scriptCode] on the
                // stack and need to strip the BIP-143 scriptCode varint
                // prefix:
                //   length < 0xfd:        1 byte
                //   length <= 0xffff:     0xfd + 2 bytes LE  (3 bytes)
                //   length <= 0xffffffff: 0xfe + 4 bytes LE  (5 bytes)
                //   otherwise:            0xff + 8 bytes LE  (9 bytes)
                //
                // We must support all four shapes; stripping only 1- and
                // 3-byte varints corrupts state extraction for scripts whose
                // scriptCode exceeds 65,535 bytes (e.g. embedded BN254
                // verifiers) and surfaces as `Invalid OP_SPLIT range` on
                // regtest.
                emitStripScriptCodeVarint();
                // --- Stack: [..., scriptCode] ---

                // Compute skip = SIZE(_codePart) - codeSepIdx.
                bringToTop("_codePart", false); // PICK _codePart
                emitOp(new OpcodeOp("OP_SIZE"));
                sm.push("");
                emitOp(new NipOp());
                sm.pop(); sm.pop();
                sm.push("");
                // Push codeSepIndex — the emitter fills in the actual value
                emitOp(new PushCodeSepIndexOp());
                sm.push("");
                emitOp(new OpcodeOp("OP_SUB"));
                sm.pop(); sm.pop();
                sm.push("");
                // Stack: [..., scriptCode, skip]

                // Split scriptCode at skip to get state.
                emitOp(new OpcodeOp("OP_SPLIT"));
                sm.pop(); sm.pop();
                sm.push(""); // prefix (postSepCode + 0x6a)
                sm.push(""); // state
                emitOp(new NipOp());
                sm.pop(); sm.pop();
                sm.push(""); // state bytes on top

                // Parse state fields left-to-right.
                parseVariableLengthStateFields(stateProps, propSizes);
            }
            trackDepth();
        }

        // Drop `n` more varint bytes from the top-of-stack `rest`.
        // Stack in:  [..., rest]
        // Stack out: [..., rest_minus_n]
        private void emitDropMoreVarintBytes(int n) {
            emitOp(new PushOp(PushValue.of(n)));
            sm.push("");
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop(); sm.pop();
            sm.push(""); sm.push("");
            emitOp(new NipOp());
            sm.pop(); sm.pop();
            sm.push("");
        }

        // Parse state fields left-to-right when at least one field is a
        // variable-length byte-string (ByteString, Sig, SigHashPreimage).
        // Mirrors {@code parseVariableLengthStateFields} in
        // {@code compilers/go/codegen/stack.go}.
        private void parseVariableLengthStateFields(List<AnfProperty> stateProps, List<Integer> sizes) {
            if (stateProps.size() == 1) {
                AnfProperty p = stateProps.get(0);
                if (isVariableLengthStateType(p.type())) {
                    // Single variable-length byte-string field: decode push-data
                    // prefix; the remainder must be empty (N-044).
                    emitPushDataDecode(); // [..., data, remaining]
                    emitAssertStateConsumed(); // [..., data]
                } else if (isNumericStateType(p.type())) {
                    emitOp(new OpcodeOp("OP_BIN2NUM"));
                }
                sm.pop();
                sm.push(p.name());
            } else {
                for (int i = 0; i < stateProps.size(); i++) {
                    AnfProperty p = stateProps.get(i);
                    if (i < stateProps.size() - 1) {
                        if (isVariableLengthStateType(p.type())) {
                            // Variable-length byte-string: decode push-data
                            // prefix, extract data.
                            emitPushDataDecode(); // [..., data, rest]
                            sm.pop(); sm.pop();
                            sm.push(p.name());
                            sm.push(""); // rest on top
                        } else {
                            int sz = sizes.get(i);
                            emitOp(new PushOp(PushValue.of(sz)));
                            sm.push("");
                            emitOp(new OpcodeOp("OP_SPLIT"));
                            sm.pop(); sm.pop();
                            sm.push(""); sm.push("");
                            emitOp(new SwapOp());
                            sm.swap();
                            if (isNumericStateType(p.type())) {
                                emitOp(new OpcodeOp("OP_BIN2NUM"));
                            }
                            emitOp(new SwapOp());
                            sm.swap();
                            sm.pop(); sm.pop();
                            sm.push(p.name());
                            sm.push("");
                        }
                    } else {
                        // Last field: it must consume the state section
                        // exactly (N-044).
                        if (isVariableLengthStateType(p.type())) {
                            emitPushDataDecode(); // [..., data, remaining]
                            emitAssertStateConsumed(); // [..., data]
                        } else {
                            emitOp(new PushOp(PushValue.of(sizes.get(i))));
                            sm.push("");
                            emitOp(new OpcodeOp("OP_SPLIT"));
                            sm.pop(); sm.pop();
                            sm.push(""); sm.push("");
                            emitAssertStateConsumed(); // [..., field]
                            if (isNumericStateType(p.type())) {
                                emitOp(new OpcodeOp("OP_BIN2NUM"));
                            }
                        }
                        sm.pop();
                        sm.push(p.name());
                    }
                }
            }
        }

        // emitPushDataDecode emits opcodes that decode a push-data-encoded
        // ByteString from the state bytes on top of the stack.
        // Expects stack: [..., state_bytes]
        // Leaves stack:  [..., data, remaining_state]
        // Accepts exactly the headers emitPushDataEncode writes: < 76 (the
        // header is the length), 0x4c (1-byte length), 0x4d (2-byte LE), 0x4e
        // (4-byte LE); any other header fails the script. The header and every
        // length are read UNSIGNED (emitUnsignedBin2Num) -- bare OP_BIN2NUM
        // read 0x80 as 0 and 0x81..0xff as negative (N-044).
        // Mirrors {@code emitPushDataDecode} in
        // {@code compilers/go/codegen/stack.go}.
        private void emitPushDataDecode() {
            emitOp(new PushOp(PushValue.of(1)));
            sm.push("");
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop(); sm.pop();
            sm.push(""); sm.push("");
            emitOp(new SwapOp());
            sm.swap();
            emitUnsignedBin2Num(); // [..., rest, hb]
            emitOp(new DupOp());
            sm.push("");
            emitOp(new PushOp(PushValue.of(76)));
            sm.push("");
            emitOp(new OpcodeOp("OP_LESSTHAN"));
            sm.pop(); sm.pop();
            sm.push("");

            emitOp(new OpcodeOp("OP_IF"));
            sm.pop();
            StackMap smAfterOuterIf = sm.clone0();

            // THEN: hb < 76 → direct length
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop(); sm.pop();
            sm.push(""); sm.push("");
            StackMap smEndTarget = sm.clone0();

            emitOp(new OpcodeOp("OP_ELSE"));
            sm.slots.clear();
            sm.slots.addAll(smAfterOuterIf.slots);

            // ELSE: map the header to its length width (1, 2 or 4).
            emitOp(new DupOp());
            sm.push("");
            emitOp(new PushOp(PushValue.of(76)));
            sm.push("");
            emitOp(new OpcodeOp("OP_NUMEQUAL"));
            sm.pop(); sm.pop();
            sm.push("");
            emitOp(new OpcodeOp("OP_IF"));
            sm.pop();
            StackMap smAfterPd1If = sm.clone0();
            // 0x4c → width 1
            emitOp(new DropOp());
            sm.pop();
            emitOp(new PushOp(PushValue.of(1)));
            sm.push("");
            StackMap smWidth = sm.clone0();

            emitOp(new OpcodeOp("OP_ELSE"));
            sm.slots.clear();
            sm.slots.addAll(smAfterPd1If.slots);
            emitOp(new DupOp());
            sm.push("");
            emitOp(new PushOp(PushValue.of(77)));
            sm.push("");
            emitOp(new OpcodeOp("OP_NUMEQUAL"));
            sm.pop(); sm.pop();
            sm.push("");
            emitOp(new OpcodeOp("OP_IF"));
            sm.pop();
            StackMap smAfterPd2If = sm.clone0();
            // 0x4d → width 2
            emitOp(new DropOp());
            sm.pop();
            emitOp(new PushOp(PushValue.of(2)));
            sm.push("");

            emitOp(new OpcodeOp("OP_ELSE"));
            sm.slots.clear();
            sm.slots.addAll(smAfterPd2If.slots);
            // 0x4e → width 4; any other header fails the script
            emitOp(new PushOp(PushValue.of(78)));
            sm.push("");
            emitOp(new OpcodeOp("OP_NUMEQUALVERIFY"));
            sm.pop(); sm.pop();
            emitOp(new PushOp(PushValue.of(4)));
            sm.push("");

            emitOp(new OpcodeOp("OP_ENDIF"));
            emitOp(new OpcodeOp("OP_ENDIF"));
            sm.slots.clear();
            sm.slots.addAll(smWidth.slots);
            // [..., rest, width]
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop(); sm.pop();
            sm.push(""); sm.push("");
            emitOp(new SwapOp());
            sm.swap();
            emitUnsignedBin2Num(); // [..., rest2, len]
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop(); sm.pop();
            sm.push(""); sm.push("");

            emitOp(new OpcodeOp("OP_ENDIF"));
            sm.slots.clear();
            sm.slots.addAll(smEndTarget.slots);
        }

        // Fail the script unless the value on top (the rest of the state
        // section after the last field) is empty, and pop it: the last state
        // field must consume the state section exactly (N-044).
        private void emitAssertStateConsumed() {
            emitOp(new PushOp(PushValue.of(0)));
            sm.push("");
            emitOp(new OpcodeOp("OP_EQUALVERIFY"));
            sm.pop(); sm.pop();
        }

        /**
         * Assert that the value on top of the stack has exactly the declared
         * width of its fixed-width type (Sha256, PubKey, Addr, Ripemd160,
         * Point, P256Point, P384Point):
         * {@code [..., value] OP_SIZE <width> OP_NUMEQUALVERIFY -> [..., value]}.
         * No-op for every other type. Two callers:
         *
         * <ul>
         *   <li>N-045, state writes: before a fixed-width state value is
         *   committed to a continuation. The writer copies these values as
         *   they are and the next spend's reader slices each at its declared
         *   width, so a wrong-width value shifts every later field.</li>
         *   <li>#180 / #213, public-method parameters:
         *   {@link #emitFixedWidthParamGate}, at method entry (this includes
         *   the compiler-injected {@code _changePKH}).</li>
         * </ul>
         */
        private void emitFixedWidthCheck(String type) {
            int width = fixedWidthStateBytes(type);
            if (width == 0) return;
            emitOp(new OpcodeOp("OP_SIZE"));
            sm.push("");
            emitOp(new PushOp(PushValue.of(width)));
            sm.push("");
            emitOp(new OpcodeOp("OP_NUMEQUALVERIFY"));
            sm.pop(); sm.pop();
        }

        private void splitFixedStateFields(List<AnfProperty> stateProps, List<Integer> sizes) {
            if (stateProps.size() == 1) {
                AnfProperty p = stateProps.get(0);
                if (isNumericStateType(p.type())) {
                    emitOp(new OpcodeOp("OP_BIN2NUM"));
                }
                sm.pop();
                sm.push(p.name());
            } else {
                for (int i = 0; i < stateProps.size(); i++) {
                    AnfProperty p = stateProps.get(i);
                    int sz = sizes.get(i);
                    if (i < stateProps.size() - 1) {
                        emitOp(new PushOp(PushValue.of(sz)));
                        sm.push("");
                        emitOp(new OpcodeOp("OP_SPLIT"));
                        sm.pop(); sm.pop();
                        sm.push(""); sm.push("");
                        emitOp(new SwapOp());
                        sm.swap();
                        if (isNumericStateType(p.type())) {
                            emitOp(new OpcodeOp("OP_BIN2NUM"));
                        }
                        emitOp(new SwapOp());
                        sm.swap();
                        sm.pop(); sm.pop();
                        sm.push(p.name());
                        sm.push("");
                    } else {
                        if (isNumericStateType(p.type())) {
                            emitOp(new OpcodeOp("OP_BIN2NUM"));
                        }
                        sm.pop();
                        sm.push(p.name());
                    }
                }
            }
        }

        // ---------------- add_output / add_raw_output ----------------

        void lowerAddOutput(String bindingName, String satoshis, List<String> stateValues,
                            String preimage, int idx, Map<String, Integer> lastUses) {
            List<AnfProperty> stateProps = new ArrayList<>();
            for (AnfProperty p : properties) if (!p.readonly()) stateProps.add(p);
            List<String> outputOperands = new ArrayList<>();
            outputOperands.add(satoshis);
            outputOperands.addAll(stateValues);

            // Step 1: Bring _codePart to top (PICK)
            bringToTop("_codePart", false);

            // Step 2: Append OP_RETURN byte — but ONLY when there is a state
            // section for it to separate. R-010: with zero mutable properties
            // the SDK's getLockingScript emits the bare code and stops, so a
            // separator here would make the continuation output one byte longer
            // than the script the SDK deploys.
            if (!stateProps.isEmpty()) {
                emitOp(new PushOp(PushValue.ofHex("6a")));
                sm.push("");
                emitOp(new OpcodeOp("OP_CAT"));
                sm.pop(); sm.pop();
                sm.push("");
            }

            // Step 3: Serialise each state value
            int cnt = Math.min(stateValues.size(), stateProps.size());
            for (int i = 0; i < cnt; i++) {
                String valueRef = stateValues.get(i);
                AnfProperty prop = stateProps.get(i);
                bringToTop(valueRef, operandConsume(valueRef, outputOperands, idx, lastUses));
                // N-045: a fixed-width byte value must have its declared width.
                emitFixedWidthCheck(prop.type());
                // Same table as the reader — see numericStateTypeWidth.
                int numericWidth = numericStateTypeWidth(prop.type());
                if (numericWidth > 0) {
                    emitOp(new PushOp(PushValue.of(numericWidth)));
                    sm.push("");
                    emitOp(new OpcodeOp("OP_NUM2BIN"));
                    sm.pop();
                } else if (isVariableLengthStateType(prop.type())) {
                    // Push-data length prefix — MUST match what the
                    // deserializer decodes.
                    emitPushDataEncode();
                }
                sm.pop(); sm.pop();
                emitOp(new OpcodeOp("OP_CAT"));
                sm.push("");
            }

            // Step 4: Compute varint prefix
            emitOp(new OpcodeOp("OP_SIZE"));
            sm.push("");
            emitVarintEncoding();

            // Step 5: SWAP CAT
            emitOp(new SwapOp());
            sm.swap();
            sm.pop(); sm.pop();
            emitOp(new OpcodeOp("OP_CAT"));
            sm.push("");

            // Step 6: Prepend satoshis as 8-byte LE
            bringToTop(satoshis, operandConsume(satoshis, outputOperands, idx, lastUses));
            emitOp(new PushOp(PushValue.of(8)));
            sm.push("");
            emitOp(new OpcodeOp("OP_NUM2BIN"));
            sm.pop();
            emitOp(new SwapOp());
            sm.swap();
            sm.pop(); sm.pop();
            emitOp(new OpcodeOp("OP_CAT"));
            sm.push("");

            sm.pop();
            sm.push(bindingName);
            trackDepth();
        }

        void lowerAddRawOutput(String bindingName, String satoshis, String scriptBytes,
                               int idx, Map<String, Integer> lastUses) {
            bringToTop(scriptBytes, operandConsume(scriptBytes, List.of(satoshis, scriptBytes), idx, lastUses));

            emitOp(new OpcodeOp("OP_SIZE"));
            sm.push("");
            emitVarintEncoding();

            emitOp(new SwapOp());
            sm.swap();
            sm.pop(); sm.pop();
            emitOp(new OpcodeOp("OP_CAT"));
            sm.push("");

            bringToTop(satoshis, operandConsume(satoshis, List.of(satoshis, scriptBytes), idx, lastUses));
            emitOp(new PushOp(PushValue.of(8)));
            sm.push("");
            emitOp(new OpcodeOp("OP_NUM2BIN"));
            sm.pop();
            emitOp(new SwapOp());
            sm.swap();
            sm.pop(); sm.pop();
            emitOp(new OpcodeOp("OP_CAT"));
            sm.push("");

            sm.pop();
            sm.push(bindingName);
            trackDepth();
        }

        // ---------------- buildChangeOutput ----------------

        void lowerBuildChangeOutput(String bindingName, List<String> args, int idx, Map<String, Integer> lastUses) {
            String pkh = args.get(0);
            String amount = args.get(1);

            emitOp(new PushOp(PushValue.ofHex("1976a914")));
            sm.push("");
            bringToTop(pkh, operandConsume(pkh, args, idx, lastUses));
            emitOp(new OpcodeOp("OP_CAT"));
            sm.pop(); sm.pop();
            sm.push("");

            emitOp(new PushOp(PushValue.ofHex("88ac")));
            sm.push("");
            emitOp(new OpcodeOp("OP_CAT"));
            sm.pop(); sm.pop();
            sm.push("");

            bringToTop(amount, operandConsume(amount, args, idx, lastUses));
            emitOp(new PushOp(PushValue.of(8)));
            sm.push("");
            emitOp(new OpcodeOp("OP_NUM2BIN"));
            sm.pop();
            emitOp(new SwapOp());
            sm.swap();
            emitOp(new OpcodeOp("OP_CAT"));
            sm.pop(); sm.pop();
            sm.push("");

            sm.pop();
            sm.push(bindingName);
            trackDepth();
        }

        // ---------------- computeStateOutput / computeStateOutputHash / extractOutputHash ----------------

        void lowerComputeStateOutputHash(String bindingName, List<String> args, int idx, Map<String, Integer> lastUses) {
            String preimage = args.get(0);
            String stateBytes = args.get(1);

            // stateBytes
            bringToTop(stateBytes, operandConsume(stateBytes, args, idx, lastUses));
            // preimage
            bringToTop(preimage, operandConsume(preimage, args, idx, lastUses));

            // Extract amount: last 52 bytes, take 8
            emitOp(new OpcodeOp("OP_SIZE"));
            sm.push("");
            emitOp(new PushOp(PushValue.of(52)));
            sm.push("");
            emitOp(new OpcodeOp("OP_SUB"));
            sm.pop(); sm.pop();
            sm.push("");
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop(); sm.pop();
            sm.push(""); sm.push("");
            emitOp(new NipOp());
            sm.pop(); sm.pop();
            sm.push("");
            emitOp(new PushOp(PushValue.of(8)));
            sm.push("");
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop(); sm.pop();
            sm.push(""); sm.push("");
            emitOp(new DropOp());
            sm.pop();

            // altstack
            emitOp(new OpcodeOp("OP_TOALTSTACK"));
            sm.pop();

            bringToTop("_codePart", false);

            // F-0052: the separator only when there is a state section (as
            // lowerAddOutput, R-010).
            if (hasStateSection()) {
                emitOp(new PushOp(PushValue.ofHex("6a")));
                sm.push("");
                emitOp(new OpcodeOp("OP_CAT"));
                sm.pop(); sm.pop();
                sm.push("");
            }

            emitOp(new SwapOp());
            sm.swap();
            emitOp(new OpcodeOp("OP_CAT"));
            sm.pop(); sm.pop();
            sm.push("");

            emitOp(new OpcodeOp("OP_SIZE"));
            sm.push("");
            emitVarintEncoding();

            emitOp(new SwapOp());
            sm.swap();
            sm.pop(); sm.pop();
            emitOp(new OpcodeOp("OP_CAT"));
            sm.push("");

            emitOp(new OpcodeOp("OP_FROMALTSTACK"));
            sm.push("");
            emitOp(new SwapOp());
            sm.swap();
            emitOp(new OpcodeOp("OP_CAT"));
            sm.pop(); sm.pop();
            sm.push("");

            emitOp(new OpcodeOp("OP_HASH256"));
            sm.pop();
            sm.push(bindingName);
            trackDepth();
        }

        void lowerComputeStateOutput(String bindingName, List<String> args, int idx, Map<String, Integer> lastUses) {
            String preimage = args.get(0);
            String stateBytes = args.get(1);
            String newAmount = args.get(2);

            // drop preimage
            bringToTop(preimage, operandConsume(preimage, args, idx, lastUses));
            emitOp(new DropOp());
            sm.pop();

            // newAmount -> 8-byte LE -> altstack
            bringToTop(newAmount, operandConsume(newAmount, args, idx, lastUses));
            emitOp(new PushOp(PushValue.of(8)));
            sm.push("");
            emitOp(new OpcodeOp("OP_NUM2BIN"));
            sm.pop(); sm.pop();
            sm.push("");
            emitOp(new OpcodeOp("OP_TOALTSTACK"));
            sm.pop();

            bringToTop(stateBytes, operandConsume(stateBytes, args, idx, lastUses));
            bringToTop("_codePart", false);

            // F-0052: the separator only when there is a state section (as
            // lowerAddOutput, R-010).
            if (hasStateSection()) {
                emitOp(new PushOp(PushValue.ofHex("6a")));
                sm.push("");
                emitOp(new OpcodeOp("OP_CAT"));
                sm.pop(); sm.pop();
                sm.push("");
            }

            emitOp(new SwapOp());
            sm.swap();
            emitOp(new OpcodeOp("OP_CAT"));
            sm.pop(); sm.pop();
            sm.push("");

            emitOp(new OpcodeOp("OP_SIZE"));
            sm.push("");
            emitVarintEncoding();

            emitOp(new SwapOp());
            sm.swap();
            sm.pop(); sm.pop();
            emitOp(new OpcodeOp("OP_CAT"));
            sm.push("");

            emitOp(new OpcodeOp("OP_FROMALTSTACK"));
            sm.push("");
            emitOp(new SwapOp());
            sm.swap();
            emitOp(new OpcodeOp("OP_CAT"));
            sm.pop(); sm.pop();
            sm.push("");

            sm.pop();
            sm.push(bindingName);
            trackDepth();
        }

        void lowerExtractOutputHash(String bindingName, List<String> args, int idx, Map<String, Integer> lastUses) {
            // Direct port of the Python extractor — the entry consume (sm.pop
            // of the preimage) plus OP_SIZE's "double push" accounting keep
            // the stack map consistent with the physical stack.
            String preimage = args.get(0);
            bringToTop(preimage, isLastUse(preimage, idx, lastUses));
            sm.pop();
            emitOp(new OpcodeOp("OP_SIZE"));
            sm.push(""); sm.push("");
            emitOp(new PushOp(PushValue.of(40)));
            sm.push("");
            emitOp(new OpcodeOp("OP_SUB"));
            sm.pop(); sm.pop();
            sm.push("");
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop(); sm.pop();
            sm.push(""); sm.push("");
            emitOp(new NipOp());
            sm.pop(); sm.pop();
            sm.push("");
            emitOp(new PushOp(PushValue.of(32)));
            sm.push("");
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop(); sm.pop();
            sm.push(""); sm.push("");
            emitOp(new DropOp());
            sm.pop();
            // Rename the top result to the binding name (Python: sm.pop()+sm.push).
            sm.pop();
            sm.push(bindingName);
            trackDepth();
        }

        // BIP-143 sighash preimage field extractors. Each takes the preimage
        // bytes on the stack and slices out the requested field. Direct port
        // of compilers/python/runar_compiler/codegen/stack.py:_lower_call's
        // extract* branches (lines 2451-2706 in Python).
        //
        // Field layout reference (BIP-143):
        //   0    : nVersion (4 bytes)
        //   4    : hashPrevouts (32 bytes)
        //   36   : hashSequence (32 bytes)
        //   68   : outpoint (36 bytes)
        //   104  : scriptCode (varint length + bytes)
        //   ...  : amount (8 bytes)
        //   ...  : nSequence (4 bytes)
        //   ...  : hashOutputs (32 bytes)
        //   end-8: nLocktime (4 bytes)
        //   end-4: sighashType (4 bytes)
        void lowerExtractor(String bindingName, String funcName, List<String> args,
                            int idx, Map<String, Integer> lastUses) {
            String arg = args.get(0);
            bringToTop(arg, isLastUse(arg, idx, lastUses));
            sm.pop();

            switch (funcName) {
                case "extractVersion":
                    // nVersion is the LEADING 4 bytes, so there is nothing to
                    // skip: push 4, OP_SPLIT, OP_DROP the tail, OP_BIN2NUM.
                    // emitAbsoluteSplit(0, 4, ...) would emit an extra
                    // OP_0 OP_SPLIT OP_NIP prologue and diverge from the peers.
                    emitLeadingExtract(4, false);
                    emitUnsignedBin2Num(); // UNSIGNED 32-bit wire field (W1)
                    break;
                case "extractHashPrevouts":
                    emitAbsoluteSplit(4, 32, false);
                    break;
                case "extractHashSequence":
                    emitAbsoluteSplit(36, 32, false);
                    break;
                case "extractOutpoint":
                    emitAbsoluteSplit(68, 36, false);
                    break;
                case "extractSigHashType":
                    emitTrailingExtract(4, 0, false);
                    emitUnsignedBin2Num(); // UNSIGNED 32-bit wire field (W1)
                    break;
                case "extractLocktime":
                    emitTrailingExtract(8, 4, false);
                    emitUnsignedBin2Num(); // UNSIGNED 32-bit wire field (W1)
                    break;
                case "extractOutputHash":
                case "extractOutputs":
                    emitTrailingExtract(40, 32, false);
                    break;
                case "extractAmount":
                    emitTrailingExtract(52, 8, true);
                    break;
                case "extractSequence":
                    emitTrailingExtract(44, 4, false);
                    emitUnsignedBin2Num(); // UNSIGNED 32-bit wire field (W1)
                    break;
                case "extractScriptCode":
                    emitScriptCodeExtract();
                    break;
                case "extractInputIndex":
                    emitInputIndexExtract();
                    break;
                default:
                    throw new RuntimeException("unknown extractor: " + funcName);
            }

            sm.pop();
            sm.push(bindingName);
            trackDepth();
        }

        /**
         * Slice the absolute byte range [start, start+length) out of the value
         * on top of the stack. Sequence: push start; OP_SPLIT; OP_NIP; push
         * length; OP_SPLIT; OP_DROP. The result is pushed under the empty
         * slot (caller renames to the binding).
         *
         * @param emitBin2Num always pass {@code false} here — absolute splits
         *                    keep the field as raw bytes; trailing extractors
         *                    that want a number should call {@link #emitTrailingExtract}.
         */
        /**
         * Convert the 4-byte little-endian field on top of the stack to an
         * UNSIGNED script number.
         *
         * <p>nVersion, nSequence, nLockTime and the trailing sighash type are
         * unsigned 32-bit wire fields, but a Bitcoin script number is
         * sign-magnitude: the high bit of the LAST byte is the sign. A bare
         * OP_BIN2NUM therefore reads {@code feffffff} (0xfffffffe, the SDK's
         * non-final default) as -2147483646 and {@code ffffffff} (the finality
         * sentinel) as -2147483647, which makes
         * {@code extractSequence(p) < 0xffffffff} true for the exact value it
         * exists to exclude (W1 / FinalCountdown). Appending a zero byte first
         * makes the value a five-byte non-negative number, so the whole
         * 0..2^32-1 range reads as itself.
         */
        private void emitUnsignedBin2Num() {
            emitOp(new PushOp(PushValue.ofHex("00")));
            sm.push("");
            emitOp(new OpcodeOp("OP_CAT"));
            sm.pop(); sm.pop();
            sm.push("");
            emitOp(new OpcodeOp("OP_BIN2NUM"));
        }

        /**
         * Slice the LEADING {@code length} bytes off the value on top of the
         * stack: push length; OP_SPLIT; OP_DROP; optionally OP_BIN2NUM.
         * The absolute-split helper cannot express this — its leading
         * "push start; OP_SPLIT; OP_NIP" prologue is not a no-op at start 0.
         */
        private void emitLeadingExtract(int length, boolean emitBin2Num) {
            emitOp(new PushOp(PushValue.of(length)));
            sm.push("");
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop();
            sm.push(""); sm.push("");
            emitOp(new DropOp());
            sm.pop();
            if (emitBin2Num) {
                emitOp(new OpcodeOp("OP_BIN2NUM"));
            }
        }

        private void emitAbsoluteSplit(int start, int length, boolean emitBin2Num) {
            emitOp(new PushOp(PushValue.of(start)));
            sm.push("");
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop();
            sm.push(""); sm.push("");
            emitOp(new NipOp());
            sm.pop(); sm.pop();
            sm.push("");
            emitOp(new PushOp(PushValue.of(length)));
            sm.push("");
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop(); sm.pop();
            sm.push(""); sm.push("");
            emitOp(new DropOp());
            sm.pop();
            if (emitBin2Num) {
                emitOp(new OpcodeOp("OP_BIN2NUM"));
            }
        }

        /**
         * Extract a field whose offset is end-relative: OP_SIZE push offset
         * OP_SUB OP_SPLIT OP_NIP, then optionally push length OP_SPLIT OP_DROP
         * to truncate, then optionally OP_BIN2NUM.
         */
        private void emitTrailingExtract(int trailingOffset, int innerLength, boolean emitBin2Num) {
            emitOp(new OpcodeOp("OP_SIZE"));
            sm.push(""); sm.push("");
            emitOp(new PushOp(PushValue.of(trailingOffset)));
            sm.push("");
            emitOp(new OpcodeOp("OP_SUB"));
            sm.pop(); sm.pop();
            sm.push("");
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop(); sm.pop();
            sm.push(""); sm.push("");
            emitOp(new NipOp());
            sm.pop(); sm.pop();
            sm.push("");

            if (innerLength > 0) {
                emitOp(new PushOp(PushValue.of(innerLength)));
                sm.push("");
                emitOp(new OpcodeOp("OP_SPLIT"));
                sm.pop(); sm.pop();
                sm.push(""); sm.push("");
                emitOp(new DropOp());
                sm.pop();
            }

            if (emitBin2Num) {
                emitOp(new OpcodeOp("OP_BIN2NUM"));
            }
        }

        private void emitScriptCodeExtract() {
            // skip first 104 bytes
            emitOp(new PushOp(PushValue.of(104)));
            sm.push("");
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop();
            sm.push(""); sm.push("");
            emitOp(new NipOp());
            sm.pop(); sm.pop();
            sm.push("");
            // trim trailing 52 bytes (amount + sequence + hashOutputs + locktime + sighashType)
            emitOp(new OpcodeOp("OP_SIZE"));
            sm.push("");
            emitOp(new PushOp(PushValue.of(52)));
            sm.push("");
            emitOp(new OpcodeOp("OP_SUB"));
            sm.pop(); sm.pop();
            sm.push("");
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop(); sm.pop();
            sm.push(""); sm.push("");
            emitOp(new DropOp());
            sm.pop();
        }

        private void emitInputIndexExtract() {
            // skip first 100 bytes
            emitOp(new PushOp(PushValue.of(100)));
            sm.push("");
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop();
            sm.push(""); sm.push("");
            emitOp(new NipOp());
            sm.pop(); sm.pop();
            sm.push("");
            // take next 4 bytes
            emitOp(new PushOp(PushValue.of(4)));
            sm.push("");
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop(); sm.pop();
            sm.push(""); sm.push("");
            emitOp(new DropOp());
            sm.pop();
            emitOp(new OpcodeOp("OP_BIN2NUM"));
        }

        // ---------------- raw_script ----------------

        /**
         * Lower a raw_script ANF node to a single opaque RawBytesOp.
         *
         * <p>The bytes pass through verbatim — the emit pass writes them
         * as-is, and the peephole optimizer must not bridge across them.
         * Stack-tracker bookkeeping consumes {@code inArity} items and
         * pushes {@code outArity} items named after the binding so
         * downstream PICK/ROLL/DROP refer to the correct logical slot.
         */
        void lowerRawScript(String bindingName, String bytesHex, int inArity, int outArity) {
            if (sm.depth() < inArity) {
                throw new RuntimeException(String.format(
                    "raw_script binding '%s' requires %d stack items but only %d are present",
                    bindingName, inArity, sm.depth()
                ));
            }
            byte[] bytes;
            try {
                bytes = Emit.hexToBytes(bytesHex == null ? "" : bytesHex);
            } catch (RuntimeException e) {
                throw new RuntimeException(
                    "raw_script binding '" + bindingName + "' has invalid hex bytes: " + e.getMessage()
                );
            }
            emitOp(new RawBytesOp(bytes, inArity, outArity));
            for (int i = 0; i < inArity; i++) noteSpanPop(sm.pop());
            for (int i = 0; i < outArity; i++) {
                String slotName = bindingName;
                if (outArity != 1) slotName = bindingName + "#" + i;
                sm.push(slotName);
                spanOutputs.add(slotName);
            }
            trackDepth();
        }

        // ---------------- array_literal ----------------

        /**
         * {@code name} is bound again, here or in an arm of a conditional that
         * just ended: an array holding it as an element now names the wrong
         * value, and an array called {@code name} is gone unless this binding
         * replaces it ({@code bindsArray}). Pass 4 never leaves such an array to
         * be read; if one is, the read is refused.
         */
        void forgetArrays(String name, boolean bindsArray) {
            arrayElements.entrySet().removeIf(
                e -> e.getValue().contains(name) || (e.getKey().equals(name) && !bindsArray));
            arrayLengths.keySet().retainAll(arrayElements.keySet());
        }

        void lowerArrayLiteral(String bindingName, List<String> elements, int idx, Map<String, Integer> lastUses) {
            // Metadata-only. Array literals in Rúnar today only feed into
            // checkMultiSig. Pre-laying the elements onto the runtime stack
            // here would desync the stack-map from the runtime stack (the
            // map can only model one slot per binding, but an array binding
            // spans N runtime slots). lowerCheckMultiSig pulls each element
            // to TOS at the use site.
            arrayLengths.put(bindingName, elements.size());
            arrayElements.put(bindingName, new ArrayList<>(elements));
        }

        // ---------------- helpers: varint encoding, push-data encoding ----------------

        void emitVarintEncoding() {
            // Canonical Bitcoin varint over top-of-stack script length.
            // Matches the Python reference emit_varint_encoding; produces the
            // same 4-way conditional (1-byte / 0xfd+2 / 0xfe+4 / 0xff+8).
            emitOp(new DupOp());
            sm.dup();
            emitOp(new PushOp(PushValue.of(253)));
            sm.push("");
            emitOp(new OpcodeOp("OP_LESSTHAN"));
            sm.pop(); sm.pop();
            sm.push("");
            emitOp(new OpcodeOp("OP_IF"));
            sm.pop();
            StackMap snap1 = sm.clone0();
            emitNumToLowBytes(1);
            emitOp(new OpcodeOp("OP_ELSE"));
            sm.slots.clear();
            sm.slots.addAll(snap1.slots);

            emitOp(new DupOp());
            sm.dup();
            emitOp(new PushOp(PushValue.of(0x10000)));
            sm.push("");
            emitOp(new OpcodeOp("OP_LESSTHAN"));
            sm.pop(); sm.pop();
            sm.push("");
            emitOp(new OpcodeOp("OP_IF"));
            sm.pop();
            StackMap snap3 = sm.clone0();
            emitNumToLowBytes(2);
            emitPrefix(0xFD);
            emitOp(new OpcodeOp("OP_ELSE"));
            sm.slots.clear();
            sm.slots.addAll(snap3.slots);

            emitOp(new DupOp());
            sm.dup();
            emitOp(new PushOp(PushValue.of(0x100000000L)));
            sm.push("");
            emitOp(new OpcodeOp("OP_LESSTHAN"));
            sm.pop(); sm.pop();
            sm.push("");
            emitOp(new OpcodeOp("OP_IF"));
            sm.pop();
            StackMap snap5 = sm.clone0();
            emitNumToLowBytes(4);
            emitPrefix(0xFE);
            emitOp(new OpcodeOp("OP_ELSE"));
            sm.slots.clear();
            sm.slots.addAll(snap5.slots);

            emitNumToLowBytes(8);
            emitPrefix(0xFF);

            emitOp(new OpcodeOp("OP_ENDIF"));
            emitOp(new OpcodeOp("OP_ENDIF"));
            emitOp(new OpcodeOp("OP_ENDIF"));
        }

        private void emitNumToLowBytes(int n) {
            emitOp(new PushOp(PushValue.of(n + 1)));
            sm.push("");
            emitOp(new OpcodeOp("OP_NUM2BIN"));
            sm.pop(); sm.pop();
            sm.push("");
            emitOp(new PushOp(PushValue.of(n)));
            sm.push("");
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop(); sm.pop();
            sm.push(""); sm.push("");
            emitOp(new DropOp());
            sm.pop();
        }

        private void emitPrefix(int prefix) {
            emitOp(new PushOp(PushValue.ofHex(String.format("%02x", prefix & 0xff))));
            sm.push("");
            emitOp(new SwapOp());
            sm.swap();
            sm.pop(); sm.pop();
            emitOp(new OpcodeOp("OP_CAT"));
            sm.push("");
        }

        void emitPushDataEncode() {
            emitOp(new OpcodeOp("OP_SIZE"));
            sm.push("");
            emitOp(new DupOp());
            sm.push("");
            emitOp(new PushOp(PushValue.of(76)));
            sm.push("");
            emitOp(new OpcodeOp("OP_LESSTHAN"));
            sm.pop(); sm.pop();
            sm.push("");

            emitOp(new OpcodeOp("OP_IF"));
            sm.pop();
            StackMap afterOuterIf = sm.clone0();

            // THEN: len <= 75
            emitOp(new PushOp(PushValue.of(2)));
            sm.push("");
            emitOp(new OpcodeOp("OP_NUM2BIN"));
            sm.pop(); sm.pop();
            sm.push("");
            emitOp(new PushOp(PushValue.of(1)));
            sm.push("");
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop(); sm.pop();
            sm.push(""); sm.push("");
            emitOp(new DropOp());
            sm.pop();
            emitOp(new SwapOp());
            sm.swap();
            sm.pop(); sm.pop();
            emitOp(new OpcodeOp("OP_CAT"));
            sm.push("");
            StackMap endTarget = sm.clone0();

            emitOp(new OpcodeOp("OP_ELSE"));
            sm.slots.clear();
            sm.slots.addAll(afterOuterIf.slots);

            emitOp(new DupOp());
            sm.push("");
            emitOp(new PushOp(PushValue.of(256)));
            sm.push("");
            emitOp(new OpcodeOp("OP_LESSTHAN"));
            sm.pop(); sm.pop();
            sm.push("");

            emitOp(new OpcodeOp("OP_IF"));
            sm.pop();
            StackMap afterInnerIf = sm.clone0();

            // THEN: 76-255 -> 0x4c + 1-byte
            emitOp(new PushOp(PushValue.of(2)));
            sm.push("");
            emitOp(new OpcodeOp("OP_NUM2BIN"));
            sm.pop(); sm.pop();
            sm.push("");
            emitOp(new PushOp(PushValue.of(1)));
            sm.push("");
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop(); sm.pop();
            sm.push(""); sm.push("");
            emitOp(new DropOp());
            sm.pop();
            emitOp(new PushOp(PushValue.ofHex("4c")));
            sm.push("");
            emitOp(new SwapOp());
            sm.swap();
            sm.pop(); sm.pop();
            emitOp(new OpcodeOp("OP_CAT"));
            sm.push("");
            emitOp(new SwapOp());
            sm.swap();
            sm.pop(); sm.pop();
            emitOp(new OpcodeOp("OP_CAT"));
            sm.push("");

            emitOp(new OpcodeOp("OP_ELSE"));
            sm.slots.clear();
            sm.slots.addAll(afterInnerIf.slots);

            // ELSE: >= 256
            emitOp(new DupOp());
            sm.push("");
            emitOp(new PushOp(PushValue.of(65536)));
            sm.push("");
            emitOp(new OpcodeOp("OP_LESSTHAN"));
            sm.pop(); sm.pop();
            sm.push("");

            emitOp(new OpcodeOp("OP_IF"));
            sm.pop();
            StackMap afterPd4If = sm.clone0();

            // THEN: 256-65535 -> 0x4d + 2-byte LE
            emitOp(new PushOp(PushValue.of(4)));
            sm.push("");
            emitOp(new OpcodeOp("OP_NUM2BIN"));
            sm.pop(); sm.pop();
            sm.push("");
            emitOp(new PushOp(PushValue.of(2)));
            sm.push("");
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop(); sm.pop();
            sm.push(""); sm.push("");
            emitOp(new DropOp());
            sm.pop();
            emitOp(new PushOp(PushValue.ofHex("4d")));
            sm.push("");
            emitOp(new SwapOp());
            sm.swap();
            sm.pop(); sm.pop();
            emitOp(new OpcodeOp("OP_CAT"));
            sm.push("");
            emitOp(new SwapOp());
            sm.swap();
            sm.pop(); sm.pop();
            emitOp(new OpcodeOp("OP_CAT"));
            sm.push("");

            emitOp(new OpcodeOp("OP_ELSE"));
            sm.slots.clear();
            sm.slots.addAll(afterPd4If.slots);

            // ELSE: >= 65536 -> 0x4e + 4-byte LE (N-044 / F-083: this arm was
            // missing, so the length was silently truncated mod 65536).
            // NUM2BIN 5 + SPLIT 4 gives the unsigned 4-byte LE length.
            emitOp(new PushOp(PushValue.of(5)));
            sm.push("");
            emitOp(new OpcodeOp("OP_NUM2BIN"));
            sm.pop(); sm.pop();
            sm.push("");
            emitOp(new PushOp(PushValue.of(4)));
            sm.push("");
            emitOp(new OpcodeOp("OP_SPLIT"));
            sm.pop(); sm.pop();
            sm.push(""); sm.push("");
            emitOp(new DropOp());
            sm.pop();
            emitOp(new PushOp(PushValue.ofHex("4e")));
            sm.push("");
            emitOp(new SwapOp());
            sm.swap();
            sm.pop(); sm.pop();
            emitOp(new OpcodeOp("OP_CAT"));
            sm.push("");
            emitOp(new SwapOp());
            sm.swap();
            sm.pop(); sm.pop();
            emitOp(new OpcodeOp("OP_CAT"));
            sm.push("");

            emitOp(new OpcodeOp("OP_ENDIF"));
            emitOp(new OpcodeOp("OP_ENDIF"));
            emitOp(new OpcodeOp("OP_ENDIF"));
            sm.slots.clear();
            sm.slots.addAll(endTarget.slots);
        }
    }
}
