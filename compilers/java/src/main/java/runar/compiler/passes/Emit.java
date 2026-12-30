package runar.compiler.passes;

import java.math.BigInteger;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import runar.compiler.ir.stack.BigIntPushValue;
import runar.compiler.ir.stack.BoolPushValue;
import runar.compiler.ir.stack.ByteStringPushValue;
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
import runar.compiler.ir.stack.SwapOp;
import runar.compiler.ir.stack.TuckOp;
import runar.compiler.ir.stack.VerifyCodePartLenOp;

/**
 * Stack IR → Bitcoin Script hex emission (Pass 6).
 *
 * <p>Port of {@code packages/runar-compiler/src/passes/06-emit.ts}. Walks
 * each {@link StackOp} and encodes it as Bitcoin Script bytes, producing a
 * lowercase hex string. Handles push-data sizing (direct / OP_PUSHDATA1/2/4),
 * script-number sign-magnitude encoding, and multi-method dispatch.
 */
public final class Emit {

    private Emit() {}

    /**
     * Byte range produced by a {@code raw_script} ANF node. The bytes are
     * emitted verbatim by {@link Ctx#emitRawBytes}; the static analyzer
     * reads these spans so it can skip the contents (which are opaque,
     * peephole-barrier-protected, and not guaranteed to form a
     * well-formed opcode stream).
     */
    public record RawScriptSpan(int offset, int length, int inArity, int outArity) {}

    /**
     * Structured emit result: hex + the raw_script span table. The legacy
     * {@link #run(StackProgram)} entry point returns only the hex string;
     * use {@link #runResult(StackProgram)} when the span table is needed.
     */
    public record EmitResult(String scriptHex, List<RawScriptSpan> rawScriptSpans) {}

    /**
     * Byte offset of a constructor-argument placeholder ({@link PlaceholderOp})
     * in the emitted script. The deployment SDK splices the real argument value
     * over the one-byte {@code OP_0} placeholder at {@code byteOffset}.
     *
     * <p>Mirrors {@code ConstructorSlot} in {@code compilers/go/codegen/emit.go}
     * and the {@code constructorSlots} entries the other tiers write into the
     * artifact. Field names match what
     * {@code packages/runar-java}'s {@code RunarArtifact.ConstructorSlot} reads.
     */
    public record ConstructorSlot(int paramIndex, int byteOffset) {}

    /**
     * Byte offset of a codeSepIndex placeholder ({@link PushCodeSepIndexOp}) in
     * the emitted script, together with the codeSeparatorIndex that was current
     * at that point. The SDK replaces the {@code OP_0} placeholder at
     * {@code byteOffset} with the deployment-adjusted index.
     *
     * <p>Mirrors {@code CodeSepIndexSlot} in {@code compilers/go/codegen/emit.go}.
     */
    public record CodeSepIndexSlot(int byteOffset, int codeSepIndex) {}

    /**
     * N-051 — a {@code verify_code_part_len} length field whose value is only
     * known at deploy time (a readonly constructor arg of variable width is
     * baked into the code part). {@code byteOffset} is the offset, in the
     * TEMPLATE script, of the first of the 4 little-endian length bytes (the
     * byte after the {@code 04} push opcode). The SDK overwrites those 4 bytes
     * with the deployed code-part length.
     *
     * <p>Mirrors {@code CodePartLenSlot} in
     * {@code packages/runar-compiler/src/passes/06-emit.ts}.
     */
    public record CodePartLenSlot(int byteOffset) {}

    /**
     * R-007: full emit result. Carries everything the deployment SDK needs to
     * turn a script into a deployable locking script: the constructor-argument
     * slot offsets, the codeSepIndex slot offsets, and the OP_CODESEPARATOR
     * byte offsets.
     *
     * <p>{@code codeSeparatorIndex} is {@code -1} when no OP_CODESEPARATOR was
     * emitted (matching the Go tier's sentinel); the artifact writer omits the
     * field in that case.
     *
     * <p>{@link #runResult(StackProgram)} and
     * {@link #runResultWithSourceMap(StackProgram)} are narrowing views over
     * this record.
     */
    public record EmitResultFull(
        String scriptHex,
        List<RawScriptSpan> rawScriptSpans,
        List<SourceMapping> sourceMap,
        List<ConstructorSlot> constructorSlots,
        List<CodeSepIndexSlot> codeSepIndexSlots,
        int codeSeparatorIndex,
        List<Integer> codeSeparatorIndices,
        /** N-051 — deploy-time pin length fields; empty when every pin is exact. */
        List<CodePartLenSlot> codePartLenSlots,
        /** N-152 — space-separated human-readable disassembly, the artifact's {@code asm}. */
        String scriptAsm
    ) {}

    /**
     * GAP-002: single source-map entry. Records the opcode index (0-based,
     * sequential over the emitted op stream — NOT the byte offset) and the
     * tier-local source location for that op. Mirrors the cross-tier
     * {@code SourceMapping} record declared in
     * {@code packages/runar-ir-schema/src/artifact.ts}.
     */
    public record SourceMapping(int opcodeIndex, String sourceFile, int line, int column) {}

    /**
     * GAP-002: extended emit result that also carries the source-map table
     * walked from the {@code sourceLoc} field on each emitted {@link StackOp}.
     * Use this variant when the caller needs to write the artifact's
     * {@code sourceMap} field (e.g. the {@code --emit-source-map} CLI flag).
     */
    public record EmitResultWithSourceMap(
        String scriptHex,
        List<RawScriptSpan> rawScriptSpans,
        List<SourceMapping> sourceMap
    ) {}

    // ------------------------------------------------------------------
    // Opcode table
    // ------------------------------------------------------------------

    static final Map<String, Integer> OPCODES = new HashMap<>();
    static {
        OPCODES.put("OP_0", 0x00);
        OPCODES.put("OP_FALSE", 0x00);
        OPCODES.put("OP_PUSHDATA1", 0x4c);
        OPCODES.put("OP_PUSHDATA2", 0x4d);
        OPCODES.put("OP_PUSHDATA4", 0x4e);
        OPCODES.put("OP_1NEGATE", 0x4f);
        OPCODES.put("OP_1", 0x51);
        OPCODES.put("OP_TRUE", 0x51);
        OPCODES.put("OP_2", 0x52);
        OPCODES.put("OP_3", 0x53);
        OPCODES.put("OP_4", 0x54);
        OPCODES.put("OP_5", 0x55);
        OPCODES.put("OP_6", 0x56);
        OPCODES.put("OP_7", 0x57);
        OPCODES.put("OP_8", 0x58);
        OPCODES.put("OP_9", 0x59);
        OPCODES.put("OP_10", 0x5a);
        OPCODES.put("OP_11", 0x5b);
        OPCODES.put("OP_12", 0x5c);
        OPCODES.put("OP_13", 0x5d);
        OPCODES.put("OP_14", 0x5e);
        OPCODES.put("OP_15", 0x5f);
        OPCODES.put("OP_16", 0x60);
        OPCODES.put("OP_NOP", 0x61);
        OPCODES.put("OP_IF", 0x63);
        OPCODES.put("OP_NOTIF", 0x64);
        OPCODES.put("OP_ELSE", 0x67);
        OPCODES.put("OP_ENDIF", 0x68);
        OPCODES.put("OP_VERIFY", 0x69);
        OPCODES.put("OP_RETURN", 0x6a);
        OPCODES.put("OP_TOALTSTACK", 0x6b);
        OPCODES.put("OP_FROMALTSTACK", 0x6c);
        OPCODES.put("OP_2DROP", 0x6d);
        OPCODES.put("OP_2DUP", 0x6e);
        OPCODES.put("OP_3DUP", 0x6f);
        OPCODES.put("OP_2OVER", 0x70);
        OPCODES.put("OP_2ROT", 0x71);
        OPCODES.put("OP_2SWAP", 0x72);
        OPCODES.put("OP_IFDUP", 0x73);
        OPCODES.put("OP_DEPTH", 0x74);
        OPCODES.put("OP_DROP", 0x75);
        OPCODES.put("OP_DUP", 0x76);
        OPCODES.put("OP_NIP", 0x77);
        OPCODES.put("OP_OVER", 0x78);
        OPCODES.put("OP_PICK", 0x79);
        OPCODES.put("OP_ROLL", 0x7a);
        OPCODES.put("OP_ROT", 0x7b);
        OPCODES.put("OP_SWAP", 0x7c);
        OPCODES.put("OP_TUCK", 0x7d);
        OPCODES.put("OP_CAT", 0x7e);
        OPCODES.put("OP_SPLIT", 0x7f);
        OPCODES.put("OP_NUM2BIN", 0x80);
        OPCODES.put("OP_BIN2NUM", 0x81);
        OPCODES.put("OP_SIZE", 0x82);
        OPCODES.put("OP_INVERT", 0x83);
        OPCODES.put("OP_AND", 0x84);
        OPCODES.put("OP_OR", 0x85);
        OPCODES.put("OP_XOR", 0x86);
        OPCODES.put("OP_EQUAL", 0x87);
        OPCODES.put("OP_EQUALVERIFY", 0x88);
        OPCODES.put("OP_1ADD", 0x8b);
        OPCODES.put("OP_1SUB", 0x8c);
        OPCODES.put("OP_2MUL", 0x8d);
        OPCODES.put("OP_2DIV", 0x8e);
        OPCODES.put("OP_NEGATE", 0x8f);
        OPCODES.put("OP_ABS", 0x90);
        OPCODES.put("OP_NOT", 0x91);
        OPCODES.put("OP_0NOTEQUAL", 0x92);
        OPCODES.put("OP_ADD", 0x93);
        OPCODES.put("OP_SUB", 0x94);
        OPCODES.put("OP_MUL", 0x95);
        OPCODES.put("OP_DIV", 0x96);
        OPCODES.put("OP_MOD", 0x97);
        OPCODES.put("OP_LSHIFT", 0x98);
        OPCODES.put("OP_RSHIFT", 0x99);
        OPCODES.put("OP_BOOLAND", 0x9a);
        OPCODES.put("OP_BOOLOR", 0x9b);
        OPCODES.put("OP_NUMEQUAL", 0x9c);
        OPCODES.put("OP_NUMEQUALVERIFY", 0x9d);
        OPCODES.put("OP_NUMNOTEQUAL", 0x9e);
        OPCODES.put("OP_LESSTHAN", 0x9f);
        OPCODES.put("OP_GREATERTHAN", 0xa0);
        OPCODES.put("OP_LESSTHANOREQUAL", 0xa1);
        OPCODES.put("OP_GREATERTHANOREQUAL", 0xa2);
        OPCODES.put("OP_MIN", 0xa3);
        OPCODES.put("OP_MAX", 0xa4);
        OPCODES.put("OP_WITHIN", 0xa5);
        OPCODES.put("OP_RIPEMD160", 0xa6);
        OPCODES.put("OP_SHA1", 0xa7);
        OPCODES.put("OP_SHA256", 0xa8);
        OPCODES.put("OP_HASH160", 0xa9);
        OPCODES.put("OP_HASH256", 0xaa);
        OPCODES.put("OP_CODESEPARATOR", 0xab);
        OPCODES.put("OP_CHECKSIG", 0xac);
        OPCODES.put("OP_CHECKSIGVERIFY", 0xad);
        OPCODES.put("OP_CHECKMULTISIG", 0xae);
        OPCODES.put("OP_CHECKMULTISIGVERIFY", 0xaf);
        OPCODES.put("OP_SUBSTR", 0xb3);
        OPCODES.put("OP_LEFT", 0xb4);
        OPCODES.put("OP_RIGHT", 0xb5);
        OPCODES.put("OP_LSHIFTNUM", 0xb6);
        OPCODES.put("OP_RSHIFTNUM", 0xb7);
    }

    // ------------------------------------------------------------------
    // Public API
    // ------------------------------------------------------------------

    public static String run(StackProgram program) {
        return runResult(program).scriptHex();
    }

    /**
     * Structured variant of {@link #run(StackProgram)} that returns both
     * the emitted hex and the raw_script span table. The span table is
     * empty for programs that contain no {@code raw_script} ANF nodes.
     */
    public static EmitResult runResult(StackProgram program) {
        EmitResultWithSourceMap full = runResultWithSourceMap(program);
        return new EmitResult(full.scriptHex(), full.rawScriptSpans());
    }

    /**
     * R-007: the widest emit entry point. Adds the constructor-slot /
     * codeSepIndex-slot / OP_CODESEPARATOR offset tables to what
     * {@link #runResultWithSourceMap(StackProgram)} returns, so the CLI can
     * write a deployable artifact.
     *
     * <p>Recording these offsets is purely observational — the emitted script
     * bytes are identical to what the narrower entry points produce.
     */
    public static EmitResultFull runResultFull(StackProgram program) {
        Ctx ctx = new Ctx();

        List<StackMethod> publicMethods = new java.util.ArrayList<>();
        for (StackMethod m : program.methods()) {
            if (!"constructor".equals(m.name())) publicMethods.add(m);
        }

        if (!publicMethods.isEmpty()) {
            // R-010 / CL-BUG-091: a contract whose methods authenticate a
            // `_codePart` witness gets ONE OP_CODESEPARATOR, and it goes at
            // offset 1 of the locking script, behind a single OP_NOP.
            //
            // The separator used to be emitted per method, at the method's
            // entry, which kept the preimage small but hid the dispatch
            // preamble and every preceding method body from scriptCode — and
            // those hidden bytes are exactly the ones the spender-supplied
            // `_codePart` witness claims to reproduce. With the separator near
            // the front, scriptCode == lockingScript[2:], so the script can pin
            // `_codePart` byte for byte (see emitCodePartAuthentication in
            // StackLower).
            //
            // The gate is `_codePart`, NOT "this contract verifies a preimage".
            // A contract with no `_codePart` has no witness script to
            // authenticate, so widening scriptCode buys it no security — and it
            // costs correctness: the separator would land in front of any user
            // `checkSig` in the method, while `packages/runar-sdk` signs a
            // stateless contract's user signature over the FULL locking script.
            // The node would verify that signature against `script[2:]` and the
            // spend would fail (`examples/ts/covenant-vault`, a stateless
            // contract that calls checkPreimage but never uses `_codePart`).
            // Those contracts keep the pre-R-010 per-method separator, emitted
            // by StackLower#lowerCheckPreimage.
            //
            // Offset 1, not 0: implementations that store "index of the last
            // executed OP_CODESEPARATOR" in a zero-initialised field cannot
            // tell "separator at offset 0" from "no separator seen" and fall
            // back to the whole script. The BSV go-sdk interpreter does exactly
            // this (thread.subScript: `if t.lastCodeSep > 0 { skip =
            // t.lastCodeSep + 1 }`), while Bitcoin Core's pbegincodehash is a
            // true position. Offset 1 keeps every implementation on the same
            // side of that guard, and costs one byte.
            boolean needsCodeSep = false;
            for (StackMethod m : publicMethods) {
                if (m.needsCodeSeparator()) {
                    needsCodeSep = true;
                    break;
                }
            }
            if (needsCodeSep) {
                ctx.emitOpcode("OP_NOP");
                ctx.emitOpcode("OP_CODESEPARATOR");
            }

            if (publicMethods.size() == 1) {
                for (StackOp op : publicMethods.get(0).ops()) emitStackOp(op, ctx);
            } else {
                emitMethodDispatch(publicMethods, ctx);
            }
        }

        // R-095: the pin's length field can only be filled in once the whole
        // script exists. Mirrors the Go tier's applyCodePartLenFixups call from
        // getHex()/getAsm(); runResultFull is the single funnel every emit
        // entry point goes through, so once here is enough.
        ctx.applyCodePartLenFixups();

        return new EmitResultFull(
            publicMethods.isEmpty() ? "" : ctx.hex.toString(),
            List.copyOf(ctx.rawScriptSpans),
            List.copyOf(ctx.sourceMap),
            List.copyOf(ctx.constructorSlots),
            List.copyOf(ctx.codeSepIndexSlots),
            ctx.codeSeparatorIndex,
            List.copyOf(ctx.codeSeparatorIndices),
            List.copyOf(ctx.codePartLenSlots),
            publicMethods.isEmpty() ? "" : String.join(" ", ctx.asmParts)
        );
    }

    /**
     * GAP-002: extended emit entry point that also walks the per-op
     * {@code sourceLoc} field on every {@link StackOp} to build a parallel
     * {@code SourceMapping} table. Ops with no {@code sourceLoc} are
     * skipped — the resulting table is sparse over the opcode index space.
     */
    public static EmitResultWithSourceMap runResultWithSourceMap(StackProgram program) {
        EmitResultFull full = runResultFull(program);
        return new EmitResultWithSourceMap(full.scriptHex(), full.rawScriptSpans(), full.sourceMap());
    }

    private static void emitMethodDispatch(List<StackMethod> methods, Ctx ctx) {
        for (int i = 0; i < methods.size(); i++) {
            StackMethod m = methods.get(i);
            boolean isLast = i == methods.size() - 1;
            if (!isLast) {
                ctx.emitOpcode("OP_DUP");
                ctx.emitPush(PushValue.of(i));
                ctx.emitOpcode("OP_NUMEQUAL");
                ctx.emitOpcode("OP_IF");
                ctx.emitOpcode("OP_DROP");
            } else {
                ctx.emitPush(PushValue.of(i));
                ctx.emitOpcode("OP_NUMEQUALVERIFY");
            }
            for (StackOp op : m.ops()) emitStackOp(op, ctx);
            if (!isLast) ctx.emitOpcode("OP_ELSE");
        }
        for (int i = 0; i < methods.size() - 1; i++) {
            ctx.emitOpcode("OP_ENDIF");
        }
    }

    private static void emitStackOp(StackOp op, Ctx ctx) {
        emitOps(List.of(op), ctx);
    }

    /** An op list being emitted by {@link #emitOps}: the root, or an IfOp arm. */
    private static final class EmitFrame {
        final java.util.Iterator<StackOp> ops;
        /** 0 = root, 1 = then-arm (else-arm follows), 2 = else-arm. */
        final int arm;
        final List<StackOp> elseOps;

        EmitFrame(List<StackOp> ops, int arm, List<StackOp> elseOps) {
            this.ops = ops.iterator();
            this.arm = arm;
            this.elseOps = elseOps;
        }
    }

    /**
     * Emits {@code root} in order, descending into IfOp arms on an explicit
     * stack. N-264: this used to recurse (emitStackOp -> emitIf ->
     * emitStackOp), one level per nested IfOp; private methods are inlined, so
     * a chain of D helpers each calling the next under K nested ifs nests D*K
     * IfOps, too deep for the thread stack. Same opcodes, same order, same
     * source-loc bookkeeping as the recursive version.
     */
    private static void emitOps(List<StackOp> root, Ctx ctx) {
        java.util.ArrayDeque<EmitFrame> stack = new java.util.ArrayDeque<>();
        stack.push(new EmitFrame(root, 0, null));
        while (!stack.isEmpty()) {
            EmitFrame frame = stack.peek();
            if (frame.ops.hasNext()) {
                StackOp op = frame.ops.next();
                // GAP-002: read the StackSourceLoc the StackLower pass stamped onto
                // this op (when any) so Ctx#recordSourceMapping can attach it to
                // the opcodes it emits.
                // N-468: same bookkeeping as TS emitOps. An op WITHOUT a loc
                // keeps whatever is pending (so the first op of an if-arm
                // inherits the if's loc), a leaf op clears it after emitting,
                // and OP_ELSE / OP_ENDIF go out under whatever the last arm op
                // left, cleared after OP_ENDIF.
                runar.compiler.ir.stack.StackSourceLoc loc = extractSourceLoc(op);
                if (loc != null) ctx.setPendingSourceLoc(loc);
                if (op instanceof IfOp ifo) {
                    ctx.emitOpcode("OP_IF");
                    stack.push(new EmitFrame(ifo.thenBranch(), 1, ifo.elseBranch()));
                } else {
                    emitLeafOp(op, ctx);
                    ctx.setPendingSourceLoc(null);
                }
                continue;
            }
            stack.pop();
            if (frame.arm == 0) continue;
            if (frame.arm == 1 && frame.elseOps != null && !frame.elseOps.isEmpty()) {
                ctx.emitOpcode("OP_ELSE");
                stack.push(new EmitFrame(frame.elseOps, 2, null));
                continue;
            }
            ctx.emitOpcode("OP_ENDIF");
            ctx.setPendingSourceLoc(null);
        }
    }

    /** Emits one op that is not an IfOp. */
    private static void emitLeafOp(StackOp op, Ctx ctx) {
        if (op instanceof PushOp p) {
            ctx.emitPush(p.value());
        } else if (op instanceof DupOp) {
            ctx.emitOpcode("OP_DUP");
        } else if (op instanceof SwapOp) {
            ctx.emitOpcode("OP_SWAP");
        } else if (op instanceof RollOp) {
            ctx.emitOpcode("OP_ROLL");
        } else if (op instanceof PickOp) {
            ctx.emitOpcode("OP_PICK");
        } else if (op instanceof DropOp) {
            ctx.emitOpcode("OP_DROP");
        } else if (op instanceof NipOp) {
            ctx.emitOpcode("OP_NIP");
        } else if (op instanceof OverOp) {
            ctx.emitOpcode("OP_OVER");
        } else if (op instanceof RotOp) {
            ctx.emitOpcode("OP_ROT");
        } else if (op instanceof TuckOp) {
            ctx.emitOpcode("OP_TUCK");
        } else if (op instanceof OpcodeOp o) {
            ctx.emitOpcode(o.code());
        } else if (op instanceof PlaceholderOp ph) {
            ctx.emitPlaceholder(ph.paramIndex().intValueExact());
        } else if (op instanceof PushCodeSepIndexOp) {
            ctx.emitCodeSepIndexPlaceholder();
        } else if (op instanceof VerifyCodePartLenOp v) {
            // R-095: pin SIZE(_codePart) against the code part's own deployed
            // byte length. Fixed-width field, back-patched after the whole
            // script exists.
            ctx.emitVerifyCodePartLen(v.delta(), v.exact());
        } else if (op instanceof RawBytesOp rb) {
            // Opaque opcode-byte span from a raw_script ANF node. Written
            // verbatim with no re-encoding; the declared arities are
            // recorded into the artifact's rawScriptSpans so the analyzer
            // can treat the span as one opaque stack-effect step.
            ctx.emitRawBytes(rb.bytes(), rb.inArity(), rb.outArity());
        }
    }

    /**
     * GAP-002: pull the {@link runar.compiler.ir.stack.StackSourceLoc}
     * out of any concrete {@link StackOp} variant that carries one.
     * Returns {@code null} when the op has no source location.
     */
    private static runar.compiler.ir.stack.StackSourceLoc extractSourceLoc(StackOp op) {
        if (op instanceof OpcodeOp o) return o.sourceLoc();
        if (op instanceof DupOp o) return o.sourceLoc();
        if (op instanceof SwapOp o) return o.sourceLoc();
        if (op instanceof RollOp o) return o.sourceLoc();
        if (op instanceof PickOp o) return o.sourceLoc();
        if (op instanceof DropOp o) return o.sourceLoc();
        if (op instanceof NipOp o) return o.sourceLoc();
        if (op instanceof OverOp o) return o.sourceLoc();
        if (op instanceof RotOp o) return o.sourceLoc();
        if (op instanceof TuckOp o) return o.sourceLoc();
        if (op instanceof PushOp o) return o.sourceLoc();
        if (op instanceof IfOp o) return o.sourceLoc();
        if (op instanceof PlaceholderOp o) return o.sourceLoc();
        if (op instanceof PushCodeSepIndexOp o) return o.sourceLoc();
        if (op instanceof VerifyCodePartLenOp o) return o.sourceLoc();
        // F-316: a raw_script span (asm({...})) now carries a sourceLoc too.
        if (op instanceof RawBytesOp o) return o.sourceLoc();
        return null;
    }

    // ------------------------------------------------------------------
    // EmitContext
    // ------------------------------------------------------------------

    /**
     * Number of script opcodes in a raw byte span, a push with its data counting
     * as one. This is the parse every script interpreter does, so it is what the
     * source map's opcode index has to agree with (F-0197). The span may be any
     * bytes: a push whose length or data runs past the end of the span counts as
     * one opcode and takes the rest of it.
     */
    private static int countOpcodes(byte[] bytes) {
        int count = 0;
        // long: an OP_PUSHDATA4 length is unsigned 32-bit.
        for (long i = 0; i < bytes.length; count++) {
            int op = bytes[(int) i++] & 0xff;
            if (op >= 0x01 && op <= 0x4b) {
                i += op;
                continue;
            }
            // OP_PUSHDATA1/2/4: a 1/2/4-byte little-endian length, then the data.
            int lenBytes = op == 0x4c ? 1 : op == 0x4d ? 2 : op == 0x4e ? 4 : 0;
            long len = 0;
            for (int k = 0; k < lenBytes && i + k < bytes.length; k++) {
                len |= (bytes[(int) i + k] & 0xffL) << (8 * k);
            }
            i += lenBytes + len;
        }
        return count;
    }

    private static final class Ctx {
        final StringBuilder hex = new StringBuilder();
        /** N-152: one entry per emitted opcode/push, the artifact's {@code asm} column. */
        final java.util.List<String> asmParts = new java.util.ArrayList<>();
        final java.util.List<RawScriptSpan> rawScriptSpans = new java.util.ArrayList<>();
        // GAP-002: sourceMap accumulator + opcode index + pending loc.
        // Mirrors the EmitContext pattern from the TS / Go / Rust / Python
        // / Zig / Ruby tiers.
        final java.util.List<SourceMapping> sourceMap = new java.util.ArrayList<>();
        // R-007: deployment-artifact offset tables. Written alongside the hex,
        // never in place of it — nothing here changes an emitted byte.
        final java.util.List<ConstructorSlot> constructorSlots = new java.util.ArrayList<>();
        final java.util.List<CodeSepIndexSlot> codeSepIndexSlots = new java.util.ArrayList<>();
        final java.util.List<Integer> codeSeparatorIndices = new java.util.ArrayList<>();
        /** R-095: verify_code_part_len length fields awaiting back-patch. */
        final java.util.List<CodePartLenFixup> codePartLenFixups = new java.util.ArrayList<>();
        /** N-051: pin length fields the SDK patches at deploy time. */
        final java.util.List<CodePartLenSlot> codePartLenSlots = new java.util.ArrayList<>();
        /** Byte offset of the most recent OP_CODESEPARATOR; -1 when none was emitted. */
        int codeSeparatorIndex = -1;
        int byteLength = 0;
        int opcodeIndex = 0;
        runar.compiler.ir.stack.StackSourceLoc pendingSourceLoc;

        void appendHex(String s) {
            hex.append(s);
            byteLength += s.length() / 2;
        }

        void setPendingSourceLoc(runar.compiler.ir.stack.StackSourceLoc loc) {
            this.pendingSourceLoc = loc;
        }

        private void recordSourceMapping() {
            if (pendingSourceLoc == null) return;
            sourceMap.add(new SourceMapping(
                opcodeIndex,
                pendingSourceLoc.file(),
                pendingSourceLoc.line().intValueExact(),
                pendingSourceLoc.column().intValueExact()
            ));
            // N-468: NOT consumed here, as in TS: every opcode a leaf op
            // emits is mapped, and emitOps clears the loc after each leaf
            // and after OP_ENDIF.
        }

        void emitOpcode(String name) {
            Integer b = OPCODES.get(name);
            if (b == null) throw new RuntimeException("Unknown opcode: " + name);
            // R-007: record the byte offset of every OP_CODESEPARATOR so the SDK
            // can compute the BIP-143 subscript. Observational only — taken
            // BEFORE appendHex, exactly as the Go tier does.
            if ("OP_CODESEPARATOR".equals(name)) {
                codeSeparatorIndex = byteLength;
                codeSeparatorIndices.add(byteLength);
            }
            recordSourceMapping();
            appendHex(byteToHex(b));
            asmParts.add(name);
            opcodeIndex++;
        }

        /**
         * R-007: write the one-byte {@code OP_0} constructor-argument
         * placeholder and record its offset. Same bytes as the previous bare
         * {@code appendHex("00")}; the slot entry is the only addition.
         */
        void emitPlaceholder(int paramIndex) {
            constructorSlots.add(new ConstructorSlot(paramIndex, byteLength));
            // R-084: the placeholder is ONE opcode in the emitted script, so it
            // records a mapping and consumes an opcode index like any other —
            // exactly as TS/Go/Rust/Python/Zig/Ruby emitPlaceholder do. Skipping
            // the bump left every later mapping pointing one opcode short.
            recordSourceMapping();
            appendHex("00");
            asmParts.add("OP_0");
            opcodeIndex++;
        }

        /**
         * R-007: write the one-byte {@code OP_0} codeSepIndex placeholder and
         * record its offset together with the codeSeparatorIndex current at
         * this point (0 when no separator has been emitted yet, matching the
         * Go tier's clamp).
         */
        void emitCodeSepIndexPlaceholder() {
            codeSepIndexSlots.add(new CodeSepIndexSlot(
                byteLength,
                codeSeparatorIndex < 0 ? 0 : codeSeparatorIndex
            ));
            // R-084: same as emitPlaceholder — one opcode, one index. The Go
            // tier's push_codesep_index case (codegen/emit.go:621) calls
            // recordSourceMapping() and nextOpcodeIndex() around the same
            // appendHex("00"); this one called neither.
            recordSourceMapping();
            appendHex("00");
            asmParts.add("OP_0");
            opcodeIndex++;
        }

        void emitPush(PushValue value) {
            recordSourceMapping();
            appendHex(encodePushValue(value));
            asmParts.add(encodePushAsm(value));
            opcodeIndex++;
        }

        /**
         * Write a verbatim byte span emitted by a {@link RawBytesOp}.
         * No re-encoding takes place. A {@link RawScriptSpan} capturing
         * the span's offset, length, and declared stack-effect arities
         * is recorded so the static analyzer can treat the span as one
         * opaque stack-effect step.
         *
         * <p>The source map gets one entry for the span, at its first opcode;
         * the opcode index then moves past every opcode in the span (F-0197).
         */
        void emitRawBytes(byte[] bytes, int inArity, int outArity) {
            if (bytes == null || bytes.length == 0) return;
            int offset = byteLength;
            recordSourceMapping();
            appendHex(bytesToHex(bytes));
            asmParts.add("<raw " + bytes.length + " bytes>");
            rawScriptSpans.add(new RawScriptSpan(offset, bytes.length, inArity, outArity));
            opcodeIndex += countOpcodes(bytes);
        }

        /**
         * R-095 — emit the 9-byte {@code SIZE(_codePart)} pin and register its
         * length field for back-patching.
         *
         * <pre>OP_DUP &lt;04 LL LL LL LL&gt; OP_BIN2NUM OP_NUMEQUAL OP_VERIFY</pre>
         *
         * <p>{@code LL LL LL LL} is a fixed-width little-endian field, not a
         * minimal Script number push: the value being patched IS the length of
         * the script that contains it, so a width that varied with the value
         * would be self-referential. {@code OP_BIN2NUM} normalises the
         * fixed-width field back to a minimal Script number so the comparison
         * is numeric.
         *
         * <p>N-051 — the comparison is ALWAYS an equality. It used to degrade to
         * OP_GREATERTHANOREQUAL when a variable-width readonly arg made the
         * deployed length unknown here, and a lower bound lets a spender claim a
         * TRUNCATED {@code _codePart} that ends at any 0x6a byte inside the baked
         * value, planting attacker-chosen code in the continuation. When the
         * length is not exact at compile time, the field is recorded as a
         * {@code codePartLenSlots} entry and the SDK writes the real deployed
         * code-part length into it at deploy time. The template keeps the
         * compile-time lower bound, so an SDK that does not patch produces a
         * contract whose honest spends fail (funds stuck), never one that
         * accepts a truncated code part.
         */
        void emitVerifyCodePartLen(int delta, boolean exact) {
            emitOpcode("OP_DUP");
            // +1 skips the single-byte push header the 4-byte data push carries.
            int valueByteOffset = byteLength + 1;
            int asmIndex = asmParts.size();
            emitPush(PushValue.ofHex("00000000"));
            emitOpcode("OP_BIN2NUM");
            emitOpcode("OP_NUMEQUAL");
            emitOpcode("OP_VERIFY");
            codePartLenFixups.add(new CodePartLenFixup(valueByteOffset, asmIndex, delta));
            if (!exact) codePartLenSlots.add(new CodePartLenSlot(valueByteOffset));
        }

        /**
         * Deploy-time byte growth contributed by the codeSepIndex placeholders.
         *
         * <p>Each is a 1-byte OP_0 in the template that the SDK replaces with a
         * push of the adjusted separator index. Post-R-010 that index is always
         * 1 (the separator sits at offset 1 and no constructor slot precedes
         * it), which bakes as the single opcode byte OP_1 — zero growth. The
         * guard is not decoration: if the separator ever moves, the pin's
         * arithmetic goes silently wrong and every honest spend of a
         * variable-length-state contract becomes unspendable, so fail loudly
         * instead.
         */
        private int codeSepIndexGrowth() {
            for (CodeSepIndexSlot slot : codeSepIndexSlots) {
                if (slot.codeSepIndex() != 1) {
                    throw new RuntimeException(
                        "emit: codeSepIndex placeholder resolves to " + slot.codeSepIndex()
                            + ", not 1. The verify_code_part_len pin assumes the post-R-010 layout"
                            + " (a single OP_CODESEPARATOR at offset 1, so the placeholder bakes as"
                            + " OP_1 and adds no bytes). Recompute the placeholder growth before"
                            + " moving the separator."
                    );
                }
            }
            return 0;
        }

        /**
         * R-095 — resolve every {@code verify_code_part_len} length field.
         *
         * <p>Runs once the whole script has been emitted, because the value each
         * field carries is the DEPLOYED length of the very script it sits in:
         *
         * <pre>
         * deployedCodeLen = emitted template length
         *                 + growth of the constructor-arg placeholders (delta)
         *                 + growth of the codeSepIndex placeholders (0)
         * </pre>
         *
         * <p>Idempotent: it overwrites a fixed-width field rather than splicing,
         * so the script's length never changes and re-running produces the same
         * bytes.
         */
        void applyCodePartLenFixups() {
            if (codePartLenFixups.isEmpty()) return;
            int codeSepGrowth = codeSepIndexGrowth();
            for (CodePartLenFixup fixup : codePartLenFixups) {
                long deployedLen = (long) byteLength + fixup.delta() + codeSepGrowth;
                if (deployedLen < 0 || deployedLen > 0x7fffffffL) {
                    throw new RuntimeException(
                        "emit: code part length " + deployedLen + " does not fit the 4-byte pin field"
                    );
                }
                StringBuilder le = new StringBuilder(8);
                for (int i = 0; i < 4; i++) {
                    le.append(byteToHex((int) ((deployedLen >> (8 * i)) & 0xff)));
                }
                int start = fixup.valueByteOffset() * 2;
                hex.replace(start, start + 8, le.toString());
                asmParts.set(fixup.asmIndex(), "<" + le + ">");
            }
        }
    }

    /**
     * R-095: one fixed-width length field reserved by
     * {@code verify_code_part_len}, to be filled in once the whole script
     * exists. {@code delta} is the deploy-time growth of the constructor-arg
     * placeholders.
     */
    private record CodePartLenFixup(int valueByteOffset, int asmIndex, int delta) {}

    // ------------------------------------------------------------------
    // Script number encoding
    // ------------------------------------------------------------------

    static byte[] encodeScriptNumber(BigInteger n) {
        if (n.signum() == 0) return new byte[0];
        boolean neg = n.signum() < 0;
        BigInteger abs = neg ? n.negate() : n;

        java.util.List<Integer> bytes = new java.util.ArrayList<>();
        BigInteger work = abs;
        while (work.signum() > 0) {
            bytes.add(work.and(BigInteger.valueOf(0xff)).intValue());
            work = work.shiftRight(8);
        }

        int lastIdx = bytes.size() - 1;
        int last = bytes.get(lastIdx);
        if ((last & 0x80) != 0) {
            bytes.add(neg ? 0x80 : 0x00);
        } else if (neg) {
            bytes.set(lastIdx, last | 0x80);
        }

        byte[] out = new byte[bytes.size()];
        for (int i = 0; i < bytes.size(); i++) out[i] = (byte) (bytes.get(i) & 0xff);
        return out;
    }

    // ------------------------------------------------------------------
    // Push encoding
    // ------------------------------------------------------------------

    static String encodePushValue(PushValue value) {
        if (value instanceof BoolPushValue b) {
            return b.value() ? "51" : "00";
        }
        if (value instanceof BigIntPushValue i) {
            return encodePushBigInt(i.value());
        }
        if (value instanceof ByteStringPushValue bs) {
            byte[] data = hexToBytes(bs.hex());
            if (data.length == 0) return "00";
            if (data.length == 1) {
                int b = data[0] & 0xff;
                if (b >= 1 && b <= 16) return byteToHex(0x50 + b);
                if (b == 0x81) return "4f";
            }
            return bytesToHex(encodePushData(data));
        }
        throw new RuntimeException("unknown push value type");
    }

    /**
     * N-152: the {@code asm} spelling of a push, identical to the TS emitter's
     * {@code encodePushValue(...).asm}: small-integer opcodes by name, data as
     * {@code <hex>} of the VALUE bytes (no push header).
     */
    static String encodePushAsm(PushValue value) {
        if (value instanceof BoolPushValue b) {
            return b.value() ? "OP_TRUE" : "OP_FALSE";
        }
        if (value instanceof BigIntPushValue i) {
            BigInteger n = i.value();
            if (n.signum() == 0) return "OP_0";
            if (n.equals(BigInteger.valueOf(-1))) return "OP_1NEGATE";
            if (n.signum() > 0 && n.compareTo(BigInteger.valueOf(16)) <= 0) return "OP_" + n.intValue();
            return "<" + bytesToHex(encodeScriptNumber(n)) + ">";
        }
        if (value instanceof ByteStringPushValue bs) {
            byte[] data = hexToBytes(bs.hex());
            if (data.length == 0) return "OP_0";
            if (data.length == 1) {
                int b = data[0] & 0xff;
                if (b >= 1 && b <= 16) return "OP_" + b;
                if (b == 0x81) return "OP_1NEGATE";
            }
            return "<" + bytesToHex(data) + ">";
        }
        throw new RuntimeException("unknown push value type");
    }

    private static String encodePushBigInt(BigInteger n) {
        if (n.signum() == 0) return "00";
        if (n.equals(BigInteger.valueOf(-1))) return "4f";
        if (n.signum() > 0 && n.compareTo(BigInteger.valueOf(16)) <= 0) {
            return byteToHex(0x50 + n.intValue());
        }
        byte[] numBytes = encodeScriptNumber(n);
        return bytesToHex(encodePushData(numBytes));
    }

    /**
     * Encodes a {@link BigInteger} as a Bitcoin Script push operation and
     * returns the resulting hex bytes. Public for the asm() array-body
     * encoder in the frontend.
     */
    public static String encodePushBigIntHex(BigInteger n) {
        return encodePushBigInt(n);
    }

    /**
     * Encodes raw bytes as a Bitcoin Script push-data operation and
     * returns the result as a hex string. Public for the asm() array-body
     * encoder ({@code push('<hex>')} elements).
     */
    public static String encodePushBytesHex(byte[] data) {
        return bytesToHex(encodePushData(data));
    }

    /**
     * Returns the single-byte encoding of a named BSV opcode (e.g.
     * {@code OP_DUP}), or {@code -1} if the name is unknown. Public for
     * the asm() array-body encoder in the frontend.
     */
    public static int opcodeByte(String name) {
        Integer b = OPCODES.get(name);
        return b == null ? -1 : (b & 0xff);
    }

    static byte[] encodePushData(byte[] data) {
        int len = data.length;
        if (len == 0) return new byte[] { 0x00 };
        if (len >= 1 && len <= 75) {
            byte[] out = new byte[1 + len];
            out[0] = (byte) len;
            System.arraycopy(data, 0, out, 1, len);
            return out;
        }
        if (len <= 255) {
            byte[] out = new byte[2 + len];
            out[0] = 0x4c;
            out[1] = (byte) len;
            System.arraycopy(data, 0, out, 2, len);
            return out;
        }
        if (len <= 65535) {
            byte[] out = new byte[3 + len];
            out[0] = 0x4d;
            out[1] = (byte) (len & 0xff);
            out[2] = (byte) ((len >> 8) & 0xff);
            System.arraycopy(data, 0, out, 3, len);
            return out;
        }
        byte[] out = new byte[5 + len];
        out[0] = 0x4e;
        out[1] = (byte) (len & 0xff);
        out[2] = (byte) ((len >> 8) & 0xff);
        out[3] = (byte) ((len >> 16) & 0xff);
        out[4] = (byte) ((len >> 24) & 0xff);
        System.arraycopy(data, 0, out, 5, len);
        return out;
    }

    // ------------------------------------------------------------------
    // Hex utilities
    // ------------------------------------------------------------------

    static String byteToHex(int b) {
        return String.format("%02x", b & 0xff);
    }

    static String bytesToHex(byte[] bs) {
        StringBuilder sb = new StringBuilder(bs.length * 2);
        for (byte b : bs) sb.append(String.format("%02x", b & 0xff));
        return sb.toString();
    }

    static byte[] hexToBytes(String hex) {
        if (hex == null || hex.isEmpty()) return new byte[0];
        if ((hex.length() & 1) == 1) throw new RuntimeException("odd-length hex: " + hex);
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = asciiHexDigit(hex.charAt(i * 2));
            int lo = asciiHexDigit(hex.charAt(i * 2 + 1));
            if (hi < 0 || lo < 0) throw new RuntimeException("invalid hex: " + hex);
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    /**
     * F-0528: {@code Character.digit(c, 16)} also accepts the full-width forms
     * (U+FF10..U+FF19, U+FF21..U+FF26, U+FF41..U+FF46), so an {@code --ir}
     * byte literal written in them compiled to the ASCII-equivalent bytes
     * while every other tier refused it. Only ASCII hex digits are hex.
     */
    private static int asciiHexDigit(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }
}
