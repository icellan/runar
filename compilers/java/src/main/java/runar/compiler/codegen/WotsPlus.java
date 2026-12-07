package runar.compiler.codegen;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import runar.compiler.ir.stack.DropOp;
import runar.compiler.ir.stack.IfOp;
import runar.compiler.ir.stack.OpcodeOp;
import runar.compiler.ir.stack.PushOp;
import runar.compiler.ir.stack.PushValue;
import runar.compiler.ir.stack.StackOp;
import runar.compiler.ir.stack.SwapOp;

/**
 * verifyWOTSPlus: RFC 8391 WOTS+ (WOTSP-SHA2_256) verification with the XMSS
 * L-tree. Op-for-op port of the TS reference
 * {@code packages/runar-compiler/src/passes/wots-plus-codegen.ts}; see that
 * file for the scheme, the stack layout and the size notes.
 *
 * <p>Stack on entry: {@code [..., msg(32), sig(2144), pubkey(104)]} (pubkey on
 * top), pubkey = pubSeed(32) || otsAddress(20) || ltreeAddress(20) || leaf(32).
 * Stack on exit: {@code [..., bool]}.
 */
public final class WotsPlus {

    private WotsPlus() {}

    private static final int N = 32;
    private static final int LEN = 67;
    private static final int LEN1 = 64;
    private static final int SIG_BYTES = LEN * N; // 2144
    private static final int ADDRESS_BYTES = 20;

    private static StackOp op(String code) {
        return new OpcodeOp(code);
    }

    private static StackOp num(long v) {
        return new PushOp(PushValue.of(BigInteger.valueOf(v)));
    }

    private static StackOp bytes(int... b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (int x : b) sb.append(String.format("%02x", x & 0xff));
        return new PushOp(PushValue.ofHex(sb.toString()));
    }

    private static int[] be4(int x) {
        return new int[] {(x >>> 24) & 0xff, (x >>> 16) & 0xff, (x >>> 8) & 0xff, x & 0xff};
    }

    private static int[] concat(int[]... parts) {
        int n = 0;
        for (int[] p : parts) n += p.length;
        int[] out = new int[n];
        int i = 0;
        for (int[] p : parts) {
            System.arraycopy(p, 0, out, i, p.length);
            i += p.length;
        }
        return out;
    }

    private static final int[] ZERO3 = {0, 0, 0};

    private static void all(Consumer<StackOp> e, StackOp... ops) {
        for (StackOp o : ops) e.accept(o);
    }

    /** One WOTS+ chain. Entry: Z P sig csum endpts digit; exit: Z P sigRest csum' endpts'. */
    private static void emitChain(Consumer<StackOp> e, int chainIndex) {
        all(e, op("OP_DUP"), num(15), new SwapOp(), op("OP_SUB"), op("OP_TOALTSTACK"),
            new SwapOp(), op("OP_TOALTSTACK"),
            new SwapOp(), op("OP_TOALTSTACK"),
            new SwapOp(), num(N), op("OP_SPLIT"), op("OP_TOALTSTACK"),
            num(2), op("OP_PICK"), bytes(be4(chainIndex)), op("OP_CAT"), new SwapOp());
        for (int step = 0; step < 15; step++) {
            e.accept(num(2));
            e.accept(op("OP_PICK"));
            if (step == 0) {
                e.accept(op("OP_NOT"));
            } else {
                e.accept(num(step));
                e.accept(op("OP_LESSTHANOREQUAL"));
            }
            List<StackOp> then = new ArrayList<>(List.of(
                op("OP_OVER"), bytes(concat(be4(step), ZERO3)), op("OP_CAT"),
                op("OP_DUP"), bytes(0), op("OP_CAT"), op("OP_SHA256"),
                new SwapOp(), bytes(1), op("OP_CAT"), op("OP_SHA256"),
                op("OP_ROT"), op("OP_XOR"), op("OP_CAT"),
                num(4), op("OP_PICK"), new SwapOp(), op("OP_CAT"), op("OP_SHA256")));
            e.accept(new IfOp(then));
        }
        all(e, op("OP_NIP"), op("OP_NIP"));
        for (int k = 0; k < 4; k++) e.accept(op("OP_FROMALTSTACK"));
        all(e, op("OP_ROT"), op("OP_ADD"), new SwapOp(), num(3), op("OP_ROLL"), op("OP_CAT"));
    }

    /** XMSS L-tree over the 67 chain ends. Entry: PL "" buf; exit: PL "" root. */
    private static void emitLtree(Consumer<StackOp> e) {
        int len = LEN;
        for (int height = 0; len > 1; height++) {
            for (int index = 0; index < len / 2; index++) {
                all(e, num(64), op("OP_SPLIT"), op("OP_TOALTSTACK"),
                    num(2), op("OP_PICK"), bytes(concat(be4(height), be4(index), ZERO3)), op("OP_CAT"),
                    op("OP_DUP"), bytes(1), op("OP_CAT"), op("OP_SHA256"),
                    new SwapOp(), op("OP_DUP"), bytes(2), op("OP_CAT"), op("OP_SHA256"),
                    new SwapOp(), bytes(0), op("OP_CAT"), op("OP_SHA256"),
                    op("OP_TOALTSTACK"),
                    op("OP_CAT"), op("OP_XOR"),
                    op("OP_FROMALTSTACK"), new SwapOp(), op("OP_CAT"),
                    num(0), num(31), op("OP_NUM2BIN"), num(1), op("OP_CAT"),
                    new SwapOp(), op("OP_CAT"), op("OP_SHA256"),
                    op("OP_CAT"), op("OP_FROMALTSTACK"));
            }
            e.accept(len % 2 == 1 ? op("OP_CAT") : new DropOp());
            all(e, op("OP_0"), new SwapOp());
            len = (len + 1) / 2;
        }
    }

    /** {@code verifyWOTSPlus(msg, sig, pubkey) -> bool}. */
    public static void emitVerifyWotsPlus(Consumer<StackOp> e) {
        // No pubkey gate: the bytes after offset 72 are the leaf, compared at
        // the end against a 32-byte root, so any other length already fails.
        all(e, op("OP_ROT"), op("OP_SIZE"), num(N), op("OP_EQUALVERIFY"),
            op("OP_ROT"), op("OP_ROT"),
            num(N), op("OP_SPLIT"),
            num(ADDRESS_BYTES), op("OP_SPLIT"),
            num(ADDRESS_BYTES), op("OP_SPLIT"),
            op("OP_TOALTSTACK"),
            num(0), num(32), op("OP_NUM2BIN"), num(3), op("OP_ROLL"),
            num(0), num(31), op("OP_NUM2BIN"), num(3), op("OP_CAT"),
            new SwapOp(), op("OP_CAT"),
            op("OP_ROT"), op("OP_OVER"), new SwapOp(), op("OP_CAT"), op("OP_TOALTSTACK"),
            op("OP_ROT"), op("OP_CAT"),
            op("OP_2SWAP"),
            op("OP_SIZE"), num(SIG_BYTES), op("OP_EQUALVERIFY"),
            num(0), op("OP_0"), num(3), op("OP_ROLL"));
        for (int b = 0; b < N; b++) {
            boolean last = b == N - 1;
            if (!last) all(e, num(1), op("OP_SPLIT"), new SwapOp());
            all(e, num(0), num(1), op("OP_NUM2BIN"), op("OP_CAT"), op("OP_BIN2NUM"),
                op("OP_DUP"), num(16), op("OP_DIV"), new SwapOp(), num(16), op("OP_MOD"));
            if (!last) {
                all(e, op("OP_TOALTSTACK"), new SwapOp(), op("OP_TOALTSTACK"));
            } else {
                e.accept(op("OP_TOALTSTACK"));
            }
            emitChain(e, 2 * b);
            if (!last) {
                all(e, op("OP_FROMALTSTACK"), op("OP_FROMALTSTACK"), new SwapOp(), op("OP_TOALTSTACK"));
            } else {
                e.accept(op("OP_FROMALTSTACK"));
            }
            emitChain(e, 2 * b + 1);
            if (!last) e.accept(op("OP_FROMALTSTACK"));
        }

        all(e, new SwapOp(),
            op("OP_DUP"), num(16), op("OP_MOD"), op("OP_TOALTSTACK"),
            op("OP_DUP"), num(16), op("OP_DIV"), num(16), op("OP_MOD"), op("OP_TOALTSTACK"),
            num(256), op("OP_DIV"), num(16), op("OP_MOD"), op("OP_TOALTSTACK"));
        for (int c = 0; c < 3; c++) {
            all(e, op("OP_TOALTSTACK"), num(0), op("OP_FROMALTSTACK"), op("OP_FROMALTSTACK"));
            emitChain(e, LEN1 + c);
            all(e, new SwapOp(), new DropOp());
        }
        all(e, new SwapOp(), new DropOp(), op("OP_ROT"), op("OP_ROT"), op("OP_2DROP"),
            op("OP_FROMALTSTACK"), new SwapOp(), op("OP_0"), new SwapOp());
        emitLtree(e);
        all(e, op("OP_FROMALTSTACK"), op("OP_EQUAL"), op("OP_NIP"), op("OP_NIP"));
    }
}
