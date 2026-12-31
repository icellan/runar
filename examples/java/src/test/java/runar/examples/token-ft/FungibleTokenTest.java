package runar.examples.tokenft;

import org.junit.jupiter.api.Test;
import runar.lang.runtime.ContractSimulator;
import runar.lang.runtime.Preimage;
import runar.lang.runtime.SimulatorContext;
import runar.lang.types.Bigint;
import runar.lang.types.ByteString;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Surface + simulator tests for FungibleToken. Mirrors the Python
 * {@code FungibleTokenExample} pytest suite.
 */
class FungibleTokenTest {

    private static final PubKey ALICE = PubKey.fromHex("020000000000000000000000000000000000000000000000000000000000000001");
    private static final PubKey BOB   = PubKey.fromHex("020000000000000000000000000000000000000000000000000000000000000002");
    private static final Sig SIG = Sig.fromHex("30440220" + "00".repeat(32) + "0220" + "00".repeat(32));
    private static final ByteString TOKEN_ID = ByteString.fromHex("abcdef");

    @Test
    void contractInstantiates() {
        FungibleToken c = new FungibleToken(ALICE, Bigint.of(1000), Bigint.ZERO, TOKEN_ID);
        assertNotNull(c);
        assertEquals(Bigint.of(1000), c.balance);
        assertEquals(Bigint.ZERO, c.mergeBalance);
    }

    @Test
    void partialTransferEmitsTwoOutputs() {
        FungibleToken c = new FungibleToken(ALICE, Bigint.of(1000), Bigint.ZERO, TOKEN_ID);
        ContractSimulator sim = ContractSimulator.stateful(c);
        sim.call("transfer", SIG, BOB, Bigint.of(300), Bigint.of(1));
        assertEquals(2, sim.outputs().size());
    }

    @Test
    void fullTransferEmitsOneOutput() {
        FungibleToken c = new FungibleToken(ALICE, Bigint.of(1000), Bigint.ZERO, TOKEN_ID);
        ContractSimulator sim = ContractSimulator.stateful(c);
        sim.call("transfer", SIG, BOB, Bigint.of(1000), Bigint.of(1));
        assertEquals(1, sim.outputs().size());
    }

    @Test
    void sendEmitsSingleOutput() {
        FungibleToken c = new FungibleToken(ALICE, Bigint.of(500), Bigint.ZERO, TOKEN_ID);
        ContractSimulator sim = ContractSimulator.stateful(c);
        sim.call("send", SIG, BOB, Bigint.of(1));
        assertEquals(1, sim.outputs().size());
    }

    @Test
    void transferRejectsOverdraft() {
        FungibleToken c = new FungibleToken(ALICE, Bigint.of(100), Bigint.ZERO, TOKEN_ID);
        ContractSimulator sim = ContractSimulator.stateful(c);
        assertThrows(
            AssertionError.class,
            () -> sim.call("transfer", SIG, BOB, Bigint.of(200), Bigint.of(1))
        );
    }

    @Test
    void transferConsidersMergeBalance() {
        // Total available = balance + mergeBalance = 100 + 200 = 300.
        FungibleToken c = new FungibleToken(ALICE, Bigint.of(100), Bigint.of(200), TOKEN_ID);
        ContractSimulator sim = ContractSimulator.stateful(c);
        sim.call("transfer", SIG, BOB, Bigint.of(250), Bigint.of(1));
        assertEquals(2, sim.outputs().size());
    }

    // F-1157: the funding guard (outputSatoshis >= 1). Each rejection is paired with
    // the accepted call that differs only in outputSatoshis. Merge's funding
    // guard is not covered here.
    @Test
    void transferRejectsZeroAndNegativeFunding() {
        FungibleToken ok = new FungibleToken(ALICE, Bigint.of(1000), Bigint.ZERO, TOKEN_ID);
        ContractSimulator okSim = ContractSimulator.stateful(ok);
        okSim.call("transfer", SIG, BOB, Bigint.of(300), Bigint.of(1));
        for (ContractSimulator.Output out : okSim.outputs()) {
            assertEquals(java.math.BigInteger.ONE, out.satoshis);
        }

        for (long funding : new long[] {0, -1}) {
            FungibleToken c = new FungibleToken(ALICE, Bigint.of(1000), Bigint.ZERO, TOKEN_ID);
            ContractSimulator sim = ContractSimulator.stateful(c);
            assertThrows(
                AssertionError.class,
                () -> sim.call("transfer", SIG, BOB, Bigint.of(300), Bigint.of(funding)),
                "funding " + funding
            );
        }
    }

    @Test
    void sendRejectsZeroAndNegativeFunding() {
        FungibleToken ok = new FungibleToken(ALICE, Bigint.of(500), Bigint.ZERO, TOKEN_ID);
        ContractSimulator okSim = ContractSimulator.stateful(ok);
        okSim.call("send", SIG, BOB, Bigint.of(1));
        assertEquals(1, okSim.outputs().size());
        assertEquals(java.math.BigInteger.ONE, okSim.outputs().get(0).satoshis);

        for (long funding : new long[] {0, -1}) {
            FungibleToken c = new FungibleToken(ALICE, Bigint.of(500), Bigint.ZERO, TOKEN_ID);
            ContractSimulator sim = ContractSimulator.stateful(c);
            assertThrows(
                AssertionError.class,
                () -> sim.call("send", SIG, BOB, Bigint.of(funding)),
                "funding " + funding
            );
        }
    }

    // F-0848: an honest merge. ContractSimulator.callStateful models a one-input
    // spend, and a merge has two inputs, so these cases describe the preimage
    // directly. Two independent token UTXOs, each carried as output 0 of its own
    // parent: 30 + 0 and 50 + 20.
    // Proves: the shipped Java contract emits one continuation with both totals in
    // input order, and stops at the balance guard when otherBalance is off by one.
    // Does not prove: signature checks (mocked here) or anything about the script.

    private static String le64(long v) {
        return java.util.HexFormat.of().formatHex(
            java.nio.ByteBuffer.allocate(8).order(java.nio.ByteOrder.LITTLE_ENDIAN).putLong(v).array());
    }

    /** 204 code bytes, then the 49-byte (owner, balance, mergeBalance) tail. */
    private static String body(long[] state) {
        return "51".repeat(204) + ALICE.toHex() + le64(state[0]) + le64(state[1]);
    }

    /** One empty-script input; output 0 carries OP_NOP OP_CODESEPARATOR + body. */
    private static ByteString parent(long[] state) {
        return ByteString.fromHex("0100000001" + "00".repeat(36) + "00ffffffff01" + le64(1)
            + "fdff0061ab" + body(state) + "00000000");
    }

    /** Computed here because Builtins.hash256 only works inside a simulator call. */
    private static byte[] hash256(ByteString data) {
        try {
            java.security.MessageDigest sha = java.security.MessageDigest.getInstance("SHA-256");
            return sha.digest(sha.digest(data.toByteArray()));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String outpoint(long[] state) {
        return java.util.HexFormat.of().formatHex(hash256(parent(state))) + "00000000";
    }

    private static List<ContractSimulator.Output> runMerge(long[] mine, long[] other, boolean mineFirst, long delta) {
        ByteString prevouts = ByteString.fromHex(
            mineFirst ? outpoint(mine) + outpoint(other) : outpoint(other) + outpoint(mine));
        FungibleToken c = new FungibleToken(ALICE, Bigint.of(mine[0]), Bigint.of(mine[1]), TOKEN_ID);
        ContractSimulator sim = ContractSimulator.stateful(c);
        SimulatorContext.setCurrentPreimage(Preimage.builder()
            .hashPrevouts(hash256(prevouts))
            .outpoint(ByteString.fromHex(outpoint(mine)).toByteArray())
            .scriptCode(ByteString.fromHex("fdfd00" + body(mine)))
            .build());
        try {
            sim.call("merge", SIG, Bigint.of(other[0] + other[1] + delta), prevouts, parent(other), Bigint.of(546));
        } finally {
            SimulatorContext.clearCurrentPreimage();
        }
        return sim.outputs();
    }

    private static final long[] FIRST = {30, 0};
    private static final long[] SECOND = {50, 20};

    @Test
    void mergeEmitsBothTotalsInInputOrderFromEitherInput() {
        for (List<ContractSimulator.Output> outs : List.of(
            runMerge(FIRST, SECOND, true, 0), runMerge(SECOND, FIRST, false, 0))) {
            assertEquals(1, outs.size());
            assertEquals(java.math.BigInteger.valueOf(546), outs.get(0).satoshis);
            assertEquals(List.of(ALICE, Bigint.of(30), Bigint.of(70)), List.of(outs.get(0).values));
        }
    }

    @Test
    void mergeRefusesOtherBalanceOffByOneAtTheBalanceGuard() throws java.io.IOException {
        List<String> source = java.nio.file.Files.readAllLines(java.nio.file.Path.of(
            "src", "main", "java", "runar", "examples", "token-ft", "FungibleTokenExample.runar.java"));
        int guardLine = source.indexOf("        assertThat(otherPrimary.plus(otherMerge).eq(otherBalance));") + 1;
        assertNotEquals(0, guardLine);
        for (long delta : new long[] {-1, 1}) {
            AssertionError e = assertThrows(AssertionError.class, () -> runMerge(FIRST, SECOND, true, delta));
            int raisedAt = java.util.Arrays.stream(e.getStackTrace())
                .filter(f -> f.getClassName().equals(FungibleToken.class.getName()))
                .findFirst().orElseThrow().getLineNumber();
            assertEquals(guardLine, raisedAt, "delta " + delta);
        }
    }
}
