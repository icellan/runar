package runar.examples.tictactoe;

import java.math.BigInteger;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import runar.lang.runtime.ContractSimulator;
import runar.lang.runtime.Preimage;
import runar.lang.sdk.CompileCheck;
import runar.lang.types.Bigint;
import runar.lang.types.ByteString;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static runar.lang.runtime.MockCrypto.cat;
import static runar.lang.runtime.MockCrypto.hash160;
import static runar.lang.runtime.MockCrypto.hash256;
import static runar.lang.runtime.MockCrypto.num2bin;

class TicTacToeTest {

    /**
     * D25: a contract whose continuation methods are all mutate-only commits
     * them under SIGHASH_SINGLE|FORKID by default, and the stateful prologue
     * pins the preimage's sighash type to it.
     */
    private static final long SIGHASH_SINGLE_FORKID = 0x43;

    private static final PubKey ALICE = PubKey.fromHex("020000000000000000000000000000000000000000000000000000000000000001");
    private static final PubKey BOB   = PubKey.fromHex("020000000000000000000000000000000000000000000000000000000000000002");
    private static final PubKey ZERO_PK = PubKey.fromHex("02" + "00".repeat(32));
    private static final Sig SIG = Sig.fromHex("30440220" + "00".repeat(32) + "0220" + "00".repeat(32));

    /**
     * F-129: callStateful checks the preimage against the spending transaction
     * it builds from the compiled contract, so every call here passes the
     * honest preimage ({@code preimageFor}) built from the same spender-chosen
     * fields the test used to hand-roll.
     */
    private static final Path SOURCE = Path.of(
        "src", "main", "java", "runar", "examples", "tic-tac-toe",
        "TicTacToe.runar.java"
    );

    private static ContractSimulator simOf(TicTacToe g) {
        return ContractSimulator.stateful(g, SOURCE);
    }

    private TicTacToe freshGame() {
        // Constructor takes only the two readonly props (playerX +
        // betAmount); the remaining mutable fields default via
        // initialisers in the contract source.
        // F-0097: join requires the input to equal the bet, and the honest
        // join's continuation (fixed at 10000 off-chain) is input + bet, so the
        // bet is 5000.
        return new TicTacToe(ALICE, Bigint.of(5000));
    }

    /**
     * N-027: join requires {@code continuationAmount() == extractAmount(txPreimage) + betAmount}.
     * Off-chain {@code continuationAmount()} is fixed at 10000, so a paying join
     * is one whose input (the preimage amount, player X's bet) is 10000 - bet.
     * F-0097: join also requires that input to equal the bet, so the honest
     * join uses bet = input = 5000.
     */
    private static Preimage inputOf(long sats) {
        return Preimage.builder().sighashType(SIGHASH_SINGLE_FORKID).amount(BigInteger.valueOf(sats)).build();
    }

    private static void joinPaying(ContractSimulator sim) {
        sim.callStateful("join", sim.preimageFor("join", inputOf(10000 - 5000), BOB, SIG), BOB, SIG);
    }

    @Test
    void joinActivatesGame() {
        TicTacToe g = freshGame();
        ContractSimulator sim = simOf(g);
        joinPaying(sim);
        assertEquals(BOB, g.playerO);
        assertEquals(Bigint.ONE, g.status);
        assertEquals(Bigint.ONE, g.turn);
    }

    @Test
    void moveFlipsTurn() {
        TicTacToe g = freshGame();
        ContractSimulator sim = simOf(g);
        joinPaying(sim);
        sim.call("move", Bigint.ZERO, ALICE, SIG); // turn was X (1), Alice plays cell 0
        assertEquals(Bigint.ONE, g.c0);
        assertEquals(Bigint.TWO, g.turn);
    }

    @Test
    void moveRejectsOccupiedCell() {
        TicTacToe g = freshGame();
        ContractSimulator sim = simOf(g);
        joinPaying(sim);
        sim.call("move", Bigint.ZERO, ALICE, SIG);
        // Bob tries to play on the occupied cell 0.
        assertThrows(AssertionError.class, () -> sim.call("move", Bigint.ZERO, BOB, SIG));
    }

    /** A full board would leave no legal move, only a cancel signed by both players. */
    @Test
    void moveRejectsNinthMark() {
        ContractSimulator sim = simOf(freshGame());
        joinPaying(sim);
        int[] cells = {0, 1, 2, 4, 3, 5, 7, 6};
        for (int i = 0; i < cells.length; i++) {
            sim.call("move", Bigint.of(cells[i]), i % 2 == 0 ? ALICE : BOB, SIG);
        }
        assertThrows(AssertionError.class, () -> sim.call("move", Bigint.of(8), ALICE, SIG));
    }

    @Test
    void moveRejectsWrongPlayer() {
        TicTacToe g = freshGame();
        ContractSimulator sim = simOf(g);
        joinPaying(sim);
        // Turn is 1 (X = Alice), but Bob tries to move.
        assertThrows(AssertionError.class, () -> sim.call("move", Bigint.ZERO, BOB, SIG));
    }

    /**
     * N-027: a join must pay exactly the bet. An input of 10000 carried forward
     * unpaid (continuation 10000) passes F-024's {@code >= input} floor but not
     * join's rule, and neither does a continuation short or over.
     *
     * F-0097: each case funds the deploy with exactly the bet (input == bet),
     * so the F-0097 deposit assert passes and only N-027's payment rule can
     * reject. The off-chain continuation is fixed at 10000 and the honest one
     * is 2 * bet, so the nearest short / over cases are 2 sats off (bet 5001 /
     * 4999), not 1.
     */
    @Test
    void joinRejectsWrongPayment() {
        for (long input : new long[] {10000, 5001, 4999}) {
            TicTacToe g = new TicTacToe(ALICE, Bigint.of(input));
            ContractSimulator sim = simOf(g);
            Preimage pre = sim.preimageFor("join", inputOf(input), BOB, SIG);
            AssertionError e = assertThrows(AssertionError.class, () -> sim.callStateful("join", pre, BOB, SIG),
                "join with input " + input + " must be rejected");
            assertFalse(String.valueOf(e.getMessage()).startsWith("checkPreimage"),
                "rejected by join's payment rule, not by the preimage check");
            assertEquals(Bigint.ZERO, g.status);
        }
    }

    /**
     * N-188: {@code cancelBeforeJoin} reaches {@code extractOutputHash} via
     * the empty-field fallback -- {@code this.txPreimage} is always an
     * empty {@code SigHashPreimage} for a stateful contract in the
     * simulator (see {@code StatefulSmartContract}), so the call resolves
     * through {@code Preimage.extractOutputHash(Preimage)}, not the
     * SigHashPreimage byte-window overload N-099 fixed. Before N-188 that
     * method echoed the first 32 raw preimage bytes (nVersion + 28 bytes of
     * hashPrevouts) instead of hashOutputs, so a legitimate cancellation
     * whose preimage commits to the honest payout was rejected by the
     * contract's own {@code assertThat(hash256(payout).equals(...))} check.
     */
    @Test
    void cancelBeforeJoinAcceptsTheHonestPayoutHash() {
        TicTacToe g = freshGame();
        ContractSimulator sim = simOf(g);

        ByteString payout = cat(
            cat(num2bin(Bigint.of(5000).value(), Bigint.of(8).value()), ByteString.fromHex("1976a914")),
            cat(hash160(ALICE), ByteString.fromHex("88ac")));
        ByteString changePkh = ByteString.fromHex("00".repeat(20));
        Preimage template = Preimage.builder().hashOutputs(hash256(payout).toByteArray()).build();
        Preimage honest = sim.preimageFor("cancelBeforeJoin", template, SIG, changePkh, Bigint.ZERO);

        assertDoesNotThrow(() -> sim.callStateful("cancelBeforeJoin", honest, SIG, changePkh, Bigint.ZERO));
        assertEquals(Bigint.ZERO, g.status);
    }

    /**
     * Runs the contract source through the Rúnar Java frontend
     * (parse → validate → typecheck).
     *
     * <p>Without this, the simulator tests above exercise the file only as
     * ordinary Java — javac compiles it, JUnit runs it, and nothing ever
     * asks a Rúnar compiler whether it is valid Rúnar. That is how the v2
     * sibling came to use four constructs no tier accepts while still
     * showing a green build.
     */
    @Test
    void contractCompiles() {
        Path source = Path.of(
            "src", "main", "java", "runar", "examples", "tic-tac-toe",
            "TicTacToe.runar.java"
        );
        assertDoesNotThrow(() -> CompileCheck.run(source));
    }
}
