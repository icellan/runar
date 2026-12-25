package runar.integration.helpers;

import java.util.List;
import java.util.Optional;
import java.util.function.Function;

import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.function.ThrowingConsumer;

import runar.integration.helpers.RpcProvider.BroadcastKind;
import runar.integration.helpers.RpcProvider.BroadcastOutcome;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * Negative tests must prove the NODE rejected the spend.
 *
 * <p>{@code assertThrows(RuntimeException.class, ...)} plus a moved
 * {@link RpcProvider#broadcastAttempts()} counter used to be the pattern, and
 * since GK-BUG-004 it is vacuous: an ACCEPTED transaction whose confirming mine
 * fails also throws after an attempt. {@link #assertNodeRejected} instead reads
 * what each broadcast of the call came to ({@link RpcProvider#broadcastLog()}).
 */
public final class NodeRejection {

    /**
     * The reason SV Node gives for a spend whose unlocking script fails (a false
     * assert, a failed checkSig, a script error such as OP_SPLIT out of range).
     */
    public static final String SCRIPT_VERIFY_FAILED = "mandatory-script-verify-flag-failed";

    private NodeRejection() {}

    /**
     * Runs {@code call} and asserts the node refused it with {@code reason}.
     * Returns the call's exception.
     */
    public static RuntimeException assertNodeRejected(RpcProvider provider, Executable call, String reason) {
        int before = provider.broadcastLog().size();
        RuntimeException e = assertThrows(RuntimeException.class, call,
            "the spend was ACCEPTED, so nothing was rejected");
        List<BroadcastOutcome> log = provider.broadcastLog();
        check(log.subList(before, log.size()), reason).ifPresent(why ->
            fail("not a node rejection: " + why + "; call error: " + e));
        return e;
    }

    /**
     * Pairs a negative with an accepted control that differs in ONE input
     * (F-0259). {@code spend} builds and broadcasts the spend from the one input
     * under test: the node must refuse {@code bad} and must then accept
     * {@code good}.
     *
     * <p>The node reports every failing guard with the same text, so
     * {@link #assertNodeRejected} alone passes when the spend is refused for a
     * reason the test never meant (a malformed unlock, a second guard). The
     * accepted control rules out everything the two spends share. It cannot rule
     * out two guards that read the SAME input, so choose a {@code bad} value that
     * violates only the guard named by the test.
     */
    public static <V> void assertOnlyChangeRejected(RpcProvider provider, V bad, V good, ThrowingConsumer<V> spend) {
        assertOnlyChangeRejected(provider, bad, good, Function.identity(), spend);
    }

    /**
     * As above, for an input fixed at deploy time: {@code deploy} runs before the
     * node is asked to refuse anything, and {@code spend} receives its result.
     */
    public static <V, D> void assertOnlyChangeRejected(
        RpcProvider provider, V bad, V good, Function<V, D> deploy, ThrowingConsumer<D> spend
    ) {
        D refused = deploy.apply(bad);
        assertNodeRejected(provider, () -> spend.accept(refused), SCRIPT_VERIFY_FAILED);

        D accepted = deploy.apply(good);
        int before = provider.broadcastLog().size();
        assertDoesNotThrow(() -> spend.accept(accepted),
            "the control must be accepted, or the rejection proves nothing");
        List<BroadcastOutcome> log = provider.broadcastLog();
        if (log.size() == before || log.get(log.size() - 1).kind() != BroadcastKind.ACCEPTED) {
            fail("the control never had a spend accepted by the node: " + log.subList(before, log.size()));
        }
    }

    /**
     * The pure check behind {@link #assertNodeRejected}. {@code added} is what
     * the call under test broadcast. Empty when, and only when:
     * <ol>
     *   <li>the call broadcast at least once (an exception with no broadcast is
     *       an SDK-side refusal, not consensus),</li>
     *   <li>the node accepted none of those broadcasts — including an accepted
     *       tx whose confirming mine then failed,</li>
     *   <li>the last one was refused by the node at sendrawtransaction with a
     *       message containing {@code reason}.</li>
     * </ol>
     */
    public static Optional<String> check(List<BroadcastOutcome> added, String reason) {
        if (added.isEmpty()) {
            return Optional.of("the call never handed a transaction to the node (SDK-side failure)");
        }
        for (BroadcastOutcome o : added) {
            if (o.kind() == BroadcastKind.ACCEPTED || o.kind() == BroadcastKind.ACCEPTED_MINE_FAILED) {
                return Optional.of("the node ACCEPTED a transaction from this call: " + o);
            }
        }
        BroadcastOutcome last = added.get(added.size() - 1);
        if (last.kind() != BroadcastKind.NODE_REJECTED) {
            return Optional.of("the node never ruled on the spend: " + last);
        }
        if (!last.detail().contains(reason)) {
            return Optional.of("the node rejected the spend for the wrong reason: expected '" + reason
                + "', got '" + last.detail() + "'");
        }
        return Optional.empty();
    }
}
