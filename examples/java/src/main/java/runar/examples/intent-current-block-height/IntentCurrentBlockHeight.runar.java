package runar.examples.intentcurrentblockheight;

import runar.lang.StatefulSmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.Bigint;

import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.currentBlockHeight;
import static runar.lang.Builtins.extractSequence;

/**
 * IntentCurrentBlockHeight -- exercises the {@code currentBlockHeight}
 * shorthand: {@code extractLocktime(this.txPreimage)} plus an asserted
 * {@code < 500000000} height-domain pin.
 *
 * <p>{@code spend} cannot confirm before block {@code deadline}. The gate has two parts:
 * nLockTime must be at least {@code deadline}, and nSequence must not be
 * 0xffffffff. Without the second part a transaction with final inputs could
 * name any future nLockTime and still confirm at once.
 *
 * <p>The reverse, {@code currentBlockHeight() <= deadline}, does not make a spend
 * expire. The value is the nLockTime the spender writes, not the chain height,
 * so a late spender writes an old one. Script cannot enforce "not after".
 */
class IntentCurrentBlockHeight extends StatefulSmartContract {

    @Readonly Bigint deadline;
    Bigint count;

    IntentCurrentBlockHeight(Bigint deadline, Bigint count) {
        super(deadline, count);
        this.deadline = deadline;
        this.count = count;
    }

    @Public
    void spend() {
        Bigint h = Bigint.of(currentBlockHeight());
        assertThat(h.ge(this.deadline));
        assertThat(Bigint.of(extractSequence(this.txPreimage)).neq(Bigint.of(4294967295L))); // 0xffffffff
        this.count = this.count.plus(Bigint.ONE);
    }
}
