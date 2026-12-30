package runar.lang.types;

import java.math.BigInteger;
import java.util.Objects;

/**
 * Rabin signature — a large unsigned integer modulo the signer's Rabin
 * public key. Verification (see {@code verifyRabinSig} in
 * {@link runar.lang.Builtins}) is cheap in Bitcoin Script because it
 * reduces to modular multiplication + comparison, making Rabin a natural
 * fit for on-chain oracle feeds.
 */
public final class RabinSig {

    private final BigInteger value;

    public RabinSig(BigInteger value) {
        this.value = Objects.requireNonNull(value, "value");
    }

    public BigInteger value() {
        return value;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof RabinSig that && this.value.equals(that.value);
    }

    @Override
    public int hashCode() {
        return value.hashCode();
    }

    @Override
    public String toString() {
        return "RabinSig(0x" + value.toString(16) + ")";
    }
}
