package runar.lang.types;

import java.math.BigInteger;
import java.util.HexFormat;
import java.util.Objects;

import runar.lang.runtime.MockCrypto;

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

    /** Reads little-endian bytes as an unsigned number, with or without a Script number's sign byte (F-0564). */
    public static RabinSig fromHex(String hex) {
        // A 00 sign byte makes any bytes a non-negative Script number.
        return new RabinSig(MockCrypto.decodeScriptNumber(HexFormat.of().parseHex(hex + "00")));
    }

    /** The value as a minimal little-endian Script number; {@code ""} for 0 (F-0564). */
    public String toHex() {
        if (value.signum() < 0) throw new IllegalStateException("RabinSig is negative");
        return HexFormat.of().formatHex(MockCrypto.encodeScriptNumber(value));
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
