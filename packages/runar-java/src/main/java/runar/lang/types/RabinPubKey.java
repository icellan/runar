package runar.lang.types;

import java.math.BigInteger;
import java.util.HexFormat;
import java.util.Objects;

import runar.lang.runtime.MockCrypto;

/**
 * Rabin public key — the large integer modulus ({@code N = p * q}) used
 * by the Rabin verification circuit. Baked into the locking script as a
 * readonly property of the consuming contract.
 */
public final class RabinPubKey {

    private final BigInteger value;

    public RabinPubKey(BigInteger value) {
        this.value = Objects.requireNonNull(value, "value");
    }

    public BigInteger value() {
        return value;
    }

    /** Reads little-endian bytes as an unsigned number, with or without a Script number's sign byte (F-0564). */
    public static RabinPubKey fromHex(String hex) {
        // A 00 sign byte makes any bytes a non-negative Script number.
        return new RabinPubKey(MockCrypto.decodeScriptNumber(HexFormat.of().parseHex(hex + "00")));
    }

    /** The value as a minimal little-endian Script number; {@code ""} for 0 (F-0564). */
    public String toHex() {
        if (value.signum() < 0) throw new IllegalStateException("RabinPubKey is negative");
        return HexFormat.of().formatHex(MockCrypto.encodeScriptNumber(value));
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof RabinPubKey that && this.value.equals(that.value);
    }

    @Override
    public int hashCode() {
        return value.hashCode();
    }

    @Override
    public String toString() {
        return "RabinPubKey(0x" + value.toString(16) + ")";
    }
}
