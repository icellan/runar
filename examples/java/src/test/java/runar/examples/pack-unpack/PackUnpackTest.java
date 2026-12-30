package runar.examples.packunpack;

import static org.junit.jupiter.api.Assertions.assertThrows;

import java.math.BigInteger;
import org.junit.jupiter.api.Test;
import runar.lang.runtime.ContractSimulator;
import runar.lang.types.ByteString;

class PackUnpackTest {

    private final ContractSimulator sim =
        ContractSimulator.stateless(new PackUnpack(ByteString.fromHex("aa")));

    @Test
    void packsToTheMinimalEncodingAndUnpacksAnyWidth() {
        sim.call("checkPack", BigInteger.valueOf(5), ByteString.fromHex("05aa"));
        sim.call("checkPack", BigInteger.ZERO, ByteString.fromHex("aa"));
        sim.call("checkPack", BigInteger.valueOf(-128), ByteString.fromHex("8080aa"));
        sim.call("checkUnpack", ByteString.fromHex("0500"), BigInteger.valueOf(5));
    }

    @Test
    void rejectsThePaddedEncoding() {
        assertThrows(AssertionError.class,
            () -> sim.call("checkPack", BigInteger.valueOf(5), ByteString.fromHex("0500aa")));
    }
}
