package runar.examples.packunpack;

import java.math.BigInteger;
import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.ByteString;

import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.cat;
import static runar.lang.Builtins.pack;
import static runar.lang.Builtins.unpack;

/**
 * PackUnpack: pack is the minimal script-number encoding, unpack its inverse.
 * See the {@code .runar.ts} port for the rationale.
 */
class PackUnpack extends SmartContract {

    @Readonly ByteString suffix;

    PackUnpack(ByteString suffix) {
        super(suffix);
        this.suffix = suffix;
    }

    @Public
    void checkPack(BigInteger n, ByteString expected) {
        assertThat(cat(pack(n), this.suffix).equals(expected));
    }

    @Public
    void checkUnpack(ByteString data, BigInteger expected) {
        assertThat(unpack(data).equals(expected));
    }
}
