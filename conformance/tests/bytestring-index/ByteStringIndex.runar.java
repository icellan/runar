package runar.conformance.bytestringindex;

import runar.lang.StatefulSmartContract;
import runar.lang.annotations.Public;
import runar.lang.types.Bigint;
import runar.lang.types.ByteString;
import static runar.lang.Builtins.assertThat;

/**
 * ByteStringIndex -- data[i] on a ByteString is the unsigned value of the byte
 * at index i, and fails when there is no such byte (F-1420). The Rúnar parser
 * reads the brackets; javac does not index a ByteString. See
 * ByteStringIndex.runar.ts.
 */
class ByteStringIndex extends StatefulSmartContract {

    Bigint last;

    ByteStringIndex(Bigint last) {
        super(last);
        this.last = last;
    }

    private Bigint byteAt(ByteString data, Bigint i) {
        return data[i];
    }

    @Public
    void store(ByteString data, Bigint i) {
        this.last = data[i];
    }

    @Public
    void check(ByteString data, Bigint i, Bigint first, Bigint value) {
        assertThat(data[0].eq(first));
        assertThat(this.byteAt(data, i).eq(value));
    }

    @Public
    void sumFirst(ByteString data, Bigint total) {
        Bigint sum = Bigint.ZERO;
        for (Bigint i = Bigint.ZERO; i.lt(Bigint.of(3)); i = i.plus(Bigint.ONE)) {
            sum = sum.plus(data[i]);
        }
        assertThat(sum.eq(total));
    }
}
