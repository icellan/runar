package runar.conformance.helperloopitershadow;

import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.types.Bigint;

import static runar.lang.Builtins.assertThat;

/**
 * HelperLoopIterShadow -- a private helper whose loop iterator is named like a
 * local of the public method that calls it (F-0165). See
 * HelperLoopIterShadow.runar.ts.
 */
class HelperLoopIterShadow extends SmartContract {

    HelperLoopIterShadow() {
        super();
    }

    private boolean sumIs(Bigint n) {
        Bigint s = Bigint.ZERO;
        for (Bigint i = Bigint.ZERO; i.lt(Bigint.ONE); i = i.plus(Bigint.ONE)) {
            s = s.plus(i);
        }
        return s.eq(n);
    }

    @Public
    void liveLocal(Bigint a, Bigint b, Bigint ex) {
        Bigint i = a;
        i = i.plus(Bigint.ONE);
        assertThat(this.sumIs(b));
        assertThat(i.eq(ex));
    }

    @Public
    void deadLocal(Bigint a, Bigint b, Bigint ex) {
        Bigint i = a;
        assertThat(i.eq(ex));
        assertThat(this.sumIs(b));
    }
}
