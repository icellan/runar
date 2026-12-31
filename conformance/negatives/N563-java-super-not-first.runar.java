// F-0776: super() is not the first statement of the constructor.
package contracts;

import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.Bigint;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;
import static runar.lang.Builtins.*;

class C extends SmartContract {
    @Readonly Bigint y;

    C(Bigint y) {
        this.y = y;
        super(y);
    }

    @Public
    void unlock(Bigint x, Sig s, PubKey p) {
        assertThat(x.eq(this.y));
    }
}
