// NEGATIVE FIXTURE (F-0717): `a.eq(this.k);` is a statement, not an assertion.
//
// Java allows it as a method call. It lowers to a comparison whose result is
// dropped, so the check is lost.
package contract;

import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.Bigint;

import static runar.lang.Builtins.assertThat;

class JavaUnusedCondition extends SmartContract {
    @Readonly Bigint k;

    JavaUnusedCondition(Bigint k) {
        super(k);
        this.k = k;
    }

    @Public
    void unlock(Bigint a) {
        a.eq(this.k);
        assertThat(a.gt(Bigint.of(0)));
    }
}
