// HelperLoopIterShadow -- a private helper whose loop iterator is named like a
// local of the public function that calls it (F-0165). See
// HelperLoopIterShadow.runar.ts.
module HelperLoopIterShadow {
    use runar::types::{Int};

    struct HelperLoopIterShadow {
    }

    fun sum_is(n: Int): bool {
        let s: bigint = 0;
        let i: bigint = 0;
        while (i < 1) {
            s = s + i;
            i = i + 1;
        };
        s == n
    }

    public fun live_local(contract: &HelperLoopIterShadow, a: Int, b: Int, ex: Int) {
        let mut i: bigint = a;
        i = i + 1;
        assert!(sum_is(b), 0);
        assert!(i == ex, 0);
    }

    public fun dead_local(contract: &HelperLoopIterShadow, a: Int, b: Int, ex: Int) {
        let i: bigint = a;
        assert!(i == ex, 0);
        assert!(sum_is(b), 0);
    }
}
