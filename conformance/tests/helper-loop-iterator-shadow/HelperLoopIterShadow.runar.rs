use runar::prelude::*;

/// HelperLoopIterShadow -- a private helper whose loop iterator is named like
/// a local of the public method that calls it (F-0165). See
/// HelperLoopIterShadow.runar.ts.
#[runar::contract]
pub struct HelperLoopIterShadow {}

impl HelperLoopIterShadow {
    fn sum_is(&self, n: Bigint) -> bool {
        let mut s: Bigint = 0;
        for i in 0..1 {
            s = s + i;
        }
        s == n
    }

    pub fn live_local(&self, a: Bigint, b: Bigint, ex: Bigint) {
        let mut i: Bigint = a;
        i = i + 1;
        assert!(self.sum_is(b));
        assert!(i == ex);
    }

    pub fn dead_local(&self, a: Bigint, b: Bigint, ex: Bigint) {
        let i: Bigint = a;
        assert!(i == ex);
        assert!(self.sum_is(b));
    }
}
