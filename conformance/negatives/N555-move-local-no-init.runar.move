// F-0260: a Move local `let fee: Int;` with no initializer. Go, Python, Zig
// and Java used to default it to 0, turning `assert!(paid >= fee, 0)` into
// `paid >= 0`. Every tier must refuse.
module LocalNoInit {
    use runar::types::{Int};

    struct LocalNoInit {
        t: Int,
    }

    public fun verify(contract: &LocalNoInit, paid: Int) {
        let fee: Int;
        assert!(paid >= fee, 0);
        assert!(paid > contract.t, 0);
    }
}
