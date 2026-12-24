from runar import SmartContract, Bigint, public, assert_


class HelperLoopIterShadow(SmartContract):
    """A private helper whose loop iterator is named like a local of the
    public method that calls it (F-0165). See HelperLoopIterShadow.runar.ts."""

    def __init__(self):
        super().__init__()

    def _sum_is(self, n: Bigint) -> bool:
        s: Bigint = 0
        for i in range(1):
            s = s + i
        return s == n

    @public
    def live_local(self, a: Bigint, b: Bigint, ex: Bigint):
        i: Bigint = a
        i = i + 1
        assert_(self._sum_is(b))
        assert_(i == ex)

    @public
    def dead_local(self, a: Bigint, b: Bigint, ex: Bigint):
        i: Bigint = a
        assert_(i == ex)
        assert_(self._sum_is(b))
