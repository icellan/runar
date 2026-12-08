# F-0260: a bare annotation `fee: Bigint` in a method body binds nothing in
# Python. All seven tiers (the TS reference included) used to compile it as
# `fee = 0`, turning `assert_(paid >= fee)` into `paid >= 0`. Every tier
# must refuse ("Variable 'fee' must have an initializer").
from runar import SmartContract, Bigint, public, assert_


class LocalNoInit(SmartContract):
    t: Bigint

    def __init__(self, t: Bigint):
        super().__init__(t)
        self.t = t

    @public
    def verify(self, paid: Bigint):
        fee: Bigint
        assert_(paid >= fee)
        assert_(paid > self.t)
