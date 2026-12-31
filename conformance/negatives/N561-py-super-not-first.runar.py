# F-0776: super() is not the first statement of the constructor.
from runar import SmartContract, Bigint, public, assert_

class C(SmartContract):
    y: Bigint
    def __init__(self, y: Bigint):
        self.y = y
        super().__init__(y)
    @public
    def unlock(self, x: Bigint):
        assert_(x == self.y)
