from runar import (
    StatefulSmartContract, ByteString, Bigint, public, assert_,
)


class ByteStringIndex(StatefulSmartContract):
    """data[i] on a ByteString is the unsigned value of the byte at index i,
    and fails when there is no such byte (F-1420). See
    ByteStringIndex.runar.ts."""

    last: Bigint

    def __init__(self, last: Bigint):
        super().__init__(last)
        self.last = last

    def _byte_at(self, data: ByteString, i: Bigint) -> Bigint:
        return data[i]

    @public
    def store(self, data: ByteString, i: Bigint):
        self.last = data[i]

    @public
    def check(self, data: ByteString, i: Bigint, first: Bigint, value: Bigint):
        assert_(data[0] == first)
        assert_(self._byte_at(data, i) == value)

    @public
    def sum_first(self, data: ByteString, total: Bigint):
        sum: Bigint = 0
        for i in range(3):
            sum = sum + data[i]
        assert_(sum == total)
