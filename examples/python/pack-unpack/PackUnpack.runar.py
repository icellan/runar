"""PackUnpack: pack is the minimal script-number encoding, unpack its inverse.
See the `.runar.ts` port for the rationale.
"""

from runar import SmartContract, ByteString, Bigint, public, assert_, cat, pack, unpack


class PackUnpack(SmartContract):
    suffix: ByteString

    def __init__(self, suffix: ByteString):
        super().__init__(suffix)
        self.suffix = suffix

    @public
    def check_pack(self, n: Bigint, expected: ByteString):
        assert_(cat(pack(n), self.suffix) == expected)

    @public
    def check_unpack(self, data: ByteString, expected: Bigint):
        assert_(unpack(data) == expected)
