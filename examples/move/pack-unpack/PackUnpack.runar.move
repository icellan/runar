// PackUnpack: pack is the minimal script-number encoding, unpack its inverse.
// See the `.runar.ts` port for the rationale.
module PackUnpack {
    use runar::types::{ByteString, Int};
    use runar::bytes::{cat, pack, unpack};

    struct PackUnpack {
        suffix: ByteString,
    }

    public fun checkPack(contract: &PackUnpack, n: Int, expected: ByteString) {
        assert!(cat(pack(n), contract.suffix) == expected, 0);
    }

    public fun checkUnpack(contract: &PackUnpack, data: ByteString, expected: Int) {
        assert!(unpack(data) == expected, 0);
    }
}
