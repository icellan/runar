use runar::prelude::*;

/// PackUnpack: pack is the minimal script-number encoding, unpack its inverse.
/// See the `.runar.ts` port for the rationale.
#[runar::contract]
pub struct PackUnpack {
    #[readonly]
    pub suffix: ByteString,
}

impl PackUnpack {
    pub fn check_pack(&self, n: Bigint, expected: ByteString) {
        assert!(cat(pack(n), &self.suffix) == expected);
    }

    pub fn check_unpack(&self, data: ByteString, expected: Bigint) {
        assert!(unpack(&data) == expected);
    }
}
