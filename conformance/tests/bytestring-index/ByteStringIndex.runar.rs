use runar::prelude::*;

/// ByteStringIndex -- data[i] on a ByteString is the unsigned value of the byte
/// at index i, and fails when there is no such byte (F-1420). See
/// ByteStringIndex.runar.ts.
#[runar::contract]
pub struct ByteStringIndex {
    pub last: Bigint,
}

impl ByteStringIndex {
    fn byte_at(&self, data: ByteString, i: Bigint) -> Bigint {
        data[i]
    }

    pub fn store(&mut self, data: ByteString, i: Bigint) {
        self.last = data[i];
    }

    pub fn check(&mut self, data: ByteString, i: Bigint, first: Bigint, value: Bigint) {
        assert!(data[0] == first);
        assert!(self.byte_at(data, i) == value);
    }

    pub fn sum_first(&mut self, data: ByteString, total: Bigint) {
        let mut sum: Bigint = 0;
        for i in 0..3 {
            sum = sum + data[i];
        }
        assert!(sum == total);
    }
}
