// ByteStringIndex -- data[i] on a ByteString is the unsigned value of the byte
// at index i, and fails when there is no such byte (F-1420). See
// ByteStringIndex.runar.ts.
module ByteStringIndex {
    resource struct ByteStringIndex {
        last: &mut bigint,
    }

    fun byte_at(data: ByteString, i: bigint): bigint {
        data[i]
    }

    public fun store(contract: &mut ByteStringIndex, data: ByteString, i: bigint) {
        contract.last = data[i];
    }

    public fun check(contract: &mut ByteStringIndex, data: ByteString, i: bigint, first: bigint, value: bigint) {
        assert!(data[0] == first, 0);
        assert!(byte_at(data, i) == value, 0);
    }

    public fun sum_first(contract: &mut ByteStringIndex, data: ByteString, total: bigint) {
        let sum: bigint = 0;
        let i: bigint = 0;
        while (i < 3) {
            sum = sum + data[i];
            i = i + 1;
        };
        assert!(sum == total, 0);
    }
}
