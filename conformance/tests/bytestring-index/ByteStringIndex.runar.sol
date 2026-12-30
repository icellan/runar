pragma runar ^0.1.0;

/// @title ByteStringIndex
/// @notice data[i] on a ByteString is the unsigned value of the byte at index
/// i, and fails when there is no such byte (F-1420). See ByteStringIndex.runar.ts.
contract ByteStringIndex is StatefulSmartContract {
    bigint last;

    constructor(bigint _last) {
        last = _last;
    }

    function byteAt(ByteString data, bigint i) private returns (bigint) {
        return data[i];
    }

    function store(ByteString data, bigint i) public {
        this.last = data[i];
    }

    function check(ByteString data, bigint i, bigint first, bigint value) public {
        require(data[0] == first);
        require(this.byteAt(data, i) == value);
    }

    function sumFirst(ByteString data, bigint total) public {
        bigint sum = 0;
        for (bigint i = 0; i < 3; i++) {
            sum = sum + data[i];
        }
        require(sum == total);
    }
}
