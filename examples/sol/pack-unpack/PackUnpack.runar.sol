pragma runar ^0.1.0;

/// PackUnpack: pack is the minimal script-number encoding, unpack its inverse.
/// See the `.runar.ts` port for the rationale.
contract PackUnpack is SmartContract {
    ByteString immutable suffix;

    constructor(ByteString _suffix) {
        suffix = _suffix;
    }

    function checkPack(int n, ByteString expected) public {
        require(cat(pack(n), this.suffix) == expected);
    }

    function checkUnpack(ByteString data, int expected) public {
        require(unpack(data) == expected);
    }
}
