pragma runar ^0.1.0;

/// @title HelperLoopIterShadow
/// @notice A private helper whose loop iterator is named like a local of the
/// public method that calls it (F-0165). See HelperLoopIterShadow.runar.ts.
contract HelperLoopIterShadow is SmartContract {
    constructor() {}

    function sumIs(bigint n) private returns (bool) {
        bigint s = 0;
        for (bigint i = 0; i < 1; i++) {
            s = s + i;
        }
        return s == n;
    }

    function liveLocal(bigint a, bigint b, bigint ex) public {
        bigint i = a;
        i = i + 1;
        require(this.sumIs(b));
        require(i == ex);
    }

    function deadLocal(bigint a, bigint b, bigint ex) public {
        bigint i = a;
        require(i == ex);
        require(this.sumIs(b));
    }
}
