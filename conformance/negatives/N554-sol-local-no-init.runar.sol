// F-0260: a Solidity local `int fee;` with no initializer. Every tier but TS
// used to default it to 0, turning `require(paid >= fee)` into `paid >= 0`.
// Every tier must refuse.
pragma runar ^0.1.0;

contract LocalNoInit is SmartContract {
    int immutable t;

    constructor(int _t) {
        t = _t;
    }

    function verify(int paid) public {
        int fee;
        require(paid >= fee);
        require(paid > t);
    }
}
