pragma runar ^0.1.0;

// F-0793 — `.runar.sol` has no `const` locals. The Rust tier alone read them,
// and compiled `x = 2` as an ordinary assignment.
contract SolConstLocal is SmartContract {
    int immutable k;

    constructor(int _k) { k = _k; }

    function unlock(int a) public {
        const x = 1;
        x = 2;
        require(a + x == k);
    }
}
