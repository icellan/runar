import { describe, it, expect } from 'vitest';
import { parse } from '../passes/01-parse.js';

// F-0793: a `.runar.sol` local is mutable with or without `let`. This tier
// marked `int x = 1;` as a constant, unlike the six other tiers.
// Proves: the AST flag. Does not prove: anything about the script (no pass
// reads the flag on this surface).
describe('F-0793: .runar.sol locals are mutable', () => {
  it.each(['int x = 1;', 'let int x = 1;'])('%s', (decl) => {
    const src = `pragma runar ^0.1.0;
contract C is SmartContract {
    int immutable k;
    constructor(int _k) { k = _k; }
    function unlock(int a) public { ${decl} require(a + x == k); }
}`;
    const { contract, errors } = parse(src, 'C.runar.sol');
    expect(errors).toEqual([]);
    expect(contract!.methods[0]!.body[0]).toMatchObject({ kind: 'variable_decl', mutable: true });
  });
});
