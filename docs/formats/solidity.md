# Solidity-like Contract Format

**Status:** Experimental
**File extension:** `.runar.sol`
**Supported compilers:** TypeScript, Go, Rust, Python, Zig, Ruby, Java (all seven)

---

## Overview

The Solidity-like format provides a familiar syntax for developers coming from Ethereum. It uses Solidity's structural conventions -- `pragma`, `contract ... is ...`, `function`, `require` -- while compiling to Bitcoin SV Script through the standard Rúnar pipeline.

This is **not** Solidity. It borrows syntax but has different semantics, a different type system, and targets a fundamentally different execution model (UTXO-based Script vs. account-based EVM). The goal is to reduce the learning curve, not to provide Solidity compatibility.

---

## Syntax

### File Structure

```solidity
pragma runar ^0.1.0;

contract P2PKH is SmartContract {
    Addr immutable pubKeyHash;

    function unlock(Sig sig, PubKey pubKey) public {
        require(hash160(pubKey) == pubKeyHash);
        require(checkSig(sig, pubKey));
    }
}
```

### Pragma

```solidity
pragma runar ^0.1.0;
```

The `pragma` directive specifies the Rúnar language version. It follows Solidity conventions but uses `runar` instead of `solidity`. The version constraint is advisory -- the compiler checks compatibility but the pragma is not included in the output.

### Contract Declaration

```solidity
contract Name is SmartContract { ... }
contract Name is StatefulSmartContract { ... }
```

The `is` keyword replaces TypeScript's `extends`. The base class must be `SmartContract` or `StatefulSmartContract`.

A file holds exactly one `contract`. Only one `pragma` line may stand before it; an `import` is refused, because the compilers do not read the file it names. Source after its closing `}` is refused, including a second contract and a function that a stray `}` left outside.

### Properties

```solidity
Type immutable name;    // readonly property
Type name;              // mutable property (stateful)
```

The `immutable` keyword replaces TypeScript's `readonly`. Properties without `immutable` are mutable state fields.

Types are written before the name (Solidity style), not after with a colon (TypeScript style).

### Property Initializers

Properties can have default values using `= value` syntax:

```solidity
contract GameBoard is StatefulSmartContract {
    int256 count = 0;                    // mutable with default
    bool immutable active = true;        // readonly with default
    PubKey immutable owner;              // no default — required in constructor
}
```

Properties with initializers are excluded from the auto-generated constructor. Only properties without defaults need to be passed as constructor arguments. Initializers must be literal values (`0`, `true`, `false`, hex byte strings).

### Fixed-Size Arrays

The Solidity-native `T[N]` suffix declares a fixed-size array. Suffixes nest left-to-right in outer-to-inner declaration order — `T[A][B]` reads as "outer `B` of inner `A` of `T`" and lowers to the Rúnar AST shape `FixedArray<FixedArray<T, A>, B>`:

```solidity
contract Grid2x2 is StatefulSmartContract {
    bigint[2][2] grid = [[0, 0], [0, 0]];

    function set00(bigint v) public {
        this.grid[0][0] = v;
    }
}
```

Both property declarations and function parameters accept the `T[N]…[M]` suffix. Lengths must be non-negative integer literals.

### Methods

```solidity
function name(Type param1, Type param2) public {
    // body
}

function helper(Type param) private returns (Type) {
    // body
}
```

- `public` methods are spending entry points (maps to `visibility: 'public'`).
- `private` methods are inlined helpers (maps to `visibility: 'private'`).
- A function has at most one visibility keyword. A second one, as in `public private`, is an error.
- `returns (Type)` is used for private methods that return a value. Public methods implicitly return void.

### require() and assert()

```solidity
require(condition);
```

`require(expr)` maps directly to `assert(expr)`. Both are accepted; `require` is idiomatic Solidity, `assert` is idiomatic Rúnar. They compile to the same `OP_VERIFY`. `require` takes one argument: Solidity's error message, or any other second argument, is an error.

### for loops

```solidity
for (int i = 0; i < 5; i++) {
    total = total + x;
}
```

Declare the loop variable with its type, without `let`. The update clause must be `i++`, `++i`, `i--` or `--i`. Any other step, for example `i += 1` or `i += 2`, is an error.

### Operators

| Solidity syntax | Rúnar equivalent | Notes |
|----------------|-----------------|-------|
| `==` | `===` | Equality (no type coercion in either language) |
| `!=` | `!==` | Inequality |
| `+`, `-`, `*`, `/`, `%` | Same | Arithmetic |
| `<`, `<=`, `>`, `>=` | Same | Comparison |
| `&&`, `\|\|`, `!` | Same | Logical |
| `condition ? a : b` | Same | Ternary |

The parser automatically converts `==` to `===` and `!=` to `!==` in the AST.

Bitwise `&`, `^` and `|` bind looser than comparisons (the C order), unlike Solidity. `x & mask == 0` groups as
`x & (mask == 0)` and fails to type-check. Write `(x & mask) == 0`.

### Property Access

```solidity
pubKeyHash          // access property directly (no this. prefix needed)
this.pubKeyHash     // also valid (explicit)
```

Unlike TypeScript Rúnar where `this.` is required, the Solidity format allows bare property names. The parser resolves them to `PropertyAccessExpr` nodes.

### State Mutation

```solidity
this.count++;
this.count--;
this.count = newValue;
this.highestBidder = bidder;
```

In stateful contracts, mutable properties can be assigned directly. The compiler auto-injects `checkPreimage` and state continuation.

### addOutput

```solidity
this.addOutput(satoshis, owner, balance, 0);
```

The `addOutput` call uses the same positional convention as TypeScript: the first argument is satoshis, followed by values matching mutable properties in declaration order.

---

## Examples

### P2PKH

```solidity
pragma runar ^0.1.0;

contract P2PKH is SmartContract {
    Addr immutable pubKeyHash;

    function unlock(Sig sig, PubKey pubKey) public {
        require(hash160(pubKey) == pubKeyHash);
        require(checkSig(sig, pubKey));
    }
}
```

### Counter

```solidity
pragma runar ^0.1.0;

contract Counter is StatefulSmartContract {
    bigint count;

    constructor(bigint _count) {
        count = _count;
    }

    function increment() public {
        this.count++;
    }

    function decrement() public {
        require(this.count > 0);
        this.count--;
    }
}
```

Note: `int256` is an alias for `bigint` in the Solidity format. Both are accepted; the parser normalizes `int256` to `bigint`. Plain integer literals (without the `n` suffix) are accepted.

### Escrow

```solidity
pragma runar ^0.1.0;

contract Escrow is SmartContract {
    PubKey immutable buyer;
    PubKey immutable seller;
    PubKey immutable arbiter;

    constructor(PubKey _buyer, PubKey _seller, PubKey _arbiter) {
        buyer = _buyer;
        seller = _seller;
        arbiter = _arbiter;
    }

    function release(Sig sellerSig, Sig arbiterSig) public {
        require(checkSig(sellerSig, this.seller));
        require(checkSig(arbiterSig, this.arbiter));
    }

    function refund(Sig buyerSig, Sig arbiterSig) public {
        require(checkSig(buyerSig, this.buyer));
        require(checkSig(arbiterSig, this.arbiter));
    }
}
```

This is a dual-sig escrow: both spending paths require two signatures. With three distinct, independently controlled keys the arbiter must co-sign every spend, so neither the buyer nor the seller can act unilaterally. The contract does not check that the keys differ (the constructor stores them as given), and it does not enforce who is paid: the signers build and verify the payout transaction.

### Auction

```solidity
pragma runar ^0.1.0;

contract Auction is StatefulSmartContract {
    PubKey immutable auctioneer;
    PubKey highestBidder;
    bigint highestBid;
    bigint immutable deadline;

    constructor(PubKey _auctioneer, PubKey _highestBidder, bigint _highestBid, bigint _deadline) {
        auctioneer = _auctioneer;
        highestBidder = _highestBidder;
        highestBid = _highestBid;
        deadline = _deadline;
    }

    function bid(Sig sig, PubKey bidder, bigint bidAmount) public {
        require(checkSig(sig, bidder));
        require(bidAmount > this.highestBid);
        // The bid must be paid into the pot (continuation = prior pot + bid).
        require(continuationAmount() >= extractAmount(this.txPreimage) + bidAmount);
        // No deadline check: nLockTime is a not-before only, so "bid before T" cannot be enforced.

        this.highestBidder = bidder;
        this.highestBid = bidAmount;
    }

    function close(Sig sig) public {
        require(checkSig(sig, this.auctioneer));
        require(extractLocktime(this.txPreimage) >= this.deadline);
        require(extractLocktime(this.txPreimage) < 500000000);
        // Without a non-final sequence consensus ignores nLockTime.
        require(extractSequence(this.txPreimage) != 4294967295);
    }
}
```

### OraclePriceFeed

```solidity
pragma runar ^0.1.0;

contract OraclePriceFeed is SmartContract {
    RabinPubKey immutable oraclePubKey;
    PubKey immutable receiver;

    constructor(RabinPubKey _oraclePubKey, PubKey _receiver) {
        oraclePubKey = _oraclePubKey;
        receiver = _receiver;
    }

    function settle(bigint price, RabinSig rabinSig, ByteString padding, Sig sig) public {
        let ByteString msg = num2bin(price, 8);
        require(verifyRabinSig(msg, rabinSig, padding, this.oraclePubKey));
        require(price > 50000);
        require(checkSig(sig, this.receiver));
    }
}
```

### CovenantVault

```solidity
pragma runar ^0.1.0;

contract CovenantVault is SmartContract {
    PubKey immutable owner;
    Addr immutable recipient;
    bigint immutable minAmount;

    constructor(PubKey _owner, Addr _recipient, bigint _minAmount) {
        owner = _owner;
        recipient = _recipient;
        minAmount = _minAmount;
    }

    function spend(Sig sig, SigHashPreimage txPreimage) public {
        require(checkSig(sig, this.owner));
        require(checkPreimage(txPreimage));

        // Construct expected P2PKH output and verify against hashOutputs
        ByteString p2pkhScript = cat(cat(0x1976a914, this.recipient), 0x88ac);
        ByteString expectedOutput = cat(num2bin(this.minAmount, 8), p2pkhScript);
        require(hash256(expectedOutput) == extractOutputHash(txPreimage));
    }
}
```

This contract demonstrates the covenant pattern: the locking script constrains not just *who* can spend the funds, but *how* they may be spent. It constructs the expected P2PKH output on-chain and verifies its hash against the transaction's `hashOutputs` field, enforcing both the destination and the exact amount (`minAmount` satoshis, no more and no less) at the consensus level.

### FungibleToken

```solidity
pragma runar ^0.1.0;

contract FungibleToken is StatefulSmartContract {
    PubKey owner;
    bigint balance;
    bigint mergeBalance;
    ByteString immutable embedAlways tokenId;

    constructor(PubKey _owner, bigint _balance, bigint _mergeBalance, ByteString _tokenId) {
        owner = _owner;
        balance = _balance;
        mergeBalance = _mergeBalance;
        tokenId = _tokenId;
    }

    function transfer(Sig sig, PubKey to, bigint amount, bigint outputSatoshis) public {
        require(checkSig(sig, this.owner));
        require(outputSatoshis >= 1);
        bigint totalBalance = this.balance + this.mergeBalance;
        require(amount > 0);
        require(amount <= totalBalance);

        this.addOutput(outputSatoshis, to, amount, 0);
        if (amount < totalBalance) {
            this.addOutput(outputSatoshis, this.owner, totalBalance - amount, 0);
        }
    }

    function send(Sig sig, PubKey to, bigint outputSatoshis) public {
        require(checkSig(sig, this.owner));
        require(outputSatoshis >= 1);

        this.addOutput(outputSatoshis, to, this.balance + this.mergeBalance, 0);
    }
}
```

`merge` is left out of this snippet: it must authenticate the other input's balance against its parent transaction, and a balance passed as a plain argument can be any number. The [`token-ft` example](../../examples/sol/token-ft/FungibleTokenExample.runar.sol) does this through the companion's parent transaction. Supply is not fixed either: the constructor is permissionless and nothing binds a UTXO to a genesis transaction. The `embedAlways` modifier keeps the unread `tokenId` in the locking script.

### SimpleNFT

```solidity
pragma runar ^0.1.0;

contract SimpleNFT is StatefulSmartContract {
    PubKey owner;
    ByteString immutable embedAlways tokenId;
    ByteString immutable embedAlways metadata;

    constructor(PubKey _owner, ByteString _tokenId, ByteString _metadata) {
        owner = _owner;
        tokenId = _tokenId;
        metadata = _metadata;
    }

    function transfer(Sig sig, PubKey newOwner, bigint outputSatoshis) public {
        require(checkSig(sig, this.owner));
        require(outputSatoshis >= 1);
        this.addOutput(outputSatoshis, newOwner);
    }

    function burn(Sig sig) public {
        require(checkSig(sig, this.owner));
    }
}
```

---

## Differences from Real Solidity

| Feature | Real Solidity | Rúnar Solidity-like |
|---------|--------------|-------------------|
| Execution model | Account-based EVM | UTXO-based Bitcoin Script |
| Integer types | `uint256`, `int256`, etc. | `int256` and `uint256` are aliases for the signed, unbounded `bigint`; the sign and the width are not checked |
| `msg.sender` | Implicit caller | Not available; use `checkSig` for authorization |
| `payable` | Modifier for receiving ETH | Not applicable; satoshis are UTXO-based |
| Events | `emit Event(...)` | Not supported |
| Mappings | `mapping(K => V)` | Not supported; use properties |
| Inheritance | Multiple inheritance | Single base class only (`SmartContract` or `StatefulSmartContract`) |
| Libraries | `library` keyword | Not supported |
| Modifiers | `modifier onlyOwner` | Not supported; use `require` in method body |
| Constructor | `constructor(...) payable` | Auto-generated from properties |
| `revert` | `revert("message")` | Use `require(false)` or `assert(false)` |
| Storage | Persistent account storage | State is in the UTXO; mutable properties propagated via OP_PUSH_TX |
| Gas | Execution metered by gas | No gas; script size limits apply |
| Loops | Unbounded `for`/`while` | Bounded `for` only; unrolled at compile time |

---

## Compiler Directives

Both directives are modifiers, in any order with the ones they sit beside:

```solidity
contract Directives is SmartContract {
    Addr immutable pubKeyHash;
    ByteString immutable embedAlways deployTag;   // @embedAlways

    function spendSingle(Sig sig, PubKey pubKey) public sighash(SINGLE | FORKID) {   // @sighash
        ...
    }
}
```

- `embedAlways` is a property modifier, written before the name next to
  `immutable`. A property NAMED `embedAlways` still works: the word is the name
  when `;` or `=` follows it.
- `sighash(FLAGS)` is a function modifier next to `public`. Inside the
  parentheses only flag names and `|` may appear.

The flag list is the same as the `.runar.ts` `@sighash` directive: `|`-separated
names from `ALL`, `NONE`, `SINGLE`, `FORKID`, `ANYONECANPAY`, exactly one base
type (`ALL`/`NONE`/`SINGLE`), and `FORKID` is mandatory. Every tier refuses — it
never ignores — a sighash spelling on a non-public method, two on one method, a
malformed argument, a bad flag set, and either directive on the wrong kind of
member. A `@sighash` / `@embedAlways` COMMENT is rejected on this surface
(the parser does not read comments), with an error naming the spelling above.
See [Compiler Directives](../language-reference.md#compiler-directives) for what
the two directives do, and `examples/sol/compiler-directives/` for a worked
port of both (N-093).

## Type Mapping

| Solidity-like type | Rúnar type |
|-------------------|-----------|
| `int` | `bigint` |
| `uint` | `bigint` |
| `int256` | `bigint` |
| `uint256` | `bigint` |
| `bool` | `boolean` |
| `bytes` | `ByteString` |
| `PubKey` | `PubKey` |
| `Sig` | `Sig` |
| `Sha256` | `Sha256` |
| `Ripemd160` | `Ripemd160` |
| `Addr` / `address` | `Addr` |
| `SigHashPreimage` | `SigHashPreimage` |
| `RabinSig` | `RabinSig` |
| `RabinPubKey` | `RabinPubKey` |
| `Point` | `Point` |

Every integer type is the unbounded signed `bigint`: `uint` and `uint256` are accepted as the usual Solidity names, but
neither the sign nor the width is checked. A spender can pass a negative or an oversized value
for a `uint` parameter, so assert the range you rely on, for example `require(a >= 0);`.

Both Solidity-style names (`int256`, `bool`, `bytes`, `address`) and Rúnar-native names (`bigint`, `boolean`, `ByteString`, `Addr`) are accepted. The parser normalizes to Rúnar types.

### `Sha256Digest` is not a type name on this surface

`Sha256Digest` is a TypeScript-ecosystem spelling: `packages/runar-lang/src/types.ts`
declares `export type Sha256Digest = Sha256`, and every surface that borrows a real
language's type vocabulary — `.runar.ts`, `.runar.go`, `.runar.rs`, `.runar.py`,
`.runar.zig`, `.runar.rb`, `.runar.java` — normalizes the alias in its own frontend.
The Solidity-like and Move-style surfaces deliberately do not. They imitate languages
that never had the name, so their vocabulary carries only the canonical `Sha256`.

Seven surfaces resolve it, two do not, and that split is a decision rather than an
artifact of which parser file the alias table happens to live in. Widening the
Solidity-like vocabulary would be a language change; it is not one the two imitation
surfaces need.

Write `Sha256`. All seven compilers must reject the alias here —
`conformance/negatives/N24-sha256digest-alias-sol.runar.sol` is the gate, and
`conformance/subtype-parity/Sha256DigestAlias.runar.ts` is the matching positive
control for the surfaces that do resolve it.

---

## Built-in Functions

All Rúnar built-in functions are available using their standard names. The Solidity-like format does not rename builtins — use the same names as in TypeScript Rúnar (e.g. `sha256`, `checkSig`, `assert`/`require`).

### EC Point Operations

Elliptic curve operations on secp256k1 points are available:

| Function | Signature | Description |
|----------|-----------|-------------|
| `ecAdd` | `(a: Point, b: Point) => Point` | Point addition |
| `ecMul` | `(p: Point, k: bigint) => Point` | Scalar multiplication |
| `ecMulGen` | `(k: bigint) => Point` | Generator multiplication |
| `ecNegate` | `(p: Point) => Point` | Point negation |
| `ecOnCurve` | `(p: Point) => bool` | Curve membership check |
| `ecModReduce` | `(value: bigint, mod: bigint) => bigint` | Modular reduction |
| `ecEncodeCompressed` | `(p: Point) => ByteString` | Compress to 33-byte pubkey |
| `ecMakePoint` | `(x: bigint, y: bigint) => Point` | Construct point from coordinates |
| `ecPointX` | `(p: Point) => bigint` | Extract x-coordinate |
| `ecPointY` | `(p: Point) => bigint` | Extract y-coordinate |

### EC Constants

| Constant | Description |
|----------|-------------|
| `EC_P` | secp256k1 field prime |
| `EC_N` | secp256k1 group order |
| `EC_G` | Generator point |

### Post-Quantum Signature Verification (Experimental)

| Function | Signature | Description |
|----------|-----------|-------------|
| `verifyWOTS` | `(msg: ByteString, sig: ByteString, pubkey: ByteString) => bool` | WOTS+ verification (w=16, SHA-256). One-time use per keypair. |
| `verifySLHDSA_SHA2_128s` | `(msg: ByteString, sig: ByteString, pubkey: ByteString) => bool` | SLH-DSA-SHA2-128s (FIPS 205). Stateless, multi-use. |
| `verifySLHDSA_SHA2_128f` | `(msg: ByteString, sig: ByteString, pubkey: ByteString) => bool` | SLH-DSA-SHA2-128f. Fast variant. |
| `verifySLHDSA_SHA2_192s` | `(msg: ByteString, sig: ByteString, pubkey: ByteString) => bool` | SHA-256-only variant with SLH-DSA-SHA2-192s shapes; not FIPS 205 (see note). |
| `verifySLHDSA_SHA2_192f` | `(msg: ByteString, sig: ByteString, pubkey: ByteString) => bool` | SHA-256-only variant with SLH-DSA-SHA2-192f shapes (fast); not FIPS 205 (see note). |
| `verifySLHDSA_SHA2_256s` | `(msg: ByteString, sig: ByteString, pubkey: ByteString) => bool` | SHA-256-only variant with SLH-DSA-SHA2-256s shapes; not FIPS 205 (see note). |
| `verifySLHDSA_SHA2_256f` | `(msg: ByteString, sig: ByteString, pubkey: ByteString) => bool` | SHA-256-only variant with SLH-DSA-SHA2-256f shapes (fast); not FIPS 205 (see note). |

> **The 192/256 SLH-DSA functions are SHA-256-only, not FIPS 205.** FIPS 205 needs SHA-512 for those parameter sets, which Bitcoin Script cannot express (issue #137). A standard SLH-DSA-SHA2-192/256 signature will not verify; see [language-reference.md](../language-reference.md).
