# Move-like Contract Format

**Status:** Experimental
**File extension:** `.runar.move`
**Supported compilers:** TypeScript, Go, Rust, Python, Zig, Ruby, Java (all seven)

---

## Overview

The Move-like format uses syntax inspired by the Move language (as seen in Sui and Aptos). Contracts are defined as modules containing a resource struct and public/private functions. This format appeals to developers from the Move ecosystem who think in terms of resources and ownership.

This is **not** Move. There is no borrow checker, no ability system, and no module system beyond a single contract per file. The syntax borrows Move's structural conventions while compiling to Bitcoin SV Script.

---

## Syntax

### Module Structure

```move
module P2PKH {
    use runar::types::{Addr, PubKey, Sig};
    use runar::crypto::{hash160, check_sig};

    struct P2PKH {
        pub_key_hash: Addr,
    }

    public fun unlock(contract: &P2PKH, sig: Sig, pub_key: PubKey) {
        assert!(hash160(pub_key) == contract.pub_key_hash, 0);
        assert!(check_sig(sig, pub_key), 0);
    }
}
```

### Module Declaration

```move
module ContractName {
    use runar::types::{PubKey, Sig};
    use runar::crypto::{check_sig};

    // struct (stateless) or resource struct (stateful) + functions
}
```

The `use` declarations import types and built-in functions. Use `runar::types::{...}` for type imports and `runar::crypto::{...}` for cryptographic builtins. A contract is stateful (StatefulSmartContract) when its struct is a `resource struct`, names the base class (`struct Name has StatefulSmartContract`), has a `&mut` field, or is taken by a function as `contract: &mut Name`. Otherwise it is stateless (SmartContract). Abilities after `has`, such as `key` or `store`, have no effect. An `unsafe module` stays an UnsafeSmartContract in every case.

A file holds exactly one module, and a module holds at most one struct. A second struct, a second module, and any other source before or after the module are refused, including a `use` line before `module`. Inside the module, anything that is not a `use` line, the struct or a function (for example a `const`, a `friend` line or a misspelled `public`) is refused. `public` stands alone before `fun`: `public(friend) fun`, `public friend fun` and `public entry fun` are refused.

### Resource Struct

```move
// Stateful contract — mutable state persists across transactions
resource struct Counter {
    count: &mut bigint,      // mutable
}

// Stateless contract — all fields are readonly (baked into locking script)
struct CovenantVault {
    owner: PubKey,
    recipient: Addr,
    min_amount: bigint,
}
```

A field is mutable only when its type starts with `&mut`. Every other field is readonly, also in a `resource struct`:

```move
resource struct FungibleToken {
    owner: &mut PubKey,           // mutable — updated on transfer
    balance: &mut bigint,         // mutable — adjusted on transfer/merge
    merge_balance: &mut bigint,   // mutable — used during merge
    #[embed_always]               // unread fields are otherwise dropped from the script
    token_id: ByteString,         // immutable — baked into locking script
}
```

In stateless contracts (plain `struct`), all fields are readonly.

### Property Initializers

Properties can have default values using `= value` syntax in the resource struct:

```move
resource struct BoundedCounter {
    count: &mut bigint = 0,          // mutable with default
    max_count: bigint,               // no default — required in constructor
    active: Bool = true,             // readonly with default
}
```

Properties with initializers are excluded from the auto-generated constructor. Only properties without defaults need to be passed as constructor arguments. Initializers must be literal values (`0`, `true`, `false`, hex byte strings).

### Fixed-Size Arrays

Real Move's `vector<T>` is a dynamic-length type that has no direct fixed-size analogue. Rúnar's Move-like frontend instead uses a synthetic generic `FixedArray<T, N>` to declare statically-sized arrays. The form is nestable: `FixedArray<FixedArray<T, A>, B>` declares an outer array of `B` rows each holding `A` elements of `T`. The parser splits the lexer's eager `>>` shift token back into two `>` when closing nested generic argument lists.

```move
resource struct Grid2x2 {
    grid: &mut FixedArray<FixedArray<bigint, 2>, 2> = [[0, 0], [0, 0]],
}

public fun set00(contract: &mut Grid2x2, v: bigint) {
    contract.grid[0][0] = v;
}
```

`FixedArray` is the only generic the Move-like frontend models. Type arguments on any other type, `vector<T>` included, are a compile error. Use `ByteString` for a run of bytes.

**snake_case convention:** Move uses snake_case for identifiers. The parser automatically converts snake_case field names and function names to camelCase for the AST:

| Move (snake_case) | AST (camelCase) |
|-------------------|-----------------|
| `pub_key_hash` | `pubKeyHash` |
| `highest_bidder` | `highestBidder` |
| `highest_bid` | `highestBid` |
| `oracle_pub_key` | `oraclePubKey` |
| `token_id` | `tokenId` |
| `output_satoshis` | `outputSatoshis` |

### Functions

```move
public fun unlock(contract: &P2PKH, sig: Sig, pub_key: PubKey) {
    // public method (spending entry point)
    // contract: &ContractName for readonly access
}

public fun increment(contract: &mut Counter) {
    // public method (spending entry point)
    // contract: &mut ContractName for mutable access
}

fun helper(x: bigint): bigint {
    // private method (inlined)
}
```

- `public fun` maps to `visibility: 'public'`.
- `fun` (without `public`) maps to `visibility: 'private'`.
- The first parameter is `contract: &ContractName` (readonly) or `contract: &mut ContractName` (mutable). This parameter provides access to the contract's fields via `contract.field_name`.
- Return types use `: Type` syntax after the parameter list.

### assert!() and assert_eq!()

```move
assert!(condition, 0);
assert_eq!(a, b);     // equivalent to assert!(a == b, 0)
```

Both use the macro call syntax (`!`). `assert!` maps to `assert(expr)` and `assert_eq!(a, b)` maps to `assert(a === b)`. The second argument of `assert!` is an error code (conventionally `0`). It must be an integer literal, and it is not in the script. `assert_eq!` takes two arguments only: an error code there is an error.

### Property Access

Functions access contract properties through the `contract` parameter:

```move
contract.pub_key_hash       // access a readonly property
contract.count              // access mutable state
contract.owner              // access a property
```

The `contract` parameter is passed explicitly as the first function argument with a reference type (`&ContractName` or `&mut ContractName`). Both `self` and `contract` are recognized as receivers by the parser and converted to `this.property` in the AST, but the idiomatic Move-like convention uses the explicit `contract` parameter.

### Reference Stripping

Move uses `&` and `&mut` references extensively. The Runar Move parser strips `&` from regular parameters:

```move
public fun settle(contract: &OraclePriceFeed, price: &bigint, sig: &Sig) {
    // &bigint -> bigint, &Sig -> Sig in the AST
}
```

`&` has no semantic effect in the Runar compilation model -- there is no heap, no borrow checker, and all values are stack-based. `&mut` on a parameter other than the contract is an error: a method gets a copy, so its writes would not reach the caller. The `contract` parameter's reference type (`&` vs `&mut`) does have semantic meaning: it determines whether the function can mutate contract state.

### State Mutation

```move
contract.count = contract.count + 1;   // explicit assignment
contract.highest_bidder = bidder;
```

Unlike TypeScript Runar, Move syntax does not have `++` and `--` operators. Use explicit assignment. The function must take `contract: &mut ContractName` to mutate state.

### Unary Operators

Rúnar-Move accepts unary `-` and unary `~` on integers, although Move itself has neither on its unsigned integer
types. They compile to `OP_NEGATE` and `OP_INVERT`, as on the other surfaces.

### Integer Range

Every integer type is the unbounded signed `bigint`: `u64`, `u128` and `u256` are accepted because Move has no other
integer types, but neither the sign nor the width is checked. A spender can pass a negative or an oversized value
for a `u64` parameter, so assert the range you rely on, for example `assert!(a >= 0, 0);`.

### Operator Precedence

Bitwise `&`, `^` and `|` bind looser than comparisons (the C order), unlike Move. `x & mask == 0` groups as
`x & (mask == 0)` and fails to type-check. Write `(x & mask) == 0`.

### Bounded Loops

Move has no C-style `for`, so a bounded loop is an induction variable declared
immediately before a `while`, with the step as the **last statement of the
body**:

```move
let i: Int = 0;
while (i < 5) {          // i = 0, 1, 2, 3, 4
    ...
    i = i + 1;
};

let i: Int = 5;
while (i > 1) {          // i = 5, 4, 3, 2 — counting DOWN
    ...
    i = i - 1;
};
```

`<` / `<=` count up and `>` / `>=` count down; `<=` and `>=` include their
bound. The step must be a literal `1`, and its **sign must agree with the
comparison direction** — `i = i - 1` under `i < N` never terminates, and
`i = i + 1` under `i > N` never runs.

Any `while` that does not match this shape is a **compile error**, at any
nesting depth. That includes a non-unit step (`i = i + 2`), a bound that is not
an integer literal, and a body with no step at all. The compiler unrolls a loop
by synthesizing iteration `k` as `start + k*step` with a unit step, so none of
those has a representation; refusing them is the only alternative to compiling
a loop that runs a different number of times than the source says.

### add_output

The `add_output` function creates transaction outputs for stateful contracts:

```move
contract.add_output(satoshis, owner, balance, 0);  // via contract parameter
```

Values are positional, matching mutable properties in declaration order. The function is called on the `contract` parameter.

---

## Compiler Directives

Both directives are attributes, the Move spelling for item annotations:

```move
struct Directives {
    pub_key_hash: Addr,
    #[embed_always]                       // @embedAlways
    deploy_tag: ByteString,
}

#[sighash(SINGLE | FORKID)]               // @sighash
public fun spend_single(contract: &Directives, sig: Sig, pub_key: PubKey) { ... }
```

- `#[embed_always]` goes on the line before a struct field.
- `#[sighash(FLAGS)]` goes before a `public fun`. Inside the parentheses only
  flag names and `|` may appear.
- These are the only two attributes; any other `#[...]` is an error.

The flag list is the same as the `.runar.ts` `@sighash` directive: `|`-separated
names from `ALL`, `NONE`, `SINGLE`, `FORKID`, `ANYONECANPAY`, exactly one base
type (`ALL`/`NONE`/`SINGLE`), and `FORKID` is mandatory. Every tier refuses — it
never ignores — a sighash spelling on a non-public method, two on one method, a
malformed argument, a bad flag set, and either directive on the wrong kind of
member. A `@sighash` / `@embedAlways` COMMENT is rejected on this surface
(the parser does not read comments), with an error naming the spelling above.
See [Compiler Directives](../language-reference.md#compiler-directives) for what
the two directives do, and `examples/move/compiler-directives/` for a worked
port of both (N-093).

## Examples

### P2PKH

```move
module P2PKH {
    use runar::types::{Addr, PubKey, Sig};
    use runar::crypto::{hash160, check_sig};

    struct P2PKH {
        pub_key_hash: Addr,
    }

    public fun unlock(contract: &P2PKH, sig: Sig, pub_key: PubKey) {
        assert!(hash160(pub_key) == contract.pub_key_hash, 0);
        assert!(check_sig(sig, pub_key), 0);
    }
}
```

### Counter

```move
module Counter {
    resource struct Counter {
        count: &mut bigint,
    }

    public fun increment(contract: &mut Counter) {
        contract.count = contract.count + 1;
    }

    public fun decrement(contract: &mut Counter) {
        assert!(contract.count > 0, 0);
        contract.count = contract.count - 1;
    }
}
```

### Escrow

```move
module Escrow {
    use runar::types::{PubKey, Sig};
    use runar::crypto::{check_sig};

    struct Escrow {
        buyer: PubKey,
        seller: PubKey,
        arbiter: PubKey,
    }

    public fun release(contract: &Escrow, seller_sig: Sig, arbiter_sig: Sig) {
        assert!(check_sig(seller_sig, contract.seller), 0);
        assert!(check_sig(arbiter_sig, contract.arbiter), 0);
    }

    public fun refund(contract: &Escrow, buyer_sig: Sig, arbiter_sig: Sig) {
        assert!(check_sig(buyer_sig, contract.buyer), 0);
        assert!(check_sig(arbiter_sig, contract.arbiter), 0);
    }
}
```

### Auction

```move
module Auction {
    use runar::types::{PubKey, Sig};
    use runar::crypto::{check_sig, extract_amount, extract_locktime, extract_sequence};

    resource struct Auction {
        auctioneer: PubKey,
        highest_bidder: &mut PubKey,
        highest_bid: &mut bigint,
        deadline: bigint,
    }

    public fun bid(contract: &mut Auction, sig: Sig, bidder: PubKey, bid_amount: bigint) {
        assert!(check_sig(sig, bidder), 0);
        assert!(bid_amount > contract.highest_bid, 0);
        // The bid must be paid into the pot (continuation = prior pot + bid).
        assert!(continuation_amount() >= extract_amount(contract.tx_preimage) + bid_amount, 0);
        // No deadline check: nLockTime is a not-before only, so "bid before T" cannot be enforced.

        contract.highest_bidder = bidder;
        contract.highest_bid = bid_amount;
    }

    public fun close(contract: &mut Auction, sig: Sig) {
        assert!(check_sig(sig, contract.auctioneer), 0);
        assert!(extract_locktime(contract.tx_preimage) >= contract.deadline, 0);
        assert!(extract_locktime(contract.tx_preimage) < 500000000, 0);
        // Without a non-final sequence consensus ignores nLockTime.
        assert!(extract_sequence(contract.tx_preimage) != 4294967295, 0);
    }
}
```

### OraclePriceFeed

```move
module OraclePriceFeed {
    use runar::types::{PubKey, Sig, ByteString, RabinSig, RabinPubKey};
    use runar::crypto::{check_sig, verify_rabin_sig, num2bin};

    struct OraclePriceFeed {
        oracle_pub_key: RabinPubKey,
        receiver: PubKey,
    }

    public fun settle(contract: &OraclePriceFeed, price: bigint, rabin_sig: RabinSig, padding: ByteString, sig: Sig) {
        let msg = num2bin(price, 8);
        assert!(verify_rabin_sig(msg, rabin_sig, padding, contract.oracle_pub_key), 0);
        assert!(price > 50000, 0);
        assert!(check_sig(sig, contract.receiver), 0);
    }
}
```

### CovenantVault

```move
module CovenantVault {
    use runar::types::{PubKey, Sig, Addr, ByteString, SigHashPreimage};
    use runar::crypto::{check_sig, check_preimage, extract_output_hash, hash256, num2bin, cat};

    struct CovenantVault {
        owner: PubKey,
        recipient: Addr,
        min_amount: bigint,
    }

    public fun spend(contract: &CovenantVault, sig: Sig, tx_preimage: SigHashPreimage) {
        assert!(check_sig(sig, contract.owner), 0);
        assert!(check_preimage(tx_preimage), 0);

        let p2pkh_script: ByteString = cat(cat(0x1976a914, contract.recipient), 0x88ac);
        let expected_output: ByteString = cat(num2bin(contract.min_amount, 8), p2pkh_script);
        assert!(hash256(expected_output) == extract_output_hash(tx_preimage), 0);
    }
}
```

### FungibleToken

```move
module FungibleToken {
    use runar::types::{PubKey, Sig, ByteString};
    use runar::crypto::{check_sig};

    resource struct FungibleToken {
        owner: &mut PubKey,
        balance: &mut bigint,
        merge_balance: &mut bigint,
        #[embed_always]
        token_id: ByteString,
    }

    public fun transfer(contract: &mut FungibleToken, sig: Sig, to: PubKey, amount: bigint, output_satoshis: bigint) {
        assert!(check_sig(sig, contract.owner), 0);
        assert!(output_satoshis >= 1, 0);
        let total_balance: bigint = contract.balance + contract.merge_balance;
        assert!(amount > 0, 0);
        assert!(amount <= total_balance, 0);

        contract.add_output(output_satoshis, to, amount, 0);
        if (amount < total_balance) {
            contract.add_output(output_satoshis, contract.owner, total_balance - amount, 0);
        }
    }

    public fun send(contract: &mut FungibleToken, sig: Sig, to: PubKey, output_satoshis: bigint) {
        assert!(check_sig(sig, contract.owner), 0);
        assert!(output_satoshis >= 1, 0);

        contract.add_output(output_satoshis, to, contract.balance + contract.merge_balance, 0);
    }
}
```

`merge` is left out of this snippet: it must authenticate the other input's balance against its parent transaction, and a balance passed as a plain argument can be any number. The [`token-ft` example](../../examples/move/token-ft/FungibleTokenExample.runar.move) does this through the companion's parent transaction. Supply is not fixed either: the constructor is permissionless and nothing binds a UTXO to a genesis transaction. The `#[embed_always]` attribute keeps the unread `tokenId` in the locking script.

### SimpleNFT

```move
module SimpleNFT {
    use runar::types::{PubKey, Sig, ByteString};
    use runar::crypto::{check_sig};

    resource struct SimpleNFT {
        owner: &mut PubKey,
        #[embed_always]
        token_id: ByteString,
        #[embed_always]
        metadata: ByteString,
    }

    public fun transfer(contract: &mut SimpleNFT, sig: Sig, new_owner: PubKey, output_satoshis: bigint) {
        assert!(check_sig(sig, contract.owner), 0);
        assert!(output_satoshis >= 1, 0);
        contract.add_output(output_satoshis, new_owner);
    }

    public fun burn(contract: &mut SimpleNFT, sig: Sig) {
        assert!(check_sig(sig, contract.owner), 0);
    }
}
```

---

## Differences from Real Move

| Feature | Real Move (Sui/Aptos) | Runar Move-like |
|---------|----------------------|----------------|
| Borrow checker | Full ownership and borrowing model | No borrow checker; references stripped |
| Abilities | `key`, `store`, `copy`, `drop` | Not supported |
| Module system | Multi-module packages | Single module per file = one contract |
| Generic types | Full generics | Not supported (except `FixedArray<T, N>`, nestable) |
| `object::new` / `transfer` | Sui object creation | Not applicable; UTXO model |
| Events | `event::emit` | Not supported |
| Dynamic fields | `dynamic_field` | Not supported |
| `vector<T>` | Dynamic-length vectors | Not supported; use `FixedArray<T, N>` (statically sized, nestable) |
| Entry functions | `entry fun` | `public fun` = entry point |
| Test functions | `#[test]` | Separate test files |
| Storage model | Global object store | UTXO-based; state in transaction outputs |

---

## Name Conversion Rules

The parser applies these conversions automatically:

| Category | Move convention | AST convention |
|----------|---------------|----------------|
| Property names | `snake_case` | `camelCase` |
| Method names | `snake_case` | `camelCase` |
| Parameter names | `snake_case` | `camelCase` |
| Built-in functions | `snake_case` (`check_sig`) | `camelCase` (`checkSig`) |
| Contract name | PascalCase | PascalCase (unchanged) |
| Type names | PascalCase | PascalCase (unchanged) |

The snake_case to camelCase conversion handles underscores before both letters and digits: `hash_160` becomes `hash160`, `num_2_bin` becomes `num2Bin` (then the builtin map normalizes it to `num2bin`).

### Identifier Collision Rule

The snake_case to camelCase conversion is not injective: two different identifiers may convert to the same Rúnar name (e.g., `tmp` and `tmp_` both become `tmp`). A contract that declares two distinct source spellings that map to one Rúnar name is refused with: `identifier collision: '<a>' and '<b>' both convert to '<name>'; rename one of them`. Single use of one spelling, or one identifier that maps to a different name (`sum_` → `sum`), is fine.

### `Sha256Digest` is not a type name on this surface

`Sha256Digest` is a TypeScript-ecosystem spelling: `packages/runar-lang/src/types.ts`
declares `export type Sha256Digest = Sha256`, and every surface that borrows a real
language's type vocabulary — `.runar.ts`, `.runar.go`, `.runar.rs`, `.runar.py`,
`.runar.zig`, `.runar.rb`, `.runar.java` — normalizes the alias in its own frontend.
The Move-style and Solidity-like surfaces deliberately do not. They imitate languages
that never had the name, so their vocabulary carries only the canonical `Sha256`.

Seven surfaces resolve it, two do not, and that split is a decision rather than an
artifact of which parser file the alias table happens to live in. Widening the
Move-style vocabulary would be a language change; it is not one the two imitation
surfaces need.

Write `Sha256`. All seven compilers must reject the alias here —
`conformance/negatives/N25-sha256digest-alias-move.runar.move` is the gate, and
`conformance/subtype-parity/Sha256DigestAlias.runar.ts` is the matching positive
control for the surfaces that do resolve it.

---

## Built-in Function Name Mapping

### Hashing

| Move | Runar |
|------|------|
| `hash_160` / `hash160` | `hash160` |
| `hash_256` / `hash256` | `hash256` |
| `sha256` | `sha256` |
| `ripemd160` | `ripemd160` |

### Signature Verification

| Move | Runar |
|------|------|
| `check_sig` | `checkSig` |
| `check_multi_sig` | `checkMultiSig` |
| `check_preimage` | `checkPreimage` |
| `verify_rabin_sig` | `verifyRabinSig` |

### Post-Quantum Signature Verification

| Move | Runar |
|------|------|
| `verify_wots` | `verifyWOTS` |
| `verify_slhdsa_sha2_128s` | `verifySLHDSA_SHA2_128s` |
| `verify_slhdsa_sha2_128f` | `verifySLHDSA_SHA2_128f` |
| `verify_slhdsa_sha2_192s` | `verifySLHDSA_SHA2_192s` |
| `verify_slhdsa_sha2_192f` | `verifySLHDSA_SHA2_192f` |
| `verify_slhdsa_sha2_256s` | `verifySLHDSA_SHA2_256s` |
| `verify_slhdsa_sha2_256f` | `verifySLHDSA_SHA2_256f` |

> **The 192/256 SLH-DSA functions are SHA-256-only, not FIPS 205.** FIPS 205 needs SHA-512 for those parameter sets, which Bitcoin Script cannot express (issue #137). A standard SLH-DSA-SHA2-192/256 signature will not verify; see [language-reference.md](../language-reference.md). The 128s/128f functions are FIPS 205 (SHA-256).

The `verify_slh_dsa_sha2_*` spelling (with `slh` and `dsa` as separate words) also works.

### Byte Operations

| Move | Runar |
|------|------|
| `cat` | `cat` |
| `substr` | `substr` |
| `split` | `split` |
| `left` | `left` |
| `right` | `right` |
| `len` | `len` |
| `reverse_bytes` / `reverse_byte_string` | `reverseBytes` |
| `num_2_bin` / `num2bin` | `num2bin` |
| `bin_2_num` / `bin2num` | `bin2num` |
| `int_2_str` / `int2str` | `int2str` |
| `to_byte_string` | `toByteString` |
| `pack` | `pack` |
| `unpack` | `unpack` |
| `bool` | `bool` |

### Preimage Extractors

These functions extract fields from a BIP-143 sighash preimage:

| Move | Runar |
|------|------|
| `extract_version` | `extractVersion` |
| `extract_hash_prevouts` | `extractHashPrevouts` |
| `extract_hash_sequence` | `extractHashSequence` |
| `extract_outpoint` | `extractOutpoint` |
| `extract_script_code` | `extractScriptCode` |
| `extract_sequence` | `extractSequence` |
| `extract_sig_hash_type` | `extractSigHashType` |
| `extract_input_index` | `extractInputIndex` |
| `extract_outputs` | `extractOutputs` |
| `extract_amount` | `extractAmount` |
| `extract_locktime` | `extractLocktime` |
| `extract_output_hash` | `extractOutputHash` |

### Output Construction

| Move | Runar |
|------|------|
| `contract.add_output` | `addOutput` |

### Math Builtins

| Move | Runar |
|------|------|
| `abs` | `abs` |
| `min` | `min` |
| `max` | `max` |
| `within` | `within` |
| `safediv` | `safediv` |
| `safemod` | `safemod` |
| `clamp` | `clamp` |
| `sign` | `sign` |
| `pow` | `pow` |
| `mul_div` | `mulDiv` |
| `percent_of` | `percentOf` |
| `sqrt` | `sqrt` |
| `gcd` | `gcd` |
| `divmod` | `divmod` |
| `log2` | `log2` |

### EC (secp256k1) Builtins

| Move | Runar |
|------|------|
| `ec_add` | `ecAdd` |
| `ec_mul` | `ecMul` |
| `ec_mul_gen` | `ecMulGen` |
| `ec_negate` | `ecNegate` |
| `ec_on_curve` | `ecOnCurve` |
| `ec_mod_reduce` | `ecModReduce` |
| `ec_encode_compressed` | `ecEncodeCompressed` |
| `ec_make_point` | `ecMakePoint` |
| `ec_point_x` | `ecPointX` |
| `ec_point_y` | `ecPointY` |

EC constants use UPPER_SNAKE_CASE:

| Move constant | Runar constant |
|--------------|---------------|
| `EC_P` | `EC_P` |
| `EC_N` | `EC_N` |
| `EC_G` | `EC_G` |

The `Point` type (64-byte ByteString subtype) is available directly as `Point` in Move syntax.
