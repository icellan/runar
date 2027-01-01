# Rust DSL Contract Format

**Status:** Experimental
**File extension:** `.runar.rs`
**Supported compilers:** all (TypeScript, Go, Rust, Python, Zig, Ruby, Java)

---

## Overview

The Rust DSL format lets you write Rúnar contracts as idiomatic Rust code. Contracts are Rust structs annotated with `#[runar::contract]`, and methods live in a plain `impl ContractName` block — no attribute is required on the impl. `pub fn` marks a spending entry point; a bare `fn` is a private helper. The compilers parse these directly into the Rúnar AST.

Contracts are also valid Rust that can be compiled and tested natively with `cargo test`, using the `runar` mock crate which provides types and mock crypto functions.

All seven Rúnar compilers parse `.runar.rs` files (frontend parity).

> **Migration note:** the former `#[runar::methods(ContractName)]` (on the impl block) and `#[public]` (on methods) attributes have been removed. Write a plain `impl` block and use `pub fn` / `fn` for visibility. The parsers now reject `#[runar::methods]` and `#[public]` with a migration diagnostic.

---

## Syntax

### Struct Declaration

```rust
use runar::prelude::*;

#[runar::contract]
pub struct P2PKH {
    #[readonly]
    pub pub_key_hash: Addr,
}
```

- `#[runar::contract]` marks the struct as a Rúnar contract. The parser auto-detects whether the contract is stateless or stateful based on field annotations: if any field lacks `#[readonly]`, the contract is treated as `StatefulSmartContract`.
- `#[runar::stateful_contract]` can be used instead to explicitly mark a contract as stateful. This is equivalent to `#[runar::contract]` when any field lacks `#[readonly]`.
- `#[readonly]` marks immutable properties (baked into the locking script).
- Fields without `#[readonly]` are mutable (stateful).
- A `pub tx_preimage: SigHashPreimage` field is the implicit preimage of a stateful contract (checked at every public method's entry), not a property, and it does not make the contract stateful on its own. In a contract that resolves to stateless (`#[runar::contract]` with no other mutable field, or `#[runar::unsafe_contract]`) it is refused: nothing would check it. Use `#[runar::stateful_contract]`, or take the preimage as a method parameter and `assert!(check_preimage(&preimage))`.
- No other field may have type `SigHashPreimage` (readonly or mutable): a stored preimage can never pass `check_preimage` (spec/type-system.md 4.3).
- Fields should be `pub` so tests can construct the struct directly.
- All fields use snake_case; the Rúnar parser converts to camelCase for the AST.

### Property Initializers

Properties can have default values using an `init()` method in the `impl` block. The `init()` method must take only `&mut self` and contain only `self.property = value` assignments with literal values. Any other statement in it is a compile error:

```rust
#[runar::contract]
pub struct GameBoard {
    pub count: Bigint,
    #[readonly]
    pub active: Bool,
    #[readonly]
    pub owner: PubKey,
}

impl GameBoard {
    fn init(&mut self) {
        self.count = 0;
        self.active = true;
    }

    pub fn increment(&mut self) {
        self.count += 1;
    }
}
```

Properties assigned in `init()` are excluded from the auto-generated constructor. Only properties without defaults (`owner` above) need to be passed as constructor arguments. The `init()` method is consumed by the parser and does not appear in the compiled output. This is also true for `pub fn init(&mut self)`: `pub` does not make it a spending method.

### Method Blocks

```rust
impl P2PKH {
    pub fn unlock(&self, sig: &Sig, pub_key: &PubKey) {
        assert!(hash160(pub_key) == self.pub_key_hash);
        assert!(check_sig(sig, pub_key));
    }
}
```

- `#[readonly]` and `#[embed_always]` are the only attributes a contract field may carry, and `#[sighash(...)]` and `#[cfg(test)]` the only ones a method may carry. Any other attribute there is refused, so a misspelled `#[readonly]` cannot turn a field into state. `#[readonly]` takes no value or argument: `#[readonly = false]` is refused.
- A plain `impl ContractName` block holds the contract's methods — no attribute is required, and multiple `impl` blocks for the same contract are merged in source order.
- Only the contract struct's own `impl` blocks hold contract methods, and they must be at the top level of the file. An `impl` block for another type, or one inside a module, a function or a macro, is refused. So is a second contract struct in the file, a contract struct that is not at the top level, and anything but functions in an `impl` block. A stray closing bracket at the top level is refused, because it can end the `impl` block early and leave methods outside it. A function or a `self` outside the contract's `impl` blocks is refused too, at any depth, unless it is under `#[cfg(test)]`; so write `use foo;` and not `use foo::{self};`.
- An item under `#[cfg(test)]` (a test module, an `impl` block, one function in the contract's `impl` block) is not part of the contract, as in `rustc`: the compilers skip it. Any other `#[cfg(...)]`, and every `#[cfg_attr(...)]`, on a top-level item or on a function in an `impl` block is refused. On a field of the contract struct, `#[cfg(...)]` (also `#[cfg(test)]`) and `#[cfg_attr(...)]` are refused.
- Raw string literals (`r"..."`, `r#"..."#`, `br"..."`, `cr"..."`), char literals (`'x'`) and lifetimes (`'a`) are refused everywhere except in a comment or an ordinary string, also in a `#[cfg(test)]` module. Tests that need them go in a separate file.
- A backslash escape in a ByteString literal (`"\x41"`, `"a\bcd"`) is refused. Write the hex digits themselves.
- `pub fn` marks a spending entry point; a bare `fn` (no `pub`) is a private helper.
- The first parameter is `&self` (stateless) or `&mut self` (stateful).
- Byte-type parameters use references (`&Sig`, `&PubKey`) to avoid ownership issues.

### assert!() and assert_eq!()

```rust
assert!(condition);
assert_eq!(a, b);     // equivalent to assert!(a == b)
```

Maps to `assert(expr)` and `assert(a === b)` in the AST.

### Property Access

```rust
self.pub_key_hash     // readonly property
self.count            // mutable property
```

The parser converts snake_case to camelCase.

### State Mutation

```rust
self.count += 1;       // increment
self.count -= 1;       // decrement
self.count = new_val;  // assignment
```

`++` and `--` are refused. Write a double negation as `-(-x)` or `- -x`, not `--x`.

`+= 1` and `-= 1` emit `IncrementExpr`/`DecrementExpr` nodes.

### Variable Declarations

```rust
let msg = num2bin(&price, 8);     // immutable binding (const)
let mut total = 0;                // mutable binding (let)
```

Reassigning a binding declared without `mut` is a compile error in every compiler (`Cannot assign to 'msg' because it is a constant.`).

### add_output (Stateful Contracts)

A stateful contract creates several outputs by calling `self.add_output(satoshis, ...)`, with one value per mutable
field in declaration order. No output type or tracking field is needed:

```rust
#[runar::contract]
pub struct FungibleToken {
    pub owner: PubKey,
    pub balance: Bigint,
    #[readonly]
    #[embed_always]
    pub token_id: ByteString,
}

impl FungibleToken {
    pub fn transfer(&mut self, sig: &Sig, to: PubKey, amount: Bigint, output_satoshis: Bigint) {
        assert!(check_sig(sig, &self.owner));
        assert!(amount > 0);
        assert!(amount < self.balance);
        self.add_output(output_satoshis, to, amount);
        self.add_output(output_satoshis, self.owner.clone(), self.balance - amount);
    }
}
```

The Rúnar compiler parses `self.add_output(...)` as `this.addOutput(...)` regardless of the Rust implementation details.

### For Loops

```rust
for i in 0..10 {
    // body
}

for i in (2..6).rev() {   // i = 5, 4, 3, 2 — counting DOWN
    // body
}
```

Range syntax maps to a bounded for loop. The upper bound must be a compile-time constant.

A Rust range only ever ascends — `(5..2)` is empty — so a countdown is spelled
with `Iterator::rev`. It reverses the half-open range, so `(2..6).rev()` starts
at `6 - 1` and ends at `2` inclusive, iterating 5, 4, 3, 2 exactly as it does in
Rust. `.rev()` is the only range method the surface accepts.

### If/Else

```rust
if amount > threshold {
    // ...
} else {
    // ...
}
```

### Operator precedence

Bitwise `&`, `^` and `|` bind looser than comparisons (the C order), unlike Rust. `x & mask == 0` groups as
`x & (mask == 0)` and fails to type-check. Write `(x & mask) == 0`.

### Conditional values: no if-expression

Rúnar's `.runar.rs` surface has **no if-expression**. This page used to show

```rust
let x = if cond { a } else { b };   // NOT Rúnar — rejected by all seven tiers
```

and no tier has ever parsed it: measured by exit code on exactly that spelling,
TypeScript, Go, Rust, Python, Zig and Ruby exit 1 and Java exits 65, in both the
statement-first and statement-last arrangement. `spec/frontend-spec.md` carried
the same false claim independently, which is why correcting one file was not
enough (R-131).

Use the statement form, as the Go surface does — this compiles in all seven
tiers:

```rust
let mut x: Int = self.threshold;
if amount > self.threshold {
    x = amount;
}
assert!(x >= self.threshold);
```

---

## Compiler Directives

Both directives are attributes:

```rust
#[runar::contract]
pub struct Directives {
    #[readonly]
    pub pub_key_hash: Addr,
    #[readonly]
    #[embed_always]                       // embed-always field
    pub deploy_tag: ByteString,
}

impl Directives {
    #[sighash(SINGLE | FORKID)]           // sighash flags
    pub fn spend_single(&self, sig: &Sig, pub_key: &PubKey) {
        assert!(check_sig(sig, pub_key));
    }
}
```

- `#[embed_always]` is a field attribute, stackable with `#[readonly]` in either
  order. `#[runar::contract]` (and the stateful / unsafe variants) strips it, as
  it strips `#[readonly]`, so the struct still compiles as Rust.
- `#[sighash(FLAGS)]` is a method attribute before `pub fn`. In Rust it is a
  pass-through attribute macro exported by `runar::prelude`, so the impl block
  compiles unchanged; `#[runar::sighash(FLAGS)]` is the same attribute. Inside
  the parentheses only flag names and `|` may appear.

The flag list is the same as the `.runar.ts` `@sighash` directive: `|`-separated
names from `ALL`, `NONE`, `SINGLE`, `FORKID`, `ANYONECANPAY`, exactly one base
type (`ALL`/`NONE`/`SINGLE`), and `FORKID` is mandatory. Every tier refuses — it
never ignores — a sighash spelling on a non-public method, two on one method, a
malformed argument, a bad flag set, and either directive on the wrong kind of
member. A `@sighash` / `@embedAlways` COMMENT is rejected on this surface
(the parser does not read comments), with an error naming the spelling above.
See [Compiler Directives](../language-reference.md#compiler-directives) for what
the two directives do, and `examples/rust/compiler-directives/` for a worked
port of both (N-093).

## Type Mapping

| Rust type | Rúnar type |
|-----------|-----------|
| `Bigint` / `Int` / `i64` / `i128` / `BigintBig` | `bigint` |
| `bool` / `Bool` | `boolean` |
| `ByteString` | `ByteString` |
| `PubKey` | `PubKey` |
| `Sig` | `Sig` |
| `Sha256` | `Sha256` |
| `Ripemd160` | `Ripemd160` |
| `Addr` | `Addr` |
| `SigHashPreimage` | `SigHashPreimage` |
| `RabinSig` | `RabinSig` |
| `RabinPubKey` | `RabinPubKey` |
| `Point` | `Point` |

Every integer type is the unbounded signed `bigint`: the width is not checked. A spender can pass a negative or an
oversized value for such a parameter, so assert the range you rely on, for example `assert!(a >= 0);`.

The unsigned names `u8`, `u16`, `u32`, `u64`, `u128`, `u256` and `usize` are a compile error, because the script would
accept a negative value. Write `i64` or `Bigint` and assert the range. A literal suffix such as `5u64` is allowed.

### Integer width

`Bigint` is `i64` in `packages/runar-rs`. A Bitcoin Script number is an
arbitrary-width byte string and Rúnar's `bigint` is arbitrary precision by
specification, so the alias is deliberately narrower than the type it stands
for: the values contracts declare `Bigint` are satoshi counts, loop indices and
board cells, and `num_bigint::BigInt` is not `Copy`, so making all of them wide
would stop `self.count + 1` compiling on a borrowed field for no gain.

Nothing narrows silently as a result. `bin2num` and `num2bin` **panic** rather
than return a truncated answer, and name the wide peer to use instead:

- `bin2num` of a push carrying a value past `i64` panics. It used to return the
  low 64 bits, so `bin2num` of `123456789012345678901234567890` in sixteen
  bytes came back as `-4362896299872285998` while `OP_BIN2NUM` left the whole
  value on the stack. The boundary is the VALUE, not the push width — a
  sixteen-byte push of `1000` is `1000` and decodes fine.
- `num2bin` into a width too small for the value panics. `OP_NUM2BIN` has no
  wrap-around; it FAILS on a size too small for the number. Note that the sign
  needs a bit of its own, so `255` needs two bytes, and `i64::MIN` needs NINE:
  in eight, the sign bit and the top magnitude bit are the same bit and the
  push decodes as `0`.

For values past 2^63, type the field, parameter or binding `BigintBig`
(`num_bigint::BigInt`) and use `bin2num_big` / `num2bin_big`. **Every one of
those spellings lowers to the same `bigint` primitive and the same builtins, so
the emitted Script is byte-identical either way** — `conformance/subtype-parity/
RustBigintBigSpellings.runar.rs` and its `.runar.ts` reference peer gate exactly
that, per tier.

Unlike the Go tier, the arithmetic needs no helper functions:
`num_bigint::BigInt` implements `Add`/`Sub`/`Mul`/`PartialEq`/`PartialOrd`, so
`a + b` and `a == b` are written as operators and mean what they say. Go needs
`runar.BigintBigEqual` because `==` on a `*big.Int` silently compares pointers;
Rust has no such hazard.

A secp256k1 coordinate is 256 bits, so `ec_point_x`, `ec_point_y` and
`ec_make_point` take and return `BigintBig`. They used to use `i64` and keep the
low eight bytes of a coordinate, which is wrong for every real curve point.

All byte types are `Vec<u8>` aliases. `Bigint` and `Int` are `i64` aliases;
`BigintBig` is `num_bigint::BigInt`.

---

## Built-in Functions

Built-in functions use snake_case and take references for byte-type arguments:

### Assert and Crypto

| Rust function | Rúnar built-in |
|--------------|---------------|
| `assert!(cond)` | `assert(cond)` |
| `assert_eq!(a, b)` | `assert(a === b)` |
| `check_sig(&sig, &pk)` | `checkSig(sig, pk)` |
| `check_multi_sig(&sigs, &pks)` | `checkMultiSig(sigs, pks)` |
| `check_preimage(&pre)` | `checkPreimage(pre)` |
| `verify_rabin_sig(&msg, &sig, &pad, &pk)` | `verifyRabinSig(msg, sig, pad, pk)` |

### Hash Functions

| Rust function | Rúnar built-in |
|--------------|---------------|
| `hash256(&data)` | `hash256(data)` |
| `hash160(&data)` | `hash160(data)` |
| `sha256(&data)` | `sha256(data)` |
| `ripemd160(&data)` | `ripemd160(data)` |

### Math Functions

| Rust function | Rúnar built-in |
|--------------|---------------|
| `abs(n)` | `abs(n)` |
| `min(a, b)` | `min(a, b)` |
| `max(a, b)` | `max(a, b)` |
| `within(x, lo, hi)` | `within(x, lo, hi)` |
| `safediv(a, b)` | `safediv(a, b)` |
| `safemod(a, b)` | `safemod(a, b)` |
| `clamp(val, lo, hi)` | `clamp(val, lo, hi)` |
| `sign(n)` | `sign(n)` |
| `pow(base, exp)` | `pow(base, exp)` |
| `mul_div(a, b, c)` | `mulDiv(a, b, c)` |
| `percent_of(amount, bps)` | `percentOf(amount, bps)` |
| `sqrt(n)` | `sqrt(n)` |
| `gcd(a, b)` | `gcd(a, b)` |
| `divmod(a, b)` | `divmod(a, b)` |
| `log2(n)` | `log2(n)` |
| `bool_cast(n)` | `bool(n)` |

### Byte Operations

| Rust function | Rúnar built-in |
|--------------|---------------|
| `len(&data)` | `len(data)` |
| `cat(&a, &b)` | `cat(a, b)` |
| `substr(&data, start, len)` | `substr(data, start, len)` |
| `split(&data, index)` | `split(data, index)` |
| `left(&data, n)` | `left(data, n)` |
| `right(&data, n)` | `right(data, n)` |
| `reverse_bytes(&data)` | `reverseBytes(data)` |
| `num2bin(&n, size)` / `num2bin_big(&n, size)` | `num2bin(n, size)` |
| `bin2num(&data)` / `bin_2_num(&data)` / `bin2num_big(&data)` | `bin2num(data)` |
| `pack(n)` | `pack(n)` |
| `unpack(data)` | `unpack(data)` |
| `int2str(n, byte_len)` / `int_2_str(n, byte_len)` | `int2str(n, byteLen)` |
| `to_byte_string("hex")` | `toByteString('hex')` |

**A `0x` hex token is a ByteString, not an integer.** Rúnar reads `0x006a` as the two bytes `00 6a`, while
rustc reads it as the integer 106. Never write `0x10` to mean sixteen: it is the single byte `0x10`, and
comparing it with a `bigint` does not type-check. A file that uses a `0x` literal as a ByteString does not
compile under rustc.

Five of these need a word beyond the mapping, because the obvious reading of
the name is wrong:

- **`to_byte_string` is not a function call — it is how you WRITE a ByteString
  literal here.** `spec/grammar.md` section 11 defines the literal as
  `ByteStringLiteral = 'toByteString' '(' StringLiteral ')'`, and all seven
  compilers fold it to a literal during ANF lowering, so it reaches the IR
  indistinguishable from the bare `'00ff'` the other eight surfaces use. In
  `.runar.rs` it is also the only spelling that is valid Rust: `ByteString` is `Vec<u8>`
  in this tier, so a bare `"00ff"` is a `&str` that will not compare or assign
  to it, and no `PartialEq` between the two can be added from
  `packages/runar-rs` (orphan rule). Write `to_byte_string("00ff")` and the
  file is valid Rust, valid Rúnar, and byte-identical to every other surface.
  A NON-literal argument — `to_byte_string(x)` — is not the literal production
  and stays an identity cast, as it always was.

- **`split` is single-valued.** It returns the bytes from `index` onwards — the
  RIGHT half of the cut — because that is what `spec/grammar.md` declares and
  what every tier emits (`OP_SPLIT OP_NIP`). `left(&data, index)` is the other
  side. There is no pair and no tuple: Rúnar has no tuple type and no surface
  parser accepts destructuring, so a pair return would be unnameable.
- **`int2str` has no radix.** Despite the name it is `OP_NUM2BIN`: `byte_len` is
  a WIDTH in bytes and the result is fixed-width little-endian sign-magnitude,
  identical to `num2bin`. There is no decimal string anywhere in it.
- **`split`, `left`, `right`, `num2bin` and `int2str` REFUSE rather than clamp.**
  `OP_SPLIT` fails on a position past the end of the element and `OP_NUM2BIN`
  fails on a width too small for the value; neither wraps. The mocks panic in
  exactly those cases, because a value the emitted script can never produce is
  worse than an error.
- **`reverse_bytes` stops at 520 bytes.** Every tier lowers `reverseBytes` to a
  loop unrolled exactly 520 times and then drops the remainder, so past that
  length the script reverses only the first 520 bytes. The mock panics there
  rather than returning an answer the script disagrees with.

Each of these is spent on a consensus interpreter, per builtin and at its
boundaries, by `packages/runar-rs/tests/mock_script_agreement.rs`.

### Preimage Extract Functions

| Rust function | Rúnar built-in |
|--------------|---------------|
| `extract_version(&pre)` | `extractVersion(pre)` |
| `extract_hash_prevouts(&pre)` | `extractHashPrevouts(pre)` |
| `extract_hash_sequence(&pre)` | `extractHashSequence(pre)` |
| `extract_outpoint(&pre)` | `extractOutpoint(pre)` |
| `extract_input_index(&pre)` | `extractInputIndex(pre)` |
| `extract_script_code(&pre)` | `extractScriptCode(pre)` |
| `extract_amount(&pre)` | `extractAmount(pre)` |
| `extract_sequence(&pre)` | `extractSequence(pre)` |
| `extract_output_hash(&pre)` | `extractOutputHash(pre)` |
| `extract_outputs(&pre)` | `extractOutputs(pre)` |
| `extract_locktime(&pre)` | `extractLocktime(pre)` |
| `extract_sig_hash_type(&pre)` | `extractSigHashType(pre)` |

### Post-Quantum Signature Verification

| Rust function | Rúnar built-in |
|--------------|---------------|
| `verify_wots(&msg, &sig, &pk)` | `verifyWOTS(msg, sig, pk)` |
| `verify_slh_dsa_sha2_128s(&msg, &sig, &pk)` | `verifySLHDSA_SHA2_128s(msg, sig, pk)` |
| `verify_slh_dsa_sha2_128f(&msg, &sig, &pk)` | `verifySLHDSA_SHA2_128f(msg, sig, pk)` |
| `verify_slh_dsa_sha2_192s(&msg, &sig, &pk)` | `verifySLHDSA_SHA2_192s(msg, sig, pk)` |
| `verify_slh_dsa_sha2_192f(&msg, &sig, &pk)` | `verifySLHDSA_SHA2_192f(msg, sig, pk)` |
| `verify_slh_dsa_sha2_256s(&msg, &sig, &pk)` | `verifySLHDSA_SHA2_256s(msg, sig, pk)` |
| `verify_slh_dsa_sha2_256f(&msg, &sig, &pk)` | `verifySLHDSA_SHA2_256f(msg, sig, pk)` |

> **The 192/256 SLH-DSA functions are SHA-256-only, not FIPS 205.** FIPS 205 needs SHA-512 for those parameter sets, which Bitcoin Script cannot express (issue #137). A standard SLH-DSA-SHA2-192/256 signature will not verify; see [language-reference.md](../language-reference.md). The 128s/128f functions are FIPS 205 (SHA-256).

### EC (secp256k1) Functions

| Rust function | Rúnar built-in |
|--------------|---------------|
| `ec_add(&a, &b)` | `ecAdd(a, b)` |
| `ec_mul(&p, k)` | `ecMul(p, k)` |
| `ec_mul_gen(k)` | `ecMulGen(k)` |
| `ec_negate(&p)` | `ecNegate(p)` |
| `ec_on_curve(&p)` | `ecOnCurve(p)` |
| `ec_mod_reduce(value, modulus)` | `ecModReduce(value, mod)` |
| `ec_encode_compressed(&p)` | `ecEncodeCompressed(p)` |
| `ec_make_point(x, y)` | `ecMakePoint(x, y)` |
| `ec_point_x(&p)` | `ecPointX(p)` |
| `ec_point_y(&p)` | `ecPointY(p)` |

EC constants are available from `runar::prelude`:

| Rust constant | Rúnar constant |
|--------------|---------------|
| `EC_P` | `EC_P` |
| `EC_N` | `EC_N` |
| `EC_G` | `EC_G` |

---

## Testing

Contracts can be tested natively with `cargo test`. Each test file includes the contract through `runar::native_contract!`, which gives the contract's operators Bitcoin Script semantics (see [Native operators](../testing-guide.md#native-operators-are-not-script-operators)):

```rust
// p2pkh/P2PKH_test.rs
runar::native_contract! {
    #[path = "P2PKH.runar.rs"]
    mod contract;
}

use contract::*;
use runar::prelude::*;

#[test]
fn test_unlock() {
    let pk = ALICE.pub_key.to_vec();
    let c = P2PKH { pub_key_hash: hash160(&pk) };
    c.unlock(&ALICE.sign_test_message(), &pk);
}

#[test]
#[should_panic]
fn test_unlock_wrong_key() {
    let pk = ALICE.pub_key.to_vec();
    let wrong_pk = BOB.pub_key.to_vec();
    let c = P2PKH { pub_key_hash: hash160(&pk) };
    c.unlock(&BOB.sign_test_message(), &wrong_pk);
}
```

The `runar` crate provides:
- **Signature checks:** `check_sig`, `check_multi_sig` and `verify_rabin_sig` run real verification; `check_sig` verifies against a fixed test message, not a transaction sighash. Only `check_preimage` is stubbed and always returns `true`
- **Real hashes:** `hash160`, `hash256`, `sha256`, `ripemd160` compute real hashes
- **Test helpers:** the `ALICE` / `BOB` / `CHARLIE` key pairs (`sign_test_message()` gives a signature `check_sig` accepts), and `mock_sig()`, `mock_pub_key()`, `mock_preimage()`, which are zero-filled placeholders that `check_sig` rejects

Run tests with `cargo test` from the `examples/` directory.

---

## Examples

### P2PKH

```rust
use runar::prelude::*;

#[runar::contract]
pub struct P2PKH {
    #[readonly]
    pub pub_key_hash: Addr,
}

impl P2PKH {
    pub fn unlock(&self, sig: &Sig, pub_key: &PubKey) {
        assert!(hash160(pub_key) == self.pub_key_hash);
        assert!(check_sig(sig, pub_key));
    }
}
```

### Counter

```rust
use runar::prelude::*;

#[runar::contract]
pub struct Counter {
    pub count: Bigint,
}

impl Counter {
    pub fn increment(&mut self) {
        self.count += 1;
    }

    pub fn decrement(&mut self) {
        assert!(self.count > 0);
        self.count -= 1;
    }
}
```

### Stateful Counter (explicit `stateful_contract`)

This is equivalent to the Counter example above, but uses the explicit `#[runar::stateful_contract]` attribute instead of relying on auto-detection from missing `#[readonly]` annotations:

```rust
use runar::prelude::*;

#[runar::stateful_contract]
pub struct StatefulCounter {
    pub count: Bigint,
}

impl StatefulCounter {
    pub fn increment(&mut self) {
        self.count += 1;
    }

    pub fn reset(&mut self) {
        self.count = 0;
    }
}
```

In practice, `#[runar::contract]` is sufficient for stateful contracts since the parser auto-detects statefulness. Use `#[runar::stateful_contract]` when you want to be explicit about the intent.

### Escrow

```rust
use runar::prelude::*;

#[runar::contract]
pub struct Escrow {
    #[readonly]
    pub buyer: PubKey,
    #[readonly]
    pub seller: PubKey,
    #[readonly]
    pub arbiter: PubKey,
}

impl Escrow {
    pub fn release(&self, seller_sig: &Sig, arbiter_sig: &Sig) {
        assert!(check_sig(seller_sig, &self.seller));
        assert!(check_sig(arbiter_sig, &self.arbiter));
    }

    pub fn refund(&self, buyer_sig: &Sig, arbiter_sig: &Sig) {
        assert!(check_sig(buyer_sig, &self.buyer));
        assert!(check_sig(arbiter_sig, &self.arbiter));
    }
}
```

Each path needs two signatures, so no single party can spend alone. The contract does not enforce who is paid. The three keys must be distinct and independently controlled; the contract does not check it. There is no timeout: if the arbiter's key is lost, or the other parties refuse to sign, the funds stay locked.

---

## Name Conversion Rules

| Rust (snake_case) | AST (camelCase) |
|-------------------|-----------------|
| `pub_key_hash` | `pubKeyHash` |
| `highest_bidder` | `highestBidder` |
| `seller_sig` | `sellerSig` |
| `tx_preimage` | `txPreimage` |

Type names and struct names remain PascalCase (unchanged).

### Identifier Collision Rule

The snake_case to camelCase conversion is not injective: two different identifiers may convert to the same Rúnar name (e.g., `n` and `n_` both become `n`). A contract that declares two distinct source spellings that map to one Rúnar name is refused with: `identifier collision: '<a>' and '<b>' both convert to '<name>'; rename one of them`. Single use of one spelling, or one identifier that maps to a different name (`sum_` → `sum`), is fine.

### Constructor

The constructor is auto-generated from the struct fields. Properties with defaults (set via the `init()` method) are excluded from the constructor parameters. There is no explicit constructor syntax.

---

## Differences from Real Rust

| Feature | Real Rust | Rúnar Rust DSL |
|---------|-----------|---------------|
| Ownership | Full borrow checker | Simplified; use `.clone()` where needed for `add_output` |
| Traits | Supported | Not supported |
| Enums | Supported | Not supported; use `bigint` constants |
| Pattern matching | `match` | Not supported; use if/else |
| Error handling | `Result<T, E>` | Use `assert!` |
| Generics | Supported | Not supported |
| Modules | `mod`, `use` | Single contract per file |
| Macros | Custom | Only `assert!` and `assert_eq!` |
| Tests | `#[test]` in same file | Separate `_test.rs` files with `#[path]` include. Never put an `impl` block in a test module inside the contract file |
