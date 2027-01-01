# Rúnar Type System

**Version:** 1.0.0-rc.1
**Status:** Draft

This document specifies the type system for Rúnar. The type system is designed to be simple, fully static, and to guarantee that all programs can be compiled to finite Bitcoin Script.

---

## 1. Overview

Rúnar uses a structural type system with the following characteristics:

- **Fully static**: All types are resolved at compile time. There is no runtime type information.
- **No subtype polymorphism**: Except for the domain-type-to-ByteString relationship.
- **No generics**: Except for the built-in `FixedArray<T, N>`.
- **Affine typing for UTXO safety**: Certain values (notably UTXO references and preimages) must be consumed exactly once.

---

## 2. Type Hierarchy

```
          Top (not expressible in Rúnar)
           |
     +-----+-----+
     |            |
   bigint     ByteString     boolean
     |            |
     |      +-----+-----+-----+-----+-----+-----+
     |      |     |      |     |     |     |     |
     |   PubKey  Sig  Sha256  Ripemd160  Addr  SigHashPreimage  Point
     |
  +--+--+
  |     |
RabinSig RabinPubKey
```

### 2.1 Base Types

#### `bigint`

- Represents arbitrary-precision integers.
- Encoded as Bitcoin Script numbers (little-endian, sign-magnitude, minimal encoding).
- All Bitcoin Script numbers are little-endian (sign-magnitude), and hex of contract bytes is in Script order: the number `256n` is `0001`, not `0100`. This rule is about numbers. Fixed-format values keep their own order; a `Point`, for example, is big-endian `x` then `y`.
- Script numbers in BSV have a configurable maximum size; by default the consensus limit is large (post-Genesis BSV removed the 4-byte restriction).
- Supports arithmetic, comparison, and bitwise operations.

#### `boolean`

- Two values: `true` and `false`.
- Represented on the stack as `OP_TRUE` (`0x01`) and `OP_FALSE` (`OP_0`, empty byte vector).
- Result type of comparison and logical operations.
- `bigint` values are NOT implicitly convertible to `boolean`. Use explicit comparison: `x !== 0n`.
- **The domain is enforced on-chain, not merely declared.** A `boolean` parameter
  of a public method is a witness item the spender writes, so the compiler emits
  a domain check at method entry, before any of the body runs:

  ```
  OP_DUP OP_0 OP_EQUAL OP_SWAP OP_1 OP_EQUAL OP_BOOLOR OP_VERIFY
  ```

  applied to a copy of the parameter. `OP_EQUAL` is a byte comparison, so the
  only two accepted encodings are the empty item and `{0x01}`; a non-minimal
  `{0x00}`, a `-1`, or any other value aborts the script. Without it a spender
  could push `OP_2`, which is equal to neither `true` nor `false`, and an
  exhaustive-looking `=== true` / `=== false` split would take NEITHER arm — so
  every check inside both arms would be skipped. The gate costs 9 bytes per
  parameter (10 or 11 when the parameter is not on top of the entry stack) and
  is emitted once, at the unlocking boundary; private helpers inherit it,
  because their arguments come from an already-gated caller.
- The gate deliberately does NOT canonicalise with `OP_0NOTEQUAL`. Mapping every
  truthy value onto `true` would make `OP_2` take the `=== true` arm, which is
  not the contract the author wrote.

#### `ByteString`

- Immutable sequence of bytes.
- No character encoding semantics -- purely binary data.
- Constructed via `toByteString('hex...')`.
- Supports concatenation (`+` operator maps to `OP_CAT`), slicing (via built-in functions `split(data, index)`, `left(data, len)`, `right(data, len)`, `substr(data, start, len)`), and length (`len()`).
- `data[i]` reads the byte at index `i` as an unsigned `bigint`; the script fails when there is none. A byte cannot be assigned.

### 2.2 Domain Types

Domain types are members of the `ByteString` family, distinguished by the size each
one documents. The type checker does not check these sizes (see §6.1, "Declared sizes
are not checked by the type checker"), and assignment inside the family is permitted in
both directions — a domain type where a `ByteString` is expected, and a `ByteString`
where a domain type is expected. The sizes ARE enforced on-chain at exactly two
boundaries where a value enters a script from outside: a public method's parameters
(see "Fixed-width parameters" below) and a mutable state field being written into a
continuation (N-045).

| Type       | Size (bytes) | Description                                  |
|------------|-------------|----------------------------------------------|
| `PubKey`   | 33          | Compressed secp256k1 public key              |
| `Sig`      | 71-73       | DER-encoded ECDSA signature + sighash byte   |
| `Sha256`   | 32          | SHA-256 digest                               |
| `Ripemd160`| 20          | RIPEMD-160 digest                            |
| `Addr`     | 20          | Bitcoin address (= RIPEMD-160 of SHA-256 of pubkey) |
| `SigHashPreimage` | variable | Serialized sighash preimage for OP_PUSH_TX |
| `Point`    | 64          | secp256k1 elliptic curve point (affine coordinates) |
| `P256Point`| 64          | NIST P-256 curve point (same affine layout as `Point`) |
| `P384Point`| 96          | NIST P-384 curve point (x[48] \|\| y[48], big-endian) |

#### Fixed-width parameters

A public method's parameters are witness items the spender writes, so a fixed-width
parameter could otherwise carry any number of bytes. A value spliced into a script
(`cat` into `addRawOutput`, a state write, the change output) would then carry the
surplus bytes with it, opcodes included (#180). The compiler therefore emits a width
check at method entry, before any of the body runs, applied to a copy of the
parameter:

```
<copy of param> OP_SIZE <width> OP_NUMEQUALVERIFY OP_DROP
```

The gated types and widths are `Point` 64, `P256Point` 64, `P384Point` 96, `Sha256`
32, `Ripemd160` 20, `Addr` 20 and `PubKey` 33. The gate costs 6 bytes when the
parameter is at depth 0 or 1 of the entry stack (`OP_DUP` / `OP_OVER`), 7 at depth
2-16 (`<d> OP_PICK`), and is emitted once per gated parameter, in declaration order together
with the `boolean` gate. Private helpers inherit it, because their arguments come
from an already-gated caller.

Two exceptions:

- **`PubKey` whose value is only verified.** A `PubKey` parameter is NOT gated when
  every use of its value, in the method and in any private helper it is passed to, is
  an argument of `checkSig`, `checkMultiSig` or `hash160` (directly, through a local
  alias, or inside the array literal handed to `checkMultiSig`). Those built-ins
  consume the key without copying its bytes anywhere, and the exemption keeps a plain
  P2PKH (`assert(hash160(pubKey) === this.pkh); assert(checkSig(sig, pubKey));`) on its
  standard `OP_DUP OP_HASH160 <pkh> OP_EQUALVERIFY OP_CHECKSIG` template. Any other
  use (`cat`, a comparison, an output, a state write, another built-in) makes the
  parameter gated at exactly 33 bytes. An unused `PubKey` parameter is not gated.

  `asm()` with `in_arity` above 0 takes its operands by stack position, so any of
  them may be a key: when the method, or a private helper it calls, contains one,
  every `PubKey` parameter of the method is gated.

  The analysis is deliberately conservative (fail closed), so it gates some keys
  that only ever reach a signature check:
  - a key that leaves a body as its VALUE -- the result of an `if`/ternary arm
    (`pick ? a : b`), or a private helper's return value (`return k`) -- counts as
    another use, even if the selected value then only reaches `checkSig`;
  - a key reached through a local that branch merges re-bind into an alias cycle
    counts as another use.
  Pass the key to `checkSig` directly (`pick ? checkSig(sig, a) : checkSig(sig, b)`)
  to keep it ungated.
- **`Sig` is never gated.** A DER signature is variable-width (and the empty
  signature is a valid "no" vote under NULLFAIL).

The compiler-injected `_changePKH` of a stateful method is a public `Ripemd160`
parameter, so it is gated at 20 bytes like any other (#213): without the gate a
spender could extend it so the covenant's change output serialised as the change
output followed by an extra output of the spender's choosing.

Every tier implements this rule in one function (`paramNeedsWidthGate` in the TS
reference), over the ANF IR, so `--ir` inputs get identical gates; the Lean model
mirrors it in `runar-verification/RunarVerification/Pipeline.lean` (`paramWidthGate?`).

#### Point Encoding

The `Point` type represents a secp256k1 elliptic curve point as 64 bytes of raw coordinate data:

- Bytes 0-31: x-coordinate, 32 bytes, big-endian unsigned integer
- Bytes 32-63: y-coordinate, 32 bytes, big-endian unsigned integer
- No prefix byte (unlike compressed public keys which have a 02/03 prefix)

Both coordinates are elements of the secp256k1 field `F_p` where `p = 2^256 - 2^32 - 977`. A valid point satisfies the curve equation `y^2 === x^3 + 7 (mod p)`.

The `Point` type is distinct from `PubKey` (33-byte compressed format). Use `ecEncodeCompressed(p)` to convert a `Point` to a compressed `PubKey`-compatible `ByteString`.

#### Subtyping Rule

```
         ByteString
        /    |    \     \       \          \         \
    PubKey  Sig  Sha256  Ripemd160  Addr  SigHashPreimage  Point

    T <: ByteString    for all domain types T
    T <: T             reflexivity
```

A domain type value can be **widened** to `ByteString` implicitly. The type checker also accepts `ByteString` where a domain type is expected (bidirectional compatibility), as well as cross-subtype assignments within the `ByteString` family (e.g., `PubKey` assignable to `Sig`). This permissive approach simplifies common patterns like passing concatenation results or hash outputs to domain-typed parameters.

```typescript
const addr: Addr = hash160(pubKey);            // OK: hash160 returns Ripemd160, compatible with Addr
const bs: ByteString = addr;                   // OK: widening
const addr2: Addr = bs;                        // OK: bidirectional compatibility
const h: Ripemd160 = addr;                     // OK: cross-subtype within ByteString family
```

The same bidirectional compatibility applies to the `bigint` family: `RabinSig` and `RabinPubKey` are mutually compatible with each other and with `bigint`.

### 2.3 Rabin Types

These are subtypes of `bigint` used for Rabin signature verification:

| Type         | Underlying | Description              |
|--------------|-----------|--------------------------|
| `RabinSig`   | `bigint`  | Rabin signature value    |
| `RabinPubKey`| `bigint`  | Rabin public key         |

```
       bigint
      /      \
  RabinSig  RabinPubKey
```

The same subtyping rules apply: `RabinSig <: bigint` and `RabinPubKey <: bigint`.

### 2.4 FixedArray<T, N>

```
FixedArray<T, N>    where T : Type, N : positive integer literal
```

- `N` MUST be a compile-time constant positive integer literal.
- All elements have the same type `T`.
- `T` can be any Rúnar type, including another `FixedArray` (for multi-dimensional arrays).
- Index access is bounds-checked at compile time where possible.
- On the Bitcoin Script stack, a `FixedArray<T, N>` is represented as N consecutive stack items.

#### Operations

| Operation | Syntax | Result Type |
|---|---|---|
| Index read | `arr[i]` | `T` |
| Index write | `arr[i] = val` | `void` |

There is no length operation. A `FixedArray` local or parameter is rejected, and the elements of an array returned by a
private method cannot be read, so keep arrays in contract properties.

#### Example

```typescript
// inside a stateful contract (in a stateless one, declare `readonly limits`)
limits: FixedArray<bigint, 3> = [10n, 20n, 30n];   // property

public check(x: bigint) {
  assert(x < this.limits[0n]);
}
```

---

## 3. Type Inference

Rúnar supports limited type inference via TypeScript's inference rules:

### 3.1 Variable Declaration Inference

When a variable declaration includes an initializer, the type annotation may be omitted:

```typescript
const x = 42n;                    // inferred: bigint
const flag = true;                // inferred: boolean
const h = sha256(data);           // inferred: Sha256
let result = checkSig(sig, pk);   // inferred: boolean
```

### 3.2 Inference Rules

```
                    Literal Typing
    ──────────────────────────────────────────
    42n : bigint
    true : boolean
    false : boolean
    toByteString('ab') : ByteString

                    Variable Declaration
    e : T
    ─────────────────────────────────────
    const x = e    ⊢  x : T
    let x = e      ⊢  x : T

                    Variable with Annotation
    e : S    S <: T
    ─────────────────────────────────────
    const x: T = e    ⊢  x : T

                    Binary Arithmetic
    e1 : bigint    e2 : bigint    op ∈ {+, -, *, /, %}
    ─────────────────────────────────────────────────
    e1 op e2 : bigint

                    Equality
    e1 : T    e2 : S    (T <: S or S <: T)    op ∈ {==, ===, !=, !==}
    ─────────────────────────────────────────────────────────────────
    e1 op e2 : boolean

                    Relational
    e1 : bigint    e2 : bigint    op ∈ {<, <=, >, >=}
    ─────────────────────────────────────────────────
    e1 op e2 : boolean

                    Shift
    e1 : bigint    e2 : bigint    op ∈ {<<, >>}
    ───────────────────────────────────────────
    e1 op e2 : bigint

                    Bitwise (numeric)
    e1 : bigint    e2 : bigint    op ∈ {&, |, ^}
    ────────────────────────────────────────────
    e1 op e2 : bigint

                    Bitwise (bytes)
    e1 : ByteString    e2 : ByteString    op ∈ {&, |, ^}
    ────────────────────────────────────────────────────
    e1 op e2 : ByteString

                    Bitwise Complement
    e : bigint
    ──────────────
    ~e : bigint

    e : ByteString
    ──────────────────
    ~e : ByteString

                    Logical
    e1 : boolean    e2 : boolean    op ∈ {&&, ||}
    ──────────────────────────────────────────────
    e1 op e2 : boolean

                    Negation
    e : boolean
    ─────────────
    !e : boolean

                    Arithmetic Negation
    e : bigint
    ──────────────
    -e : bigint

                    Ternary
    e_cond : boolean    e_then : T    e_else : T
    ──────────────────────────────────────────────
    e_cond ? e_then : e_else : T

                    ByteString Concatenation
    e1 : ByteString    e2 : ByteString
    ─────────────────────────────────────
    e1 + e2 : ByteString

                    Index
    e : FixedArray<T, N>    i : bigint
    ──────────────────────────────────
    e[i] : T

    e : ByteString    i : bigint
    ────────────────────────────
    e[i] : bigint
```

### 3.3 Overloaded `+` Operator

The `+` operator is overloaded:

| Left Type | Right Type | Result Type | Script Opcode |
|---|---|---|---|
| `bigint` | `bigint` | `bigint` | `OP_ADD` |
| `ByteString` | `ByteString` | `ByteString` | `OP_CAT` |

Mixing `bigint` and `ByteString` with `+` is a **compile-time error**.

---

## 4. Affine Type Rules for UTXO Safety

Rúnar enforces affine type discipline on certain values to prevent common smart contract bugs.

### 4.1 Motivation

In the UTXO model, a coin can only be spent once. If a contract's logic allows a value to be "duplicated" at the semantic level without proper checks, it may lead to double-spend vulnerabilities or unintended script behavior.

### 4.2 Affine Values

The following types are treated as **affine**:

| Type | Rule |
|---|---|
| `SigHashPreimage` | A `SigHashPreimage` parameter of a public method must be passed to `checkPreimage()` **exactly once**: at most once (affine), and on every path through the method as an asserted condition, `assert(checkPreimage(p))` (see 4.3) |
| `Sig` | May be consumed at most once; should be verified, not duplicated |

An unchecked preimage is a byte string the spender chose: every field an
extractor (`extractAmount`, `extractOutputHash`, ...) reads from it is
attacker-controlled. Requiring the check on every path closes that hole; the
at-most-once half keeps a second `checkPreimage` from being emitted.

### 4.3 Affine Rules

```
                    Affine Use
    x : T_affine    x is live
    ──────────────────────────
    use(x)  ⊢  x is consumed

                    No Duplication
    x : T_affine    x is consumed
    ──────────────────────────────
    use(x)  ⊢  ERROR: value already consumed

                    Conditional Consumption
    x : T_affine
    if (cond) { use(x) } else { use(x) }
    ──────────────────────────────────────
    OK: x consumed in both branches exactly once

                    Preimage Checked On Every Path
    p : SigHashPreimage, a parameter of a public method m
    some path through m does not assert checkPreimage(p)
    ─────────────────────────────────────────────────────
    ERROR: public method 'm' must assert checkPreimage(p) on every path
```

"Asserts `checkPreimage(p)`" is a must-analysis over the method body. A call
`checkPreimage(x)` checks `p` only when it is the asserted condition of an
`assert(...)`: the whole condition, or any conjunct of the top-level `&&`
chain inside it (`assert(checkPreimage(p))`,
`assert(flag && checkPreimage(p) && other)`), with `x` either `p` or a local
alias of it (`const q = p; assert(checkPreimage(q))`). `p` is also checked by
a call to a private method that itself checks that parameter on every path.
Nothing else checks `p`, because nothing else makes the spend fail when the
preimage is not the transaction's:

- a discarded call (`checkPreimage(p);`) or one bound to a local
  (`const ok = checkPreimage(p); assert(ok);`);
- a negated, compared, `||`-ed or ternary-wrapped call
  (`assert(!checkPreimage(p))`, `assert(checkPreimage(p) === true)`,
  `assert(checkPreimage(p) || flag)`, `assert(c ? checkPreimage(p) : true)`);
- a call used as an `if` or ternary condition;
- a call returned from a helper (`return checkPreimage(p);`), even when the
  caller asserts the helper's result.

A construct checks `p` only when every execution of it does:

- an `if` checks `p` only if both arms do; an `if` without `else` checks nothing;
- a ternary `c ? a : b` checks `p` only if both `a` and `b` do;
- outside the asserted `&&` chain above, the right operand of `&&` / `||`
  checks nothing (it may be short-circuited); inside it every conjunct
  counts, since a short-circuited conjunct fails the assert anyway;
- a `for` loop body checks nothing (the bound may be zero);
- a `return` ends its path: a private method checks `p` only if every
  `return` in it (including one inside a loop or a nested `if`) and its
  fall-through end are each reached after the check. An `if` arm that returns
  drops out of the join after that `if`. (A `return` that is not in tail
  position, such as one inside a loop, is itself a compile error:
  `spec/semantics.md` §4.6.)

The rule applies to every parameter of type `SigHashPreimage` on a public
method, stateless or stateful. The implicit `txPreimage` of a
`StatefulSmartContract` is not a parameter at this stage; the compiler injects
its `checkPreimage`. A `Sig` that is never consumed is not an error.

A *use* of an affine `x` is `x` reaching a consuming argument: the first
argument of `checkSig` or `checkMultiSig`, the argument of `checkPreimage`, or
a parameter a private method consumes. The value is traced through each
element of an array literal (`checkMultiSig([s, s], ..)` uses `s` twice),
through a ternary (`c ? s : s` uses `s` once; `c ? s : t` uses both), through
`toByteString(x)`, and through a local initialised from any of these whatever
its declared type (`const b: ByteString = s; checkSig(b, ..)` uses `s`). Such
a local follows lexical scope like any other: a same-named local declared in a
sibling `if` arm, or after the block, is a different variable, and an inner
local that shadows it hides it only until its block ends.

Conservative refusals. Two shapes are refused although each `Sig` in them is
used once on every path:

- a ternary uses *every* value either arm can yield, so
  `checkSig(c ? s : t, a); checkSig(c ? t : s, b)` is refused. Proving it safe
  needs a path-sensitive rule (two different conditions could select the same
  `Sig` twice), which the checker does not have;
- a consuming call in both arms of a ternary *expression*,
  `assert(c ? checkSig(s, a) : checkSig(s, b))`, is refused, while the `if`/
  `else` statement with the same calls is accepted (Conditional Consumption
  above).

Known limitation: the checker does not yet trace the value through

- an assignment after the declaration (`b = s`);
- a private-method parameter declared `ByteString`;
- a private method that returns its affine parameter
  (`checkSig(this.id(s), a); checkSig(s, b)` with
  `private id(x: Sig): Sig { return x; }`);
- a builtin that copies its bytes (`cat(s, ..)`).

A second use through one of these is not reported, although it is still a
double use.

Two other places a preimage could sit are refused outright, so no unchecked
preimage reaches an extractor through them:

- **Any property holding a `SigHashPreimage`**, readonly or mutable (scalar,
  or a `FixedArray` of any nesting depth whose element is `SigHashPreimage`),
  in a stateless or a stateful contract, is a validate error at its
  declaration, on every surface:

  ```
  property '<name>' cannot hold a SigHashPreimage: a preimage stored in a property was fixed before the spending transaction existed, so it can never pass checkPreimage() and every field an extractor reads from it is unverified
  ```

  A readonly property is a constant in the locking script, and a sighash
  preimage commits to the `scriptCode` and outpoint of the very output that
  carries that script, so no preimage fixed there can ever be the spending
  transaction's. A mutable state field was written by an earlier spend and
  describes that earlier transaction; the spending transaction's own
  preimage cannot be stored in the output it spends either. Either way
  `checkPreimage(this.p)` is unsatisfiable, and without it every field an
  extractor reads from `this.p` is unverified. Take the preimage as a method
  parameter and `assert(checkPreimage(p))` instead. The implicit `txPreimage`
  of a `StatefulSmartContract` is not a declared property and is unaffected.
- **A Rust-DSL `tx_preimage` field in a contract that resolves to stateless**
  (`#[runar::contract]` with no other mutable field, or
  `#[runar::unsafe_contract]`) is refused by the parser:

  ```
  a stateless contract cannot declare tx_preimage: nothing checks it against the spending transaction, so every field read from it is unverified; use #[runar::stateful_contract], or take the preimage as a method parameter and assert!(check_preimage(&preimage))
  ```

  In the Rust DSL a `tx_preimage` field is the spelling of the implicit
  `txPreimage` of a stateful contract, checked at every public method's
  entry. The field itself never makes a contract stateful; a stateful
  contract (`#[runar::stateful_contract]`, or `#[runar::contract]` with
  another mutable field) keeps it as the implicit, auto-checked preimage.
- **A `FixedArray<SigHashPreimage, N>` method parameter** is refused by the
  validator like every `FixedArray` method parameter (each tier words that
  diagnostic itself).

**Extractors read only a checked preimage (D14).** `ByteString` and
`SigHashPreimage` are mutually assignable, so the declared type of an
extractor's argument proves nothing: `spend(x: ByteString) {
assert(extractAmount(x) >= this.n) }` used to compile in every tier with `x`
never checked against the transaction. The rule is therefore on provenance,
not type. Inside a method, a *checked preimage* is:

- a `SigHashPreimage` parameter of that method (a public method's is checked
  on every path by the rule above; a private method's by the call-site rule
  below);
- a local declared from a checked preimage and never assigned
  (`const q = p`), exactly as the rule above treats aliases;
- in a `StatefulSmartContract`, the implicit `txPreimage` (`this.txPreimage`,
  `ctx.txPreimage`), whose `checkPreimage` the compiler injects.

Nothing in a constructor counts. The argument of every preimage extractor
(`extractVersion`, `extractHashPrevouts`, `extractHashSequence`,
`extractOutpoint`, `extractInputIndex`, `extractScriptCode`, `extractAmount`,
`extractSequence`, `extractOutputHash`, `extractOutputs`, `extractLocktime`,
`extractSigHashType`), and every argument passed to a private method's
`SigHashPreimage` parameter, must be a checked preimage. Anything else is a
type error: a `ByteString` parameter or property (even one passed to
`checkPreimage`), a laundering local (`const p: SigHashPreimage = x`), a
helper's return value, a ternary. The diagnostic names the extractor or the
private method:

```
extractAmount() needs a checked SigHashPreimage: its argument must be a SigHashPreimage parameter (one a public method must assert with checkPreimage()) or the implicit txPreimage of a StatefulSmartContract; any other value is not bound to the spending transaction, so every field an extractor reads from it is unverified
```

`extractPrevOutputScript(index, expectedHash)` is not a preimage extractor. It
reads no input and no preimage: it asserts that a spender-supplied witness
hashes to `expectedHash` and returns that witness. `index` only names the
witness parameter (`spec/grammar.md`, "Intent intrinsics").

**The IR path (D15).** `--ir` / `compileFromANF` skip validate and typecheck,
so every tier's IR loader re-derives these rules from the ANF: a property
typed `SigHashPreimage` is refused with the property diagnostic above; every
`SigHashPreimage` parameter of a public method must be checked on every path
(an `assert` of a `check_preimage` of it, an `&&`-lowered `if` whose other arm
is the constant `false`, an `if` both of whose arms check it, or a top-level
call to a private method that checks it; a loop body checks nothing), with
the GK-GAP-010 diagnostic; and every extractor argument, and every argument
passed to a private method's `SigHashPreimage` parameter, must resolve
through `@ref:` aliases of names bound once to a `load_param` of a
`SigHashPreimage` parameter of that method (or, in a private method of a
program whose every public method declares `txPreimage: SigHashPreimage`, to
the implicit `txPreimage`), with the D14 diagnostic. ANF carries no
source-level type, so a hand-written IR that declares a parameter
`SigHashPreimage` is taken at its word, and then must check it; a check the
lowering placed where this analysis does not look (only inside a loop body,
or in a multi-result `if`) is refused on the IR path even where the source
compiler accepts it.

### 4.4 Practical Impact

```typescript
public unlock(sig: Sig, pubKey: PubKey, preimage: SigHashPreimage): void {
    // preimage must be checked exactly once, on every path:
    assert(checkPreimage(preimage));  // consumes preimage

    // This would be an error:
    // assert(checkPreimage(preimage));  // ERROR: preimage already consumed

    assert(checkSig(sig, pubKey));  // consumes sig
}

public read(preimage: SigHashPreimage): void {
    // ERROR: public method 'read' must assert checkPreimage(preimage) on
    // every path
    assert(extractAmount(preimage) > 0n);
}
```

---

## 5. Property Types

### 5.1 Readonly Properties (Immutable)

```typescript
readonly pubKeyHash: Addr;
```

- Set once in the constructor.
- Cannot be reassigned in any method.
- Embedded directly into the locking script as push data.
- The compiler may inline the value at all use sites.

### 5.2 Mutable Properties (Stateful)

```typescript
counter: bigint;
```

- Initialized in the constructor.
- Can be reassigned in public methods via `this.counter = newValue`.
- Changes are propagated using the **OP_PUSH_TX** pattern: the new state is encoded in the output script of the spending transaction, and `checkPreimage` verifies that the transaction output matches.
- The compiler generates state serialization/deserialization code.

### 5.3 State Serialization

For stateful contracts, the compiler generates a locking script with state data appended after an `OP_RETURN` separator:

```
<code_part> OP_RETURN <field_0> <field_1> ... <field_n>
```

The `OP_RETURN` terminates script execution so the state fields are never executed as opcodes. When a stateful method executes, it:

1. Reads current state from the sighash preimage (which includes the full scriptCode with the state data).
2. Executes the method logic, potentially modifying state properties.
3. Constructs the new locking script with `<code_part> OP_RETURN <updated_fields>`.
4. Verifies (via `checkPreimage`) that the transaction output contains the new locking script.

---

## 6. Type Compatibility

### 6.1 Assignment Compatibility

A value of type `S` is assignable to a target of type `T` if:

1. `S` and `T` are the same type, OR
2. `S` and `T` are both in the `ByteString` family (`ByteString` itself and every
   domain type in §2.2), in either direction, OR
3. `S` and `T` are both in the `bigint` family (`bigint`, `RabinSig`,
   `RabinPubKey`), in either direction.

Rules 2 and 3 are **mutual**, not the one-way widening the subtyping arrows in
§2.2 suggest: `ByteString` is assignable to `Addr`, `Ripemd160` is assignable to
`Sha256`, and `bigint` is assignable to `RabinSig`. Cross-FAMILY assignment stays
a compile-time error — `bigint` never reaches a `ByteString` slot and vice versa.

#### Declared sizes are not checked by the type checker

Neither rule consults the byte lengths in §2.2. A 1-byte value annotated `Sha256`
is assignable to a `PubKey`, and no tier verifies at compile time that either value
has its documented size, nor at runtime for a value computed inside the script. (The
two boundaries where a value enters from outside, public-method parameters and state
writes, ARE width-checked on-chain; see §2.2, "Fixed-width parameters".) This is
deliberate, and it follows from
what Script can represent: every domain type is the same stack item as a
`ByteString` holding the same bytes, so a narrowing rule could only reject source
— it could never make an emitted script safer. The lengths that reach domain-typed
slots also come mostly from `split()` halves, `OP_CAT` results, preimage extractors
and hash builtins, where the length is not statically knowable at all.

A contract that needs a length guarantee states it in code, where it survives to
the chain: `assert(len(pk) === 33n)` emits `OP_SIZE` and fails the script; the
annotation emits nothing.

`conformance/subtype-parity/FamilyWidening.runar.ts` gates the lattice and
`conformance/subtype-parity/DomainTypeLength.runar.ts` gates the size property —
both require all seven tiers to accept and to emit byte-identical script.

### 6.2 Equality Compatibility

Two values can be compared with `==` / `===` / `!=` / `!==` if:

- They have the same type, OR
- One is a subtype of the other.

Comparing `bigint` with `ByteString` is a **compile-time error**.

### 6.3 Comparison Compatibility

The relational operators `<`, `<=`, `>`, `>=` are only defined for:

- `bigint` compared with `bigint`.

Using relational operators on `ByteString` or domain types is a **compile-time error**.

---

## 7. Type Checking Algorithm

The Rúnar type checker operates in the following phases:

### Phase 1: Declaration Collection

- Collect all property declarations and their types.
- Collect all method signatures (parameters, return types, visibility).
- Verify one class extending `SmartContract`.

### Phase 2: Constructor Checking

- Verify `super()` call is first.
- Verify all properties are assigned.
- Type-check all expressions in the constructor body.

### Phase 3: Method Body Checking

For each method:

1. Build the type environment: `{ this: ContractType, params..., locals... }`.
2. Type-check each statement.
3. For public methods: verify the last statement is `assert(...)`.
4. For private methods: verify the return type matches the declared type.
5. Verify affine values are properly consumed.

### Phase 4: Whole-Program Checks

- Verify no recursion (build call graph, check for cycles).
- Verify all for-loop bounds are compile-time constants.
- Verify total unrolled code size is within limits.
- D18: in a public `StatefulSmartContract` method that declares any
  `addOutput` / `addRawOutput` (through private helpers too), refuse a path
  that writes a mutable property (or an element of one) and reaches no
  `addOutput`: the method has no auto-injected continuation, so the write would
  be dropped (docs/language-reference.md, "A state write on a path with no
  addOutput"). The `--ir` path re-derives it per path from `update_prop` /
  `add_output` / `add_raw_output`.
- D27: in the same kind of method, refuse a path that writes a mutable property
  after its last `addOutput` (a write no later `addOutput` on the path
  observes): the script commits only the values its `addOutput` calls carry,
  so the write never reaches the chain (docs/language-reference.md, "A state
  write after the last addOutput"). D18 is reported instead when both apply.
- F-0163: in the same kind of method, refuse a path that declares an
  `addRawOutput` / `addDataOutput` and reaches no `addOutput`: such an output
  names no input, so two UTXOs of the contract could share that output list
  (docs/language-reference.md, "An output list that names no input"). A
  signature check does not exempt it, and neither does any sighash mode. D18 and
  D27 are reported instead when they apply.
- D26: in every public method (stateless or stateful), refuse a path that
  compares a locktime read (`extractLocktime` through locals, helper
  parameters and arithmetic; not `currentBlockHeight()`, which asserts its own
  `< 500000000` pin at every call) against a lower bound without an
  asserted domain pin (`< 500000000n` for heights, `>= 500000000n` for
  timestamps) on the same path (docs/language-reference.md, "A locktime gate
  without a domain pin"). The `--ir` path re-derives it from the ANF. F-0459:
  a path whose assert, branch or failing operation relies on a large locktime in
  any other spelling (`!(lt < H)`, `within`, `max`), or that stores a locktime in
  a property or commits it in an output, is refused the same way; a name or
  property an equality ties to the locktime counts as derived from it.
- #199 (warning only): a `StatefulSmartContract` none of whose public methods is
  terminal or calls `addOutput` / `addRawOutput` can never release its satoshis.

---

## 8. Type Encoding for Script

| Rúnar Type | Script Representation |
|---|---|
| `bigint` | Script number (little-endian sign-magnitude, minimal encoding) |
| `boolean` | `OP_TRUE` (0x01) or `OP_FALSE` (empty); public-method parameters are domain-checked on-chain — see § 2 `boolean` |
| `ByteString` | Raw bytes pushed with appropriate `OP_PUSHDATA` |
| `PubKey` | 33 bytes pushed directly |
| `Sig` | DER bytes pushed directly |
| `Sha256` | 32 bytes pushed directly |
| `Ripemd160` | 20 bytes pushed directly |
| `Addr` | 20 bytes pushed directly |
| `SigHashPreimage` | Variable-length bytes pushed directly |
| `Point` | 64 bytes pushed directly (x[32] \|\| y[32], big-endian) |
| `RabinSig` | Script number |
| `RabinPubKey` | Script number |
| `FixedArray<T,N>` | N consecutive stack items, each encoded as T |

---

## 9. Examples

### 9.1 Simple Types

```typescript
const x: bigint = 42n;                           // OK
const y: boolean = true;                          // OK
const z: ByteString = toByteString('deadbeef');   // OK
const w: bigint = true;                           // ERROR: boolean not assignable to bigint
```

### 9.2 Domain Type Widening

```typescript
function helper(data: ByteString): Sha256 {
    return sha256(data);
}

const pk: PubKey = /* ... */;
const h = helper(pk);  // OK: PubKey widens to ByteString
```

### 9.3 FixedArray

```typescript
import { StatefulSmartContract, assert } from 'runar-lang';
import type { FixedArray } from 'runar-lang';

export class Table extends StatefulSmartContract {
  values: FixedArray<bigint, 3> = [1n, 2n, 3n];
  grid: FixedArray<FixedArray<bigint, 2>, 2> = [[1n, 2n], [3n, 4n]];

  constructor() { super(); }

  public check(sum: bigint) {
    assert(this.values[0n] + this.values[1n] + this.values[2n] === sum);
    assert(this.grid[0n][1n] === 2n);
  }
}
```

### 9.4 Stateful Contract Types

```typescript
export class Counter extends StatefulSmartContract {
    counter: bigint;  // mutable -- state is carried across transactions

    constructor(counter: bigint) {
        super(counter);
        this.counter = counter;
    }

    public increment(amount: bigint): void {
        this.counter += amount;
        // Compiler auto-injects: checkPreimage at entry, state continuation at exit
    }
}
```
