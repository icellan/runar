# Rúnar Language Reference

Rúnar is a strict subset of TypeScript designed for compilation to Bitcoin SV Script. Every Rúnar source file is valid TypeScript -- it type-checks with `tsc` and gets full IDE support -- but only the constructs described in this document are accepted by the Rúnar compiler.

---

## Contract Structure

A Rúnar source file contains exactly one contract class. It extends `SmartContract` (stateless), `StatefulSmartContract` (stateful), or `UnsafeSmartContract` (stateless, plus the raw `asm()` escape hatch — see [Raw script: `UnsafeSmartContract` and `asm()`](#raw-script-unsafesmartcontract-and-asm)):

**Stateless contract** — all properties are `readonly`:

```typescript
import { SmartContract, assert, checkSig } from 'runar-lang';
import type { PubKey, Sig } from 'runar-lang';

class P2PKH extends SmartContract {
  readonly pubKeyHash: Addr;

  constructor(pubKeyHash: Addr) {
    super(pubKeyHash);
    this.pubKeyHash = pubKeyHash;
  }

  public unlock(sig: Sig, pubKey: PubKey) {
    assert(hash160(pubKey) === this.pubKeyHash);
    assert(checkSig(sig, pubKey));
  }
}
```

**Stateful contract** — has mutable properties, state persists across transactions:

```typescript
import { StatefulSmartContract, assert } from 'runar-lang';

class Counter extends StatefulSmartContract {
  count: bigint;  // mutable = stateful

  constructor(count: bigint) {
    super(count);
    this.count = count;
  }

  public increment() {
    this.count++;
  }
}
```

`StatefulSmartContract` automatically handles the OP_PUSH_TX pattern: preimage verification at method entry and state continuation at exit for any method that modifies state. Access preimage fields via `this.txPreimage`.

### Raw script: `UnsafeSmartContract` and `asm()`

`UnsafeSmartContract` is `SmartContract` plus one extra builtin, `asm()`, which
splices verbatim opcode bytes into the emitted script:

```typescript
import { UnsafeSmartContract, asm } from 'runar-lang';

class Anyone extends UnsafeSmartContract {
  constructor() {
    super();
  }

  public unlock() {
    asm({ body: '51', in_arity: 0, out_arity: 1 });   // OP_1
  }
}
```

| Field | Meaning |
|---|---|
| `body` | The opcode bytes, as a hex string (an array form built from opcode helpers is also accepted) |
| `in_arity` | How many stack elements the span consumes |
| `out_arity` | How many it produces |

With a type argument (`bigint`, `boolean` or `ByteString`), `asm()` is an expression whose value is the one element it
leaves: `const x: bigint = asm<bigint>({ body: '52', in_arity: 0, out_arity: 1 });`

**The compiler does not interpret `body`.** It lowers to a `raw_script` IR node
(`spec/ir-format.md` §4.19) that is opaque to every analysis:

- dead-code elimination must not remove it, so it is always emitted;
- the stack model cannot verify `in_arity` / `out_arity` — it trusts them, and a
  wrong number silently corrupts the stack shape of everything after it;
- with `in_arity` above 0 the body may consume any parameter, so every `PubKey`
  parameter of the method is checked to be 33 bytes at entry;
- with `in_arity` above 0 the span pops the top stack slots, and names none of the
  values. With `in_arity: 1` that is the value of the statement right before it.
  With more, each `const` with a computed value holds one slot, and a private
  method leaves its result and nothing else, except the outputs of a span inside
  it. A plain copy (`const v = u;`) holds no slot of its own when `u` is not read
  again: it renames the slot of `u`;
- a slot lasts until the last read of its local. `const z = e + 1n;` as the last
  read of `e` frees its slot, so a span after it does not find `e`. Three locals
  keep a slot that nothing reads any more: one read twice in that last operation
  (`e + e`, `this.k(e, e)`), a `let` that is assigned again without being read
  (the slot of its old value), and one that a loop body never reads (one slot per
  lap). A last read in an arm of an `if` frees the slot on every path, also where
  that arm does not run. The variable of a loop has a slot too, above those of the
  enclosing code, until its last read in the lap or else the end of the lap: a span
  in the body that pops more than the body computed pops it;
- in a method with such a span, a call or an `if` whose value nothing reads is
  refused, unless that value is the output of a span. Write
  `const v = this.k(x);` to pass a returned value to the span, and remove an unread
  local at the end of a private method or an arm;
- in a method with such a span, the arms of an `if` must do the same to the slots
  below them. When a span in one arm leaves an output, the other arm must leave one
  too; when a span in one arm pops a slot of the enclosing code, a span in the other
  must pop the same slot. A missing `else` is an arm that does neither. Anything
  else is refused, because the other path would reach the next span with other
  operands. An arm can leave one output, as its last value: an output below a later
  value of the arm is refused. An `if` whose arms decide the method, with the last
  `assert` or span of the method in each, is exempt;
- the method the span is in, and every private method that one calls, is
  compiled as written: no constant folding, no EC rewrites, no dead-code
  elimination. An EC expression the compiler would rewrite away costs its full
  size there, over 400 KB for `ecMulGen(0n)`; keep such expressions in another
  public method;
- a value the span popped is gone. Reading that local after the span is refused;
- no type information crosses it.

This is the one place where the compiler's guarantees stop and the burden of
stack-shape correctness moves entirely to the contract author. Use it when you
need an opcode sequence the language does not express, and check the result with
`runar debug` or a ScriptVM test rather than by inspection.

### Rules

- One class per file, extending `SmartContract`, `StatefulSmartContract` or `UnsafeSmartContract`.
- No decorators, no generics on the class.
- Imports are restricted to `runar-lang` (or `runar` / `runar/builtins`).

---

## Properties

Properties declare the contract's on-chain state.

### Readonly Properties

```typescript
readonly pubKeyHash: Addr;
```

- Set once in the constructor. Cannot be reassigned.
- Embedded directly in the locking script as push data at deploy time.
- The compiler may inline the value at all use sites.

### Mutable Properties

```typescript
count: bigint;
```

- Initialized in the constructor. Can be reassigned in public methods.
- Changes are propagated across transactions using the OP_PUSH_TX pattern.
- Having any mutable property makes the contract **stateful**. Use `StatefulSmartContract` as the base class.
- **A `bigint` state field is a fixed 8-byte word.** The continuation serializes it as 8-byte sign-magnitude, so it holds values in `(-2^63, 2^63)`. A method that writes a value with `|v| >= 2^63` to a `bigint` state field cannot be spent: the covenant aborts when it serializes the continuation, and every SDK refuses to build it ("does not fit the fixed 8-byte sign-magnitude state word"). A counter that can grow past `2^63 - 1` makes its output unspendable once it gets there; bound it with an `assert` before the write, or keep the value as a `ByteString`. Intermediate `bigint` values inside a method are not limited this way.

### Property Initializers

Properties may have optional initializers at the declaration site:

```typescript
count: bigint = 0n;
readonly active: boolean = true;
```

- Initializers must be literal values (`bigint`, `boolean`, or `ByteString`).
- Properties with initializers do not need to be passed as constructor parameters.
- This reduces constructor bloat when many properties have known defaults.

The equivalent in other formats:

```solidity
// Solidity
int count = 0;
bool immutable active = true;
```

```move
// Move
count: &mut Int = 0,
active: Bool = true,
```

```python
# Python
count: Bigint = 0
active: Readonly[Bool] = True
```

```go
// Go — use a private init() method
func (c *MyContract) init() {
    c.Count = 0
    c.Active = true
}
```

```rust
// Rust — use a private init() method
fn init(&mut self) {
    self.count = 0;
    self.active = true;
}
```

---

## Methods

### Public Methods

Public methods are **spending entry points**. Each corresponds to a path in the locking script.

```typescript
public unlock(sig: Sig, pubKey: PubKey) {
  assert(hash160(pubKey) === this.pubKeyHash);
  assert(checkSig(sig, pubKey));
}
```

- Must return `void`.
- In `SmartContract`, must end with an `assert(...)` call as the final statement. In `StatefulSmartContract`, the compiler auto-injects the final assert.
- Parameters form part of the unlocking script (scriptSig).
- When a contract has multiple public methods, a dispatch table is generated. The unlocking script includes a method index.

### Private Methods

Private methods are **helpers** that are inlined at call sites during compilation.

```typescript
private square(x: bigint): bigint {
  return x * x;
}
```

- May return a value.
- Cannot be called from outside the contract.
- Recursion (direct or mutual) is disallowed.

> **Warning:** do not give a private method the name of a built-in. In `.runar.ts` the compiler refuses the bare call: `checkSig(sig, pk)` in a class with a private `checkSig` does not compile (`Private method 'checkSig' is named like a built-in function, ...`). `this.checkSig(...)` is not refused: it runs your method, so no signature is checked unless the method checks one. A few built-ins (`assert`, `checkPreimage`, `extractPrevOutputScript`, `requireOutputP2PKH`, `continuationAmount`, `currentBlockHeight`, and `toByteString` with a literal) stay the built-in on a bare call, so your method of that name is silently skipped. The other surfaces have their own refusal rules; see [the grammar](../spec/grammar.md).

---

## Types

### Primitive Types

| Type | Description | Script Encoding |
|------|-------------|-----------------|
| `bigint` | Arbitrary-precision integer | Script number (little-endian, sign-magnitude) |
| `boolean` | `true` or `false` | `OP_TRUE` (0x01) or `OP_FALSE` (empty) |

`bigint` literals use the `n` suffix: `0n`, `42n`, `-1n`.

> **Byte order.** All Bitcoin Script numbers are little-endian (sign-magnitude), and hex of contract bytes is in Script order: the number `256n` is `0001`, not `0100`. This rule is about numbers. Fixed-format values keep their own order; a `Point`, for example, is big-endian `x` then `y`.

A `boolean` parameter of a public method arrives from the unlocking script,
where the spender can write any bytes at all. The compiler therefore emits a
domain check at method entry — `OP_DUP OP_0 OP_EQUAL OP_SWAP OP_1 OP_EQUAL
OP_BOOLOR OP_VERIFY` over a copy of the parameter — so the only values that
reach your code are the empty item and `{0x01}`. Anything else aborts the
script. This is what makes `if (b === true) ... else if (b === false) ...`
actually exhaustive on-chain; see `spec/type-system.md` § 2 for why.

### ByteString Types

| Type | Size (bytes) | Description |
|------|-------------|-------------|
| `ByteString` | variable | Raw immutable byte sequence |
| `PubKey` | 33 | Compressed secp256k1 public key |
| `Sig` | 71-73 | DER-encoded ECDSA signature + sighash byte |
| `Sha256` | 32 | SHA-256 digest |
| `Ripemd160` | 20 | RIPEMD-160 digest |
| `Addr` | 20 | Bitcoin address (hash160 of pubkey) |
| `SigHashPreimage` | variable | Transaction sighash preimage for OP_PUSH_TX. Not allowed as a property, readonly or mutable (see `checkPreimage`) |
| `Point` | 64 | secp256k1 elliptic curve point (x[32] \|\| y[32], big-endian) |

All domain types (`PubKey`, `Sig`, `Point`, etc.) are representational subtypes of `ByteString` — they share the same runtime encoding as raw bytes. The type checker does not enforce their sizes and accepts assignment in both directions: a domain type value can be widened to `ByteString`, and a `ByteString` value can be passed where a domain type is expected. Cross-subtype assignment within the `ByteString` family is also accepted (e.g., `Ripemd160` assignable to `Addr`).

**The sizes in the table ARE enforced on-chain where a value enters the script from outside:**

- **Public-method parameters.** Every `Point` (64), `P256Point` (64), `P384Point` (96), `Sha256` (32), `Ripemd160` (20) and `Addr` (20) parameter is width-checked at method entry (`OP_SIZE <width> OP_NUMEQUALVERIFY` on a copy), so an oversized argument aborts the script instead of carrying extra bytes into an output it is spliced into (#180). This includes the compiler-injected `_changePKH` of a stateful method (#213).
- **`PubKey` parameters** get the same 33-byte check UNLESS every use of the key, including inside private helpers it is passed to, is an argument of `checkSig`, `checkMultiSig` or `hash160`. That keeps a plain P2PKH on its standard template; a `PubKey` that is concatenated, compared, written to state or put in an output is checked. The rule is conservative: a key returned from a ternary/`if` arm or a private helper (`checkSig(sig, pick ? a : b)`) is also checked, even though it only reaches `checkSig`; write `pick ? checkSig(sig, a) : checkSig(sig, b)` to keep it unchecked.
- **`Sig` parameters are never checked** (DER signatures are variable-width).
- **Mutable state fields** of a fixed-width type are width-checked before every continuation write (N-045).

A value computed inside the script (a `split()` half, a `cat` result, a preimage field) is not checked; assert its length yourself when it matters, e.g. `assert(len(x) === 32n)`. See `spec/type-system.md` §2.2 ("Fixed-width parameters") for the exact rule and the subtyping rule.

### Rabin Types

| Type | Description | Underlying |
|------|-------------|------------|
| `RabinSig` | Rabin signature value | `bigint` |
| `RabinPubKey` | Rabin public key | `bigint` |

Both are subtypes of `bigint`.

### ByteString index

```typescript
const version: bigint = header[0n];                  // 0 to 255
assert(header[1n] + header[2n] * 256n === expected);
```

- `data[i]` is the unsigned value of the byte at index `i`, a `bigint`. It works on every `ByteString` type (`PubKey`, `Sha256`, `Point`, ...).
- The script fails when there is no byte at `i`: a negative index, or one equal to or greater than the length. This holds for a literal index too; it is not a compile error.
- A byte is read-only. `data[i] = v`, `data[i] += v` and `data[i]++` do not compile.
- For the byte as a `ByteString`, use `substr(data, i, 1n)`.
- `tsc` and editors do not know this rule. They refuse a `bigint` index and give a byte the type `string`. The Rúnar compiler is the one that decides.

In a contract that runs as native code:

| Tier | `data[i]` |
|---|---|
| Python, Ruby, TypeScript | The byte, or an exception where the script fails. |
| Go | A `uint8`; write `runar.Bigint(data[i])`. It panics where the script fails. |
| Zig | A `u8`; write `data[@intCast(i)]`. It panics where the script fails, in Debug and ReleaseSafe builds. |
| Rust, Java | Does not compile natively. Test it with `TestContract`, or with the SDK's ANF interpreter. |

### FixedArray

```typescript
const keys: FixedArray<PubKey, 3> = [pk1, pk2, pk3];
const first: PubKey = keys[0n];
```

- `N` must be a compile-time constant positive integer literal.
- Represented as N consecutive stack items in Script.
- Supports index read (`arr[i]`), index write (`arr[i] = val`), and `.length`.

#### Out-of-range indices

A **literal** index outside `0..N-1` is a compile error, in every tier.

A **runtime** index is not bounds-checked, and this is the one place where
Rúnar's behaviour is not what a TypeScript author expects. Measured on
`FixedArray<bigint, 4> = [10n, 20n, 30n, 40n]`:

| shape | index | result |
|-------|-------|--------|
| read, in an expression (`arr[i] + 0n`) | `0n` | `10n` |
| read, in an expression | `3n` | `40n` |
| read, in an expression | `4n` | **`40n`** — the last element |
| read, in an expression | `99n` | **`40n`** — the last element |

The out-of-range read does not fail. The spend is accepted by the AST
interpreter, by the `@bsv/sdk` ScriptVM, and by the full-consensus
`Spend.validate()` leg, so nothing downstream rejects it either: a contract that
reads past the end silently computes with the last element.

The reason is structural. A runtime-indexed read lowers to a nested ternary
chain, `(i === 0n) ? a0 : ((i === 1n) ? a1 : ... : a{N-1})`, whose terminal arm
is the last slot. An expression cannot run `assert(false)`, so there is nowhere
in the chain to put the refusal.

**Bounds-check runtime indices yourself** when the index can exceed `N-1`:

```typescript
assert(within(i, 0n, 4n));   // then arr[i] is safe
```

Two related behaviours, recorded because they are easy to assume otherwise:

- A runtime-indexed read in *statement* position (the direct right-hand side of
  an assignment, a variable declaration, or an expression statement) lowers to an
  `if`/`else` chain instead, which the compiler can and does terminate with a
  refusal.
- A runtime-indexed **write** out of range does not fail in the AST interpreter
  either — it silently writes nothing. The source comments in
  `03b-expand-fixed-arrays.ts` describe the emitted script's write chain as
  ending in `else { assert(false); }`; that claim is about the Script path and is
  not what the interpreter does.

This is a v1 limitation, not a design goal — `03b-expand-fixed-arrays.ts` calls
the clamping read "wrong" in its own comments. Enforcing it would add a bounds
check to every runtime-indexed read, which moves script bytes, so it is deferred
rather than papered over.

### Disallowed Types

`number`, `string`, `any`, `unknown`, `never`, `null`, `undefined`, `Array<T>`, `T[]`, object types, interfaces, type aliases, union types, `Map`, `Set`, `Promise`, and all standard library types.

---

## Operators

### Arithmetic (operands: `bigint`)

| Operator | Description | Opcode |
|----------|-------------|--------|
| `a + b` | Addition | `OP_ADD` |
| `a - b` | Subtraction | `OP_SUB` |
| `a * b` | Multiplication | `OP_MUL` |
| `a / b` | Truncating division | `OP_DIV` |
| `a % b` | Modulo | `OP_MOD` |

### ByteString Concatenation

| Operator | Description | Opcode |
|----------|-------------|--------|
| `a + b` | Concatenation (both `ByteString`) | `OP_CAT` |

Mixing `bigint` and `ByteString` with `+` is a compile-time error.

### Comparison (operands: `bigint`)

| Operator | Description | Opcode |
|----------|-------------|--------|
| `<` | Less than | `OP_LESSTHAN` |
| `<=` | Less than or equal | `OP_LESSTHANOREQUAL` |
| `>` | Greater than | `OP_GREATERTHAN` |
| `>=` | Greater than or equal | `OP_GREATERTHANOREQUAL` |

### Equality (operands: same type or subtype)

| Operator | Description | Opcode |
|----------|-------------|--------|
| `===` / `==` | Equality | `OP_NUMEQUAL` (bigint) or `OP_EQUAL` (bytes) |
| `!==` / `!=` | Inequality | `OP_NUMEQUAL OP_NOT` (bigint) or `OP_EQUAL OP_NOT` (bytes) |

Both `==` and `===` have identical semantics in Rúnar (no type coercion). The compiler recommends `===`.

### Logical (operands: `boolean`)

| Operator | Description | Opcode |
|----------|-------------|--------|
| `&&` | Logical AND | `OP_IF` / `OP_ELSE` / `OP_ENDIF` |
| `\|\|` | Logical OR | `OP_IF` / `OP_ELSE` / `OP_ENDIF` |

**These short-circuit**, exactly as in TypeScript: the right operand is evaluated only when the left does not already decide the result. `a && b` lowers as `a ? b : false` and `a || b` as `a ? true : b`, which become real branches, so the skipped operand's opcodes never run.

This matters because skipping is not merely an optimisation here -- an operand that *would* have run can abort the whole script. Division by zero, an out-of-range `substr` and an undersized `num2bin` all fail on-chain, so the ordinary guard idiom depends on the left operand actually preventing the right from executing:

```typescript
assert(d === 0n || (100n / d) > 1n);          // safe: no division when d == 0
assert(len(b) < 4n || substr(b, 4n, 1n) === tail);  // safe: no split when too short
```

The cost is size: a branch is larger than the single `OP_BOOLAND` / `OP_BOOLOR` byte these used to compile to. If you need the cheap form and both operands are provably total, compute them into locals first and combine the results.

### Bitwise (operands: `bigint` or `ByteString`)

| Operator | Description | Opcode |
|----------|-------------|--------|
| `a & b` | Bitwise AND | `OP_AND` |
| `a \| b` | Bitwise OR | `OP_OR` |
| `a ^ b` | Bitwise XOR | `OP_XOR` |
| `~a` | Bitwise NOT | `OP_INVERT` |

Bitwise operators work on both `bigint` and `ByteString` operands. When both operands are `ByteString` (or a ByteString subtype), the result is `ByteString`. When both are `bigint`, the result is `bigint`. Mixing `bigint` and `ByteString` is a compile-time error. For `ByteString` operands, both values must have equal length at runtime.

### Shift (operands: `bigint`)

| Operator | Description | Opcode |
|----------|-------------|--------|
| `a << b` | Left shift | `OP_LSHIFT` |
| `a >> b` | Right shift | `OP_RSHIFT` |

> **Warning: byte-array semantics.** In the BSV runtime (`@bsv/sdk` v2.0.5), `OP_LSHIFT` and `OP_RSHIFT` operate on **raw byte arrays** (big-endian unsigned shift), not on script numbers. They preserve the input byte length. This means that for multi-byte script numbers (which use sign-magnitude little-endian encoding), the result of `OP_RSHIFT` may differ from the expected arithmetic right-shift. If you need numeric right-shift behaviour, prefer `a / pow(2n, b)` (which compiles to `OP_DIV`-based sequences) instead of `a >> b`. The numeric variant `OP_RSHIFTNUM` (opcode 0xb7) arrived with the BSV Chronicle upgrade, live on mainnet since block 943,816 (7 April 2026); it is not reachable from the `>>` operator, but the EC, NIST P-256/P-384 and Merkle primitives emit it internally — see [Chronicle Opcode Policy](./chronicle-opcode-policy.md).

### Unary

| Operator | Description | Opcode |
|----------|-------------|--------|
| `!a` | Logical NOT (boolean) | `OP_NOT` |
| `-a` | Arithmetic negation (bigint) | `OP_NEGATE` |

### Ternary

```typescript
const x = cond ? a : b;
```

Compiles to `OP_IF <a> OP_ELSE <b> OP_ENDIF`. Both branches must produce the same stack depth.

---

## Statements

### Variable Declarations

```typescript
const x: bigint = 42n;   // immutable
let y = hash160(pubKey);  // mutable, type inferred
```

Type annotations can be omitted when an initializer is present (the type is inferred).

**One variable per statement.** A comma-separated declaration list is a
compile-time error, both on its own line and in a `for` initializer:

```typescript
let a: bigint = 1n, b: bigint = 2n;              // error
for (let i: bigint = 0n, k: bigint = f(); ; ) {} // error
```

This is a spending-condition rule, not a style preference. Every declarator
after the first used to be discarded before the AST was built, and what is lost
is not always a value -- a private helper carrying the contract's guard, called
from a for-initializer's second declarator, compiled to byte-identical output to
the same loop with the declarator deleted, and the guard was simply absent from
the locking script. The dropped name is never referenced again, so nothing
downstream catches it as an undeclared variable. Split the declarations.

### Assignment

```typescript
y = 100n;              // reassign a let variable
this.count = newCount; // update a mutable property
arr[0n] = newVal;      // update a FixedArray element
```

Assigning to a `const` variable or a `readonly` property is a compile-time error.

### If / Else

```typescript
if (amount > threshold) {
  // ...
} else if (amount === 0n) {
  // ...
} else {
  // ...
}
```

### Bounded For Loops

```typescript
for (let i: bigint = 0n; i < 10n; i++) {
  // loop body
}
```

- The bound (right side of the comparison) must be a compile-time constant.
- The **left** side of the comparison must be the loop variable itself.
  The reversed spelling is accepted and means the same loop: `10n > i` is
  read as `i < 10n`, `10n >= i` as `i <= 10n`, `0n < i` as `i > 0n` and
  `0n <= i` as `i >= 0n`. Every compiler rewrites it to that form before
  checking the rules below, on every input format (N-115).
- Only simple increment (`++`) or decrement (`--`) is allowed, and the
  comparison direction must agree with it (`<`/`<=` with `++`, `>`/`>=` with
  `--`).
- Loops are unrolled at compile time -- there are no runtime loops in Bitcoin Script.
- **A computed left-hand side is rejected, and the reason is spending
  conditions rather than style.** The unroll binds the iterator as
  `start + k*step` and takes the trip count from the bound alone, so

  ```typescript
  for (let i: bigint = 0n; i + 1n < 2n; i++) { /* ... */ }
  ```

  runs ONCE if you read it as TypeScript and TWICE in the emitted script. A
  contract whose first lap checks a signature and whose second lap overwrites
  that result spends on an EMPTY signature -- measured through `@bsv/sdk`
  `Spend.validate()`. Testing anything but the iterator (`j < 3n` where the
  iterator is `i`) is rejected for the same reason. Write the bound you mean:
  `i < 1n`.
- **Output intrinsics may not appear in a loop body.** `this.addOutput`,
  `this.addRawOutput` and `this.addDataOutput` are rejected inside a loop --
  directly, nested in an `if`, or reached through a private helper called
  there. The loop body lowers into its own scope whose declared outputs never
  reach the method's output list, so the state continuation would commit to
  fewer outputs than the transaction actually creates: a covenant no shipped
  SDK can spend, whose successor is permanently unspendable. Declare the
  outputs at the method's top level instead. Reading state written in a loop
  and declaring the output afterwards is fine:

  ```typescript
  let total: bigint = 0n;
  for (let i: bigint = 0n; i < 3n; i++) {
    total = total + i;
  }
  this.addOutput(1000n, total);   // OK -- outside the loop
  ```

### Assert

```typescript
assert(condition);            // fails the script if condition is false
assert(condition, "message"); // message is stripped at compile time; TestContract reports it when the assert fails
```

The message must be a string literal. The compiler refuses any other second argument, because a check written there would not be in the script.

`assert` compiles to `OP_VERIFY` (or the condition is left on the stack if it is the final statement).

A comparison without `assert` checks nothing. The compiler refuses `a == b;` as a statement, in every format: `comparison has no effect; did you mean assert(a == b)?`. It refuses every other statement that only computes a value too, such as `!ok;` or `ok;`: `expression value has no effect; assert it or remove it`.

A call whose result is dropped is refused in these cases:

- **A built-in that returns a boolean**, such as `checkSig(sig, pk);`: `result of 'checkSig' has no effect; did you mean assert(checkSig(...))?`. Without `assert`, anyone could spend the output.
- **Any other built-in that only returns a value**, such as `hash160(pk);`: `result of 'hash160' has no effect; use it or remove it`.
- **A helper that returns a comparison or a boolean built-in**, also when the helper asserts something, writes state or adds outputs. Assert the result, or bind it if you do not need it: `const ok: boolean = this.step(a);`.

These built-ins fail the script for some arguments, so they may stand alone: `safediv`, `safemod`, `pow`, `sqrt`, `gcd`, `log2`, `reverseBytes`, `sha256Compress`, `sha256Finalize`, `blake3Compress`, `extractPrevOutputScript`, `currentBlockHeight`, and the elliptic curve, field and Merkle root functions that return a value (except `ecModReduce`). `assert`, `exit` and `requireOutputP2PKH` return nothing and are statements. A call behind `&&`, `||` or `? :` is not a statement; write an `if`.

### Return (private methods only)

```typescript
private helper(x: bigint): bigint {
  return x * 2n;
}
```

Rúnar has no early exit. A `return` must be the last statement executed on its
path, and the compiler refuses any other `return`:

```typescript
private pick(x: bigint): bigint {
  if (x > 5n) { return 5n; }      // OK: a guard. The rest of the method becomes its else-arm.
  if (x > 0n) { return x; } else { return 0n; }   // OK: arms of the trailing if/else
}

private ok(a: bigint, b: bigint): boolean {
  if (a > 0n) {
    if (b !== this.secret) { return false; }   // error: an `if` nested in a non-trailing `if`
  }
  return true;
}
```

A `return` inside a loop body, inside an `if`/`else` that is followed by more
statements, or followed by another statement is an error. Restructure the
helper as an `if`/`else`, or as guards at its top level. The full rule is in
`spec/semantics.md` §4.6.

---

## Built-in Functions

### Cryptographic

| Function | Signature | Opcode(s) |
|----------|-----------|-----------|
| `checkSig` | `(sig: Sig, pk: PubKey) => boolean` | `OP_CHECKSIG` |
| `checkMultiSig` | `(sigs: Sig[], pks: PubKey[]) => boolean` | `OP_CHECKMULTISIG`. The arrays may be locals and may be reassigned in an `if`, a ternary or a loop, but every path must leave the same number of elements: the count is fixed at compile time. An array returned by a private method cannot be used: build it in the method that calls `checkMultiSig`. A key listed twice counts twice: in a 2-of-3 list with one key twice, the holder of that key can spend alone. This is a valid way to give a signer more weight, so the compiler warns about it and does not refuse it. The warning covers the same name or the same literal written twice in one list; it cannot see that two names hold one key. |
| `hash256` | `(data: ByteString) => Sha256` | `OP_HASH256` (double SHA-256) |
| `hash160` | `(data: ByteString) => Ripemd160` | `OP_HASH160` (SHA-256 then RIPEMD-160) |
| `sha256` | `(data: ByteString) => Sha256` | `OP_SHA256` |
| `ripemd160` | `(data: ByteString) => Ripemd160` | `OP_RIPEMD160` |
| `checkPreimage` | `(preimage: SigHashPreimage) => boolean` | Verifies sighash preimage matches current transaction (OP_PUSH_TX pattern). Auto-injected for `StatefulSmartContract`; manually callable for stateless covenants. A public method's `SigHashPreimage` parameter must be passed to `checkPreimage` exactly once, on every path, as an asserted condition (`assert(checkPreimage(p))`, or a conjunct of an `&&` chain inside `assert`), or the method does not compile; a discarded, negated or `if`-tested call does not count, and the compile fails with `public method '<m>' must assert checkPreimage(<p>) on every path` (spec/type-system.md 4.2-4.3). Any property holding a `SigHashPreimage` (readonly or mutable, or a `FixedArray` of them) is refused at its declaration with `property '<name>' cannot hold a SigHashPreimage: ...`: a preimage stored in a property was fixed before the spending transaction existed and can never pass `checkPreimage`, so pass the preimage as a method parameter instead (spec/type-system.md 4.3). |
| `sha256Compress` | `(state: ByteString, block: ByteString) => ByteString` | One round of SHA-256 compression. Takes a 32-byte intermediate state and a 64-byte message block, returns the updated 32-byte state. Inlines ~3000 opcodes. |
| `sha256Finalize` | `(state: ByteString, remaining: ByteString, msgBitLen: bigint) => ByteString` | Finalize a partial SHA-256 hash. Applies padding to the remaining bytes (0 to 119 bytes: up to 55 run one final compression, 56 to 119 run two; 120 or more aborts). Returns the final 32-byte hash. `msgBitLen` is the length of the whole message in bits: `8 * len(remaining)` plus 512 for each 64-byte block already compressed into `state`. Aborts unless `msgBitLen` is in [0, 2^64), the range the 8-byte length field holds, and `msgBitLen - 8 * len(remaining)` is a non-negative multiple of 512; every off-chain implementation refuses the same values. The number of blocks behind `state` is not checked, because the script cannot see it. If the spender chooses `state` or `msgBitLen` and the block count matters, check it in the contract. |
| `blake3Compress` | `(chainingValue: ByteString, block: ByteString) => ByteString` | BLAKE3 single-block compression. Takes a 32-byte chaining value and a 64-byte block, returns the 32-byte hash. Hardcodes blockLen=64, counter=0, flags=11 (CHUNK_START\|CHUNK_END\|ROOT), so it cannot chain blocks or compress tree parent nodes. Inlines ~10,000 opcodes (~11 KB). |
| `blake3Hash` | `(message: ByteString) => ByteString` | BLAKE3 hash for messages up to 64 bytes. Zero-pads the message to 64 bytes and calls the compression function with the BLAKE3 IV as the chaining value and the real message length as blockLen. Returns the 32-byte hash. |

#### Using partial SHA-256 safely

`sha256Compress` and `sha256Finalize` do not check how the midstate was produced. Matching a digest with them shows
that the spender knows a midstate and a tail that lead to it, not the whole message.

- **Trusted digest.** Compare the result with a digest the spender cannot choose. If the spender supplies the digest,
  any consistent midstate, tail and length pass, because the script cannot check that the midstate was reached from the
  SHA-256 initial value.
- **The split is not unique.** One message can be presented as different midstate and `remaining` pairs, for example
  with 2 or with 66 bytes left. Parse fields of `remaining` from its end, or constrain `msgBitLen` and `len(remaining)`
  so only one split is accepted.
- **Length extension.** Anyone who knows `sha256(m)` and the length of `m` can compute the digest of `m`, its padding
  and further bytes, without knowing `m`. Do not use `sha256(secret || data)` to authenticate data.
- **Domain.** `remaining` is 0 to 119 bytes; 120 or more aborts the script.

### Byte Operations

| Function | Signature | Opcode(s) |
|----------|-----------|-----------|
| `len` | `(data: ByteString) => bigint` | `OP_SIZE OP_NIP` |
| `reverseBytes` | `(data: ByteString) => ByteString` | `OP_SPLIT` / `OP_CAT` loop, unrolled for at most 520 bytes. A longer input is NOT fully reversed by the compiled script; every SDK interpreter and `TestContract` refuse it |
| `toByteString` | `(hex: string) => ByteString` | Compile-time literal construction |
| `cat` | `(a: ByteString, b: ByteString) => ByteString` | `OP_CAT` |
| `substr` | `(data: ByteString, start: bigint, length: bigint) => ByteString` | `OP_SPLIT` (twice) |
| `split` | `(data: ByteString, pos: bigint) => ByteString` | `OP_SPLIT OP_NIP` — the bytes from `pos` onwards (the RIGHT half). `OP_SPLIT` leaves two items on the stack; `split` is single-valued, so the left half is dropped. Rúnar has no tuple type and no surface accepts array destructuring, so a pair would be unnameable — use `left(data, pos)` for the other side of the same cut. |
| `left` | `(data: ByteString, n: bigint) => ByteString` | `OP_SPLIT OP_DROP` — returns the leftmost n bytes |
| `right` | `(data: ByteString, n: bigint) => ByteString` | `OP_SWAP OP_SIZE OP_ROT OP_SUB OP_SPLIT OP_NIP` — returns the rightmost n bytes |
| `int2str` | `(n: bigint, size: bigint) => ByteString` | `OP_NUM2BIN` |
| `bin2num` | `(data: ByteString) => bigint` | `OP_BIN2NUM` |

### Conversion

| Function | Signature | Opcode(s) |
|----------|-----------|-----------|
| `pack` | `(n: bigint) => ByteString` | `OP_BIN2NUM OP_SIZE OP_NUM2BIN`: the minimal script-number encoding of `n`, empty for `0`. The result is minimal even when `n` is an unlocking argument pushed with padding |
| `unpack` | `(data: ByteString) => bigint` | `OP_BIN2NUM`: decodes a script number of any width, like `bin2num` |
| `num2bin` | `(n: bigint, size: bigint) => ByteString` | `OP_NUM2BIN` |

### Math

#### Basic Math (single-opcode)

| Function | Signature | Opcode(s) |
|----------|-----------|-----------|
| `abs` | `(n: bigint) => bigint` | `OP_ABS` |
| `min` | `(a: bigint, b: bigint) => bigint` | `OP_MIN` |
| `max` | `(a: bigint, b: bigint) => bigint` | `OP_MAX` |
| `within` | `(x: bigint, lo: bigint, hi: bigint) => boolean` | `OP_WITHIN` |
| `bool` | `(n: bigint) => boolean` | `OP_0NOTEQUAL` — converts integer to boolean |

#### Safe Arithmetic

| Function | Signature | Opcode(s) |
|----------|-----------|-----------|
| `safediv` | `(a: bigint, b: bigint) => bigint` | `OP_DUP OP_0NOTEQUAL OP_VERIFY OP_DIV` — aborts if `b` is zero |
| `safemod` | `(a: bigint, b: bigint) => bigint` | `OP_DUP OP_0NOTEQUAL OP_VERIFY OP_MOD` — aborts if `b` is zero |

#### Clamping and Scaling

| Function | Signature | Opcode(s) |
|----------|-----------|-----------|
| `clamp` | `(val: bigint, lo: bigint, hi: bigint) => bigint` | `OP_MAX OP_MIN` — constrains `val` to `[lo, hi]` |
| `mulDiv` | `(a: bigint, b: bigint, c: bigint) => bigint` | `OP_MUL OP_DIV` — computes `(a * b) / c` |
| `percentOf` | `(amount: bigint, bps: bigint) => bigint` | `OP_MUL <10000> OP_DIV` — basis-point percentage: `(amount * bps) / 10000` |

#### Advanced Math (multi-opcode sequences)

| Function | Signature | Opcode(s) |
|----------|-----------|-----------|
| `sign` | `(n: bigint) => bigint` | `OP_DUP OP_IF OP_DUP OP_ABS OP_SWAP OP_DIV OP_ENDIF` — returns -1, 0, or 1 (guards against div-by-zero when n=0) |
| `pow` | `(base: bigint, exp: bigint) => bigint` | 32-iteration bounded conditional multiply loop. **Domain: `0 <= exp <= 32`, enforced.** An exponent outside it makes the script FAIL (`OP_DUP <0> <33> OP_WITHIN OP_VERIFY`) rather than return `base ** 32`. The constant folder and the reference interpreter refuse on the same bound. |
| `sqrt` | `(n: bigint) => bigint` | 256-round Newton's method with a convergence break: `next = (guess + n/guess) / 2; guess = min(guess, next)`. `OP_MIN` is the break — integer Newton reaches `floor(sqrt(n))` and then oscillates between it and `floor+1`, so clamping to the running minimum makes `floor(sqrt(n))` a fixed point. **Domain: `0 <= n < 2^495`, enforced.** A negative `n`, or one needing more than 62 script bytes, makes the script FAIL rather than return a wrong root (`OP_DUP <0> OP_GREATERTHANOREQUAL OP_VERIFY` and `OP_SIZE <63> OP_LESSTHAN OP_VERIFY`). The constant folder and the reference interpreter refuse on the same bound. |
| `gcd` | `(a: bigint, b: bigint) => bigint` | 256-round Euclidean algorithm. **Domain: operands that need at most 256 rounds, enforced.** Past that the script FAILS (`OP_NOT OP_VERIFY` on the last remainder) rather than return a partial remainder. Every pair in which one operand is below 2^177 fits; above that it depends on the values. Two consecutive Fibonacci numbers of about 180 bits need 257 rounds. The constant folder and the reference interpreter refuse on the same bound. |
| `divmod` | `(a: bigint, b: bigint) => bigint` | `OP_2DUP OP_DIV OP_ROT OP_ROT OP_MOD OP_DROP` — **Warning:** Despite the name, `divmod` only returns the quotient. The remainder is computed internally but discarded. |
| `log2` | `(n: bigint) => bigint` | Exact floor(log2(n)) for **every** `n > 0`, with no width cap, read off the operand's minimal Script-number encoding (`OP_SIZE` plus a scan of the top byte; branch-free, 46 bytes). **Domain: `n > 0`, enforced.** `n <= 0` makes the script FAIL (`OP_DUP OP_0 OP_GREATERTHAN OP_VERIFY`). The constant folder and the reference interpreter refuse on the same bound. |

> **Note on `pow`:** The compiler emits 32 unrolled conditional multiplies, so **32 is the largest exponent it can compute**, and that bound is ENFORCED rather than documented: `pow(base, exp)` with `exp < 0` or `exp > 32` makes the script FAIL. It does **not** return `base ** 32`.
>
> That distinction is the whole point of the guard. Until it was added, `pow(2n, 40n)` ran to completion and returned `2 ** 32` with no error anywhere, while the constant folder computed the true `2 ** 40` for any `exp <= 256` — so the same expression meant two different things depending on whether the folder had run. For compile-time constant exponents the folder still evaluates `pow` at compile time, but only inside `0 <= exp <= 32`; outside it the folder declines, leaving the guarded script in place, so a constant and a runtime exponent now fail identically.
>
> If you need a larger exponent, compose: `pow(pow(x, 32n), 2n)` is `x ** 64`, and each `pow` costs roughly 280 script bytes.
>
> **Note on `sqrt`:** Returns the integer (floor) square root. For `sqrt(10n)`, the result is `3n`.
>
> **Note on `log2`:** The script normalises `n` (`OP_BIN2NUM`), aborts unless `n > 0`, splits off the top byte `t` of the minimal little-endian encoding of size `s`, and returns `8(s-1) - 1 + #{c in 1,2,4,…,64 : t >= c}`. A top byte of `0x00` is the sign-padding byte, and then the bit length is exactly `8(s-1)`, which the same formula gives. So `log2(1n)` is `0n`, `log2(1024n)` is `10n` and `log2(2n ** 70n)` is `70n`; `log2(0n)` and `log2(-1n)` fail the script. Until N-103 the compiler emitted a 64-iteration halving loop that saturated at 64 (`log2(2n ** 70n)` was `64n`) and returned `0n` for `n <= 0`.

### Control

| Function | Signature | Opcode(s) |
|----------|-----------|-----------|
| `assert` | `(cond: boolean) => void` | `OP_VERIFY` |

### Preimage (Stateful Contracts)

In `StatefulSmartContract`, `checkPreimage` and state continuation are handled automatically by the compiler. The preimage is available via `this.txPreimage`. Use the `extract*` functions to read specific fields.

An extractor reads only a **checked** preimage: its argument must be a `SigHashPreimage` parameter (which a public method must `assert(checkPreimage(...))` on every path), a local declared from one, or the implicit `this.txPreimage` of a `StatefulSmartContract`; an argument passed to a private method's `SigHashPreimage` parameter is held to the same rule. A `ByteString` parameter or property, a laundering local (`const p: SigHashPreimage = x`), a helper's return value or a ternary is a compile error, `<fn>() needs a checked SigHashPreimage: ...` (spec/type-system.md 4.3):

| Function | Signature | Description |
|----------|-----------|-------------|
| `this.txPreimage` | `SigHashPreimage` | Implicit preimage property (StatefulSmartContract only) |
| `extractVersion` | `(preimage: SigHashPreimage) => bigint` | Extract tx version (nVersion, 4 bytes at offset 0) |
| `extractHashPrevouts` | `(preimage: SigHashPreimage) => Sha256` | Extract hashPrevouts (32 bytes at offset 4) |
| `extractHashSequence` | `(preimage: SigHashPreimage) => Sha256` | Extract hashSequence (32 bytes at offset 36) |
| `extractOutpoint` | `(preimage: SigHashPreimage) => ByteString` | Extract outpoint (txid + vout, 36 bytes at offset 68) |
| `extractScriptCode` | `(preimage: SigHashPreimage) => ByteString` | Extract scriptCode (variable length, follows outpoint). The result includes its CompactSize length prefix: `CompactSize(len) \|\| scriptCode`, with a 1-byte prefix below 253 bytes, `0xfd` + 2 bytes up to 65535 bytes, `0xfe` + 4 bytes above |
| `extractAmount` | `(preimage: SigHashPreimage) => bigint` | Extract input amount (value in satoshis, 8 bytes) |
| `extractSequence` | `(preimage: SigHashPreimage) => bigint` | Extract input nSequence (4 bytes) |
| `extractOutputHash` | `(preimage: SigHashPreimage) => Sha256` | Extract hashOutputs (32 bytes) |
| `extractOutputs` | `(preimage: SigHashPreimage) => Sha256` | Alias for `extractOutputHash` |
| `extractLocktime` | `(preimage: SigHashPreimage) => bigint` | Extract nLocktime (4 bytes) |
| `extractSigHashType` | `(preimage: SigHashPreimage) => bigint` | Extract sighash type (4 bytes, e.g. 0x41 for ALL\|FORKID) |
| `extractInputIndex` | `(preimage: SigHashPreimage) => bigint` | Extract prevout index (vout) from the outpoint field |
| `continuationAmount` | `() => bigint` | Satoshis of the default state continuation output (read-only; see below) |

#### Value of the state continuation

A public stateful method that mutates state (or emits a data output) and does
**not** call `addOutput` / `addRawOutput` continues through the default
single-output continuation. Its satoshis come from the compiler-injected
`_newAmount` witness, which the spender chooses. The compiler therefore also
injects

```ts
assert(_newAmount >= extractAmount(this.txPreimage));
```

before the continuation output is built, so the contract's value may grow (a
deposit paid by a funding input) but never shrink: a spender cannot keep the
state chain alive at 1 sat and pay the rest of the input to their own change
output. Methods that size their outputs with `addOutput` / `addRawOutput`, and
terminal methods, get no such check — the author owns those amounts.

#### One continuation per input (D25)

The preimage a covenant checks carries no input position, and a covenant that
commits the whole output list (`hash256(continuation || change) == hashOutputs`)
rebuilds the same list for every input that reaches the same next state. Two
UTXOs of one contract spent in one transaction used to be satisfied by ONE
continuation, and the second input's value left as change: for a contract like
`Counter`, anyone could take it. The compiler now binds every default
continuation to the input that made it, per contract:

- **Every continuation method is mutate-only** (no `addOutput` /
  `addRawOutput` / `addDataOutput`, and no read of `extractHashSequence`,
  `extractOutputHash`, `extractOutputs`, `extractSigHashType` or
  `requireOutputP2PKH`): those methods default to `SIGHASH_SINGLE|FORKID`
  (`@sighash ALL|ANYONECANPAY|FORKID` becomes `SINGLE|ANYONECANPAY|FORKID`).
  BIP-143 SINGLE commits only output[inputIndex], value included, so each
  contract input owns the output at its own index, and the floor above pins its
  value. The methods take no `_changePKH` / `_changeAmount`; the caller may add
  change anywhere else. **The continuation must sit at the output index equal
  to the contract's input index.** A transaction with the contract at input 1
  (a wallet funding input first) lays out `[change, continuation]`. A wrong
  layout is refused by the node, not a fund loss. Independent instances can now
  be batched in one transaction, each continuation at its own input's index. An
  explicit `@sighash ALL|FORKID` on such a method is a compile error. These
  contracts also carry the `_spentOutpointHash` field described next: SINGLE
  keeps two inputs of this contract apart, but a second contract could pay
  exactly the next-state script at the same index and share that one output.
- **The contract mixes a default continuation with `addOutput` methods, data
  outputs, or a method that cannot run under SINGLE**: every continuation of the
  contract (default or `addOutput`) carries `sha256(extractOutpoint(txPreimage))`
  in a hidden last state field, `_spentOutpointHash` (`Sha256`, 32 zero bytes at
  deploy, not a constructor parameter; the name is reserved). Two inputs can
  then never rebuild the same output list. Raw and data outputs carry no such
  hash (F-0163, below). Cost: about 25 to 35 bytes of script per method
  that makes a continuation, and 32 bytes of state, on every UTXO. The SDKs fill the field themselves; a caller
  that builds a continuation script by hand must set it to the sha256 of the
  spent outpoint (32-byte txid in wire order, then the 4-byte little-endian
  vout).
  `this.getStateScript()` includes the field, so its result is 32 bytes longer
  than the fields the contract declares.
- **Every continuation method sizes its own outputs** (`addOutput` /
  `addRawOutput` only) **and one of them runs under `@sighash SINGLE`** (with or
  without `ANYONECANPAY`): every `addOutput` of the contract carries the same
  field, also in the methods that run under `ALL`. An `ALL` method that merges
  several inputs of the contract into one output can then no longer be spent.
  Put the merge in a contract with no `SINGLE` method.
- **Every continuation method sizes its own outputs, none under `SINGLE`**: no
  binding is added. Such a method's outputs are the
  author's to conserve, and so is their aliasing: two UTXOs that reach the same
  outputs are satisfied by one set of them. A path with only raw or data outputs
  is a compile error (F-0163, below). `FungibleToken.merge` relies on
  exactly that many-to-one shape. Where the method checks a signature, the
  signer consented to the whole transaction; where it checks none and
  re-creates the contract with `addOutput(extractAmount(...), ...)`, anyone can
  take the twin's value, and every compiler warns.

UTXOs locked by a script compiled before this change stay unbound; a script
change cannot fix them. The SDKs still spend them with the artifact they were
deployed with, which has no `_spentOutpointHash` field. `--ir` input from an
older compiler that needs the field and lacks it is refused; compile it again
from source.

**What the field does not cover.** It makes the continuation script different for
every spent UTXO, so a payment whose script was fixed without knowing that UTXO
can no longer double as the continuation. A second contract in the same
transaction can still share the output, and lose its payment, when its own script
rules let the paid script be that continuation:

- its state or constructor names this contract's live outpoint, for example
  "pay exactly the next state of UTXO X";
- it lets the spender choose the paid script or state, for example a method that
  takes the output script as a parameter and checks only the amount.

The loss is on the paying contract; this contract keeps its full value. A
contract that pays another one must fix the paid script itself, or make its own
output different per spent UTXO, for example by requiring
`sha256(extractOutpoint(this.txPreimage))` in it.

`continuationAmount()` is a read-only view of that same `_newAmount`, so a
contract can state a stricter rule, for example a join that must add a bet:

```ts
public join(bet: bigint) {
  assert(continuationAmount() == extractAmount(this.txPreimage) + bet);
  this.count = this.count + 1n;
}
```

It is valid only directly in a public method that has a default continuation
(not in private helpers, terminal methods, or `addOutput` methods, and not in
`SmartContract`), and it cannot be assigned. Each surface spells it like its
other builtins: `runar.ContinuationAmount()` (Go), `continuation_amount()`
(Python, Ruby, Rust, Move), `runar.continuationAmount()` (Zig),
`continuationAmount()` (TypeScript, Solidity, Java).

#### A contract whose satoshis can never leave (warning, #199)

Because of that floor, a stateful contract none of whose public methods is
terminal (writes no state and declares no output) or sizes its own outputs
(`addOutput` / `addRawOutput`, directly or through a private helper) keeps
every satoshi locked in its instances forever. That is sometimes intended (a
perpetual counter) and often a mistake (an escrow or vault with no release
path), so every compiler emits a non-fatal warning:

```
contract 'X' has no terminal method and no public method that calls addOutput/addRawOutput; its satoshis can never leave instances of 'X'
```

A contract with no mutable property has only terminal methods and never warns.

#### A state write on a path with no addOutput (error, D18)

Any `addOutput` / `addRawOutput` in a method (on any branch, or in a private
helper it calls) replaces the default continuation for the whole method: the
covenant then commits to exactly the outputs the taken path declared, plus
change. Only `addOutput` carries the contract's state. So in such a method,
every path that writes state must reach an `addOutput`; otherwise the write
would be dropped and the contract's remaining value would go to the spender's
change. Every compiler refuses a path that does not (on the `--ir` path too):

```
method 'm' writes contract state on a path that reaches no addOutput(): a method that declares its own outputs (addOutput/addRawOutput) gets no auto-injected continuation, so on that path the state write would be lost and the contract's satoshis would leave with the spend. Add this.addOutput(satoshis, ...) on every path that writes state, or stop writing state on a path meant to end the contract
```

Refused shapes include a write with only raw outputs, a write on a raw-output
branch beside an `addOutput` branch, and a write before an `addOutput` that only
one branch reaches. This rule does not refuse a path that writes nothing: it
ends the contract by design. If that path declares raw or data outputs, F-0163
(below) refuses it. `addDataOutput` keeps the default continuation and is no
trigger.

#### A state write after the last addOutput (error, D27)

In the same kind of method the script commits only the values passed to its
`addOutput` calls. A write that no later `addOutput` on its path observes (a
write after the path's last `addOutput`, directly or in a helper) never reaches
the chain, and an SDK that builds the next state from the final property values
would build a continuation the script refuses. Every compiler refuses such a
path (on the `--ir` path too):

```
method 'm' writes contract state after the last addOutput() on a path: a method that declares its own outputs (addOutput/addRawOutput) commits only the values passed to its addOutput() calls, so on that path the write never reaches the chain and a caller that tracks the final state builds a continuation the script refuses. Pass the new value to addOutput(...) instead, or remove the write
```

Pass the new value to `addOutput(...)` instead. A write between two
`addOutput` calls is observed by the second one and is accepted.

#### An output list that names no input (error, F-0163)

This rule applies to every stateful contract. A raw or data output does not say
which input it pays for. In a method that calls `addOutput` or `addRawOutput`, a
path that declares a raw or data output and reaches no `addOutput` therefore
commits to an output list that two UTXOs of the contract can share. Spent in one
transaction, both are satisfied by one such list, and the second input's value
leaves as anyone's change. Every compiler refuses the path (on the `--ir` path
too):

```
method 'm' declares a raw or data output on a path that reaches no addOutput(): such an output does not name the input it pays for, so two UTXOs spent in one transaction would both be satisfied by ONE output and the other input's value would leave as anyone's change (twin-input theft). This holds under every @sighash mode. End the contract in a method that declares no outputs and checks a signature instead. Calling addOutput() on the path fixes it only in a contract that also has a method with a compiler-made continuation
```

A signature check does not exempt the path: the signer can be the one who takes
the change.

The rule holds under every sighash mode. Under `@sighash SINGLE|FORKID` each
input commits to the output at its own index, so two inputs of one method need
two outputs. But another input in the transaction can commit to a whole output
list, through a sibling method or in another contract that pays the same script,
and the output of the SINGLE method can be one entry of that list. One output
then again pays for two inputs. The compiler sees one contract at a time and
cannot rule this out.

End the contract in a method that declares no outputs and checks a signature.
Sign with `ALL|FORKID`, so that the signer commits to the whole transaction and
its outputs:

```ts
public close(sig: Sig) {
  assert(checkSig(sig, this.owner));
}
```

A contract that also has a method with a default continuation, or an `addOutput`
method under `@sighash SINGLE`, can instead call `addOutput` on the path: there it carries the hidden `_spentOutpointHash` field
(see "One continuation per input" above). In a contract without that field
`addOutput` names no input either. The compiler accepts such a path, but
conserving its value across inputs is the author's job.

A method whose only output calls are `addDataOutput` keeps the default
continuation, which names its input, and this rule accepts it.

The rule sees declared outputs only. A method that checks the outputs itself
(with `extractOutputHash` or `requireOutputP2PKH`) can have the same flaw: two
UTXOs, each of which only requires that output 0 pays the owner, are both
satisfied by one output 0. The compiler does not detect this. In such a method,
require a signature under `ALL|FORKID` from the party the coins are owed to.

#### A locktime gate without a domain pin (error, D26)

Consensus reads an `nLockTime` below 500000000 as a block height and one at or
above it as a Unix timestamp. A height gate `extractLocktime(p) >= deadline` is
therefore passed at once by any locktime of 500000000 or more. Every path
through a public method that compares a locktime read (`extractLocktime`, a
local or helper parameter bound to it, or a value computed from it) against a
lower bound must also assert its domain:
`assert(extractLocktime(p) < 500000000n)` for a height gate, or
`assert(extractLocktime(p) >= 500000000n)` for a timestamp gate. The pin
counts only as an asserted condition or a top-level `&&` conjunct of one, on
a plain read; a pin on a computed value, under `!` or `||`, or on the other
branch does not count. A lower bound that is itself a timestamp literal
(`>= 1700000000n`) pins the domain on its own, and a vacuous bound (`>= 0n`)
is no gate. The spelling of the gate does not matter: `!(extractLocktime(p) < H)`,
`within(extractLocktime(p), H, max)`, `max(extractLocktime(p), H) === extractLocktime(p)`,
`if (extractLocktime(p) < H) { assert(false); }`, choosing a branch or storing a
boolean by such a test, and an operation that fails for a small locktime (a
divisor, a shift count, a length, an operand of `&`, `|`, `^`, `~` or a shift,
whose byte length follows the locktime) all need the pin. So does a value the
compiler cannot follow further: a locktime stored in a property or committed by
`addOutput`, `addRawOutput` or `addDataOutput`. An equality ties the other side
to the locktime: after `assert(extractLocktime(p) === w)` a lower bound on `w`
is a gate too, anywhere in the method. When the compiler cannot tell whether a
test relies on a large locktime, it asks for the pin. One case is easy to hit: in
a contract that uses `&`, `|`, `^`, `~`, `<<` or `>>` anywhere, every operator and
builtin in an arm that depends on the locktime (`x === 1n` in
`const ok = lt < H && x === 1n`) counts as able to abort, because those operators
can leave a number that is not minimally encoded. Only `extractLocktime` is
recognised as a locktime: a contract that slices the field out of the raw
preimage itself gets no error and must pin it by hand. Every compiler refuses an
unpinned path (on the `--ir` path too), with the same message for all of these
shapes:

```
method 'm' compares extractLocktime against a lower bound without pinning the locktime domain: consensus reads an nLockTime of 500000000 or more as a Unix timestamp, so on that path any such locktime passes a block-height gate at once. On every path that compares, assert(extractLocktime(preimage) < 500000000n) for a block-height gate, or assert(extractLocktime(preimage) >= 500000000n) for a timestamp gate
```

`currentBlockHeight()` needs no pin: every call asserts its own value is below
500000000, so a comparison on it is a height gate by construction. A lower
bound on it in the timestamp domain could therefore never pass, and every
compiler refuses one written against a literal (directly, or through a local
bound only to `currentBlockHeight()`); use `extractLocktime` for a timestamp
gate:

```
method 'm' compares currentBlockHeight() against a Unix-timestamp bound: currentBlockHeight() asserts its value is below 500000000 (a block height), so this compare can never pass and an output gated on it could never be spent. Use extractLocktime(this.txPreimage) for a timestamp gate
```

### Oracle

| Function | Signature | Description |
|----------|-----------|-------------|
| `verifyRabinSig` | `(msg, sig, padding, pubKey) => boolean` | Verify a Rabin signature |

### Post-Quantum Signature Verification (Experimental)

> These functions are experimental and APIs may change.

> **Warning (`verifyWOTS`, `verifyWOTSPlus`):** a WOTS+ key must never sign twice. Two signatures under one key can
> be enough to forge a third, and the script cannot detect reuse. Fund a locking script once, and never re-sign a
> pending spend. No compiler or SDK enforces this.

| Function | Signature | Description |
|----------|-----------|-------------|
| `verifyWOTS` | `(msg, sig, pubkey) => boolean` | WOTS+ verification (w=16, SHA-256). One-time use per keypair. Sig: 2,144 B. |
| `verifyWOTSPlus` | `(msg, sig, pubkey) => boolean` | RFC 8391 WOTS+ (WOTSP-SHA2_256) against an XMSS leaf; checked against the RFC reference implementation. `msg` is the 32-byte digest (not hashed in-script). Pubkey: 104 B `pubSeed‖otsAddress‖ltreeAddress‖leaf`. Sig: 2,144 B. ~40 KB script. One-time use per key. Use under `assert`: a msg ≠ 32 B, sig ≠ 2,144 B or pubkey < 72 B aborts the script (off-chain: false). |
| `verifySLHDSA_SHA2_128s` | `(msg, sig, pubkey) => boolean` | SLH-DSA-SHA2-128s (FIPS 205). Stateless, multi-use. Sig: 7,856 B. |
| `verifySLHDSA_SHA2_128f` | `(msg, sig, pubkey) => boolean` | SLH-DSA-SHA2-128f. Fast variant. Sig: 17,088 B. |
| `verifySLHDSA_SHA2_192s` | `(msg, sig, pubkey) => boolean` | SHA-256-only variant with SLH-DSA-SHA2-192s shapes; not FIPS 205 (see note). Sig: 16,224 B. |
| `verifySLHDSA_SHA2_192f` | `(msg, sig, pubkey) => boolean` | SHA-256-only variant with SLH-DSA-SHA2-192f shapes (fast); not FIPS 205 (see note). Sig: 35,664 B. |
| `verifySLHDSA_SHA2_256s` | `(msg, sig, pubkey) => boolean` | SHA-256-only variant with SLH-DSA-SHA2-256s shapes; not FIPS 205 (see note). Sig: 29,792 B. |
| `verifySLHDSA_SHA2_256f` | `(msg, sig, pubkey) => boolean` | SHA-256-only variant with SLH-DSA-SHA2-256f shapes (fast); not FIPS 205 (see note). Sig: 49,856 B. |

> **The 192/256 SLH-DSA functions are SHA-256-only, not FIPS 205.** FIPS 205 hashes these four parameter sets with SHA-512, and SHA-512's 64-bit word arithmetic is not expressible in Bitcoin Script (no `OP_SHA512`, issue #137). These four functions use SHA-256 throughout, at the FIPS 205 parameter shapes, in all seven compilers and SDKs. They verify signatures made by the repo's own SDK signers, but a standard `SLH-DSA-SHA2-192s/192f/256s/256f` signature from a FIPS 205 implementation will not verify. FIPS 205 itself specifies SHA-256 for the 128s/128f sets, so this limit does not apply to them (the 128s set is checked against a NIST ACVP vector; see `docs/test-skips.md`).

> **All six verify the internal interface.** The script hashes `msg` as given, which is FIPS 205 `slh_verify_internal`. A standard pure-mode `slh_sign` signature over a message `M` is made over `0x00 || len(ctx) || ctx || M`, so it does not verify when the contract receives `M`. It verifies only if `msg` is exactly those bytes (`0x0000 || M` for an empty context). HashSLH-DSA signatures likewise wrap the message and do not verify over `M`. The Rúnar SDK signers sign the internal interface.

### Elliptic Curve (secp256k1)

On-chain elliptic curve operations over the secp256k1 curve. These are synthesized from base Bitcoin Script opcodes (`OP_ADD`, `OP_MUL`, `OP_MOD`, etc.) via field arithmetic -- there are no dedicated EC opcodes. The `Point` type is a 64-byte `ByteString` subtype encoding affine coordinates as `x[32] || y[32]` in big-endian unsigned format (no prefix byte).

| Function | Signature | Description |
|----------|-----------|-------------|
| `ecAdd` | `(a: Point, b: Point) => Point` | Affine point addition. `a + (-a)` is the point at infinity and evaluates to the **all-zero point** |
| `ecMul` | `(p: Point, k: bigint) => Point` | Scalar multiplication (257-iteration double-and-add, Jacobian coordinates internally). `k` is reduced mod `n` first, so any scalar is accepted |
| `ecMulGen` | `(k: bigint) => Point` | Scalar multiplication by the hardcoded generator point G |
| `ecNegate` | `(p: Point) => Point` | Point negation: `(x, p - y)` |
| `ecOnCurve` | `(p: Point) => boolean` | Verify point satisfies `y^2 === x^3 + 7 (mod p)` **and** that both coordinates are canonical (`x < p`, `y < p`) |
| `ecModReduce` | `(value: bigint, mod: bigint) => bigint` | Modular reduction: `((value % mod) + mod) % mod` |
| `ecEncodeCompressed` | `(p: Point) => ByteString` | Encode point as 33-byte compressed public key (02/03 prefix + x). Aborts unless `x < p` and `y < p` |
| `ecMakePoint` | `(x: bigint, y: bigint) => Point` | Construct a 64-byte Point from x and y coordinates |
| `ecPointX` | `(p: Point) => bigint` | Extract x-coordinate from a Point. Aborts unless `x < p` and `y < p` |
| `ecPointY` | `(p: Point) => bigint` | Extract y-coordinate from a Point. Aborts unless `x < p` and `y < p` |

#### EC Constants

Exported from `runar-lang`:

| Constant | Type | Description |
|----------|------|-------------|
| `EC_P` | `bigint` | secp256k1 field prime: `2^256 - 2^32 - 977` |
| `EC_N` | `bigint` | secp256k1 group order |
| `EC_G` | `Point` | Generator point (64 bytes: `x[32] \|\| y[32]`, big-endian) |

#### SigHash Constants

Exported from `runar-lang`:

| Constant | Value | Description |
|----------|-------|-------------|
| `SigHash.ALL` | `0x01` | Sign all inputs and outputs |
| `SigHash.NONE` | `0x02` | Sign all inputs, no outputs |
| `SigHash.SINGLE` | `0x03` | Sign all inputs, only the output at the same index |
| `SigHash.FORKID` | `0x40` | BSV fork ID flag (required for BSV transactions) |
| `SigHash.ANYONECANPAY` | `0x80` | Sign only the current input |

These can be combined with bitwise OR (e.g., `SigHash.ALL | SigHash.FORKID` = `0x41`).

> **Note on `ecMul` and `ecMulGen`:** These use a 257-iteration double-and-add loop with Jacobian coordinates internally for efficiency, converting back to affine at the end. Each call generates **~429 KB** of Bitcoin Script — see [Script size and relay policy](#script-size-and-relay-policy) before assuming a contract with more than one of them will relay. For scalar multiplication by the generator G, prefer `ecMulGen(k)` over `ecMul(EC_G, k)` as the generator point is hardcoded, avoiding the need to push 64 bytes of point data.

> **Note on the scalar domain:** the scalar is reduced to `[0, n-1]` before the ladder, so `k >= n` behaves as `k mod n` and a negative `k` as `((k mod n) + n) mod n`. `k ≡ 0 (mod n)` is the point at infinity, which the affine `x‖y` encoding cannot represent — it evaluates to the **all-zero point**, and a contract taking an untrusted scalar must treat that result as a rejection. The same applies to `p256Mul` / `p384Mul` and their `*MulGen` forms.

> **Note on the point at infinity (`O`):** `O` has no affine `x‖y` encoding, so every operation that would produce it returns the **all-zero point** instead, from a script that SUCCEEDS. Three inputs do this: `ecMul(P, 0n)`, `ecMulGen(0n)` (and any `k ≡ 0 mod n`), and `ecAdd(P, ecNegate(P))` (and any `ecAdd(P, Q)` with `P.x == Q.x` and `P.y != Q.y`). The return value alone does not distinguish `O` from a real point — **`ecOnCurve` is the detector**, and it returns `false` for the all-zero point on all three curves (`0² ≠ 0³ + b`). Any contract that adds or scales caller-supplied points must gate the RESULT:
>
> ```ts
> const r = ecAdd(a, b);
> assert(ecOnCurve(r));   // rejects O, and rejects an off-curve result
> ```
>
> This is also why `ecAdd(P, -P)` returns `O` rather than the tangent's `2P`: the answer must agree with the `ec-mulgen-linear` optimizer rewrite, which turns `ecAdd(ecMulGen(k1), ecMulGen(k2))` with `k1 + k2 ≡ 0 (mod n)` into `ecMulGen(0)` — the all-zero point. The same source must not compile to two different answers depending on whether the optimizer fired.
>
> **`O` is the identity of `ecAdd`, and it is safe to feed back in** (R-053 / CL-BUG-096). `ecAdd` / `p256Add` / `p384Add` select over an operand at infinity, so on all three curves `P + O = P`, `O + P = P`, `O + O = O` and `P + (-P) = O`; the optimizer's `ec-add-identity-*` rewrites agree with that answer. `ecMul(O, k)` / `p256Mul(O, k)` / `p384Mul(O, k)` is `O`: the scalar-multiply builtins gate their point operand on "on the curve, or exactly `O`" (R-157) and abort on anything else, and `O` passes that gate by design. The identity being well-defined does not make `O` a valid *key*: `ecOnCurve(O)` is still `false`, so where a result must be a real point — a public key, a signature nonce point — keep the `assert(ecOnCurve(...))` above.
>
> **The optimizer never weakens an operand check.** Each EC builtin validates its point operands before computing anything: `ecAdd` aborts unless an operand is exactly 64 bytes with both coordinates below `p` (it does NOT require the point to be on the curve), and `ecMul` aborts unless it is on the curve or `O`. When the optimizer folds `ecAdd(q, O)`, `ecAdd(O, q)`, `ecMul(q, 1n)` or `ecMul(q, 0n)` away, it keeps that same validation of `q` in place of the call (N-104), so a malformed or off-curve `q` is rejected whether or not the rewrite fired.

> **Note on `ecOnCurve` / `p256OnCurve` / `p384OnCurve`:** these also reject **non-canonical** coordinates (`x >= p` or `y >= p`). Coordinates decode as unsigned integers and the field arithmetic reduces mod `p`, so `(x + p)‖y` would otherwise be a second accepted encoding of the same point — and `ecAdd` / `pNNNAdd` detect doubling by comparing the *raw* x-coordinates, so two accepted encodings of one point take the chord path and return an off-curve result. Gate every untrusted `Point` on the on-curve check before doing arithmetic with it.

> **Note on `ecPointX` / `ecPointY` / `ecEncodeCompressed` / `p256EncodeCompressed` / `p384EncodeCompressed`:** these abort unless the operand has the right length and **both** coordinates are below `p`, also when only one of them is returned (F-0044). Each point therefore has one accepted encoding, and a nullifier or key hash made from the result cannot be passed a second time with `(x + p)‖y` or `x‖(y + p)`. They do **not** check that the point is on the curve, and the point at infinity is accepted: `ecEncodeCompressed(O)` is `02` followed by 32 zero bytes. A contract that hashes or compares the raw bytes of a `Point` without calling any EC builtin on it still has to check the coordinates itself, for example with `ecOnCurve`.

### Elliptic Curve (NIST P-256 / P-384)

The same construction over the two NIST prime curves, `secp256r1` and `secp384r1`. Both have curve parameter `a = -3`, so the curve equation is `y² = x³ - 3x + b (mod p)`. `P256Point` is a 64-byte `ByteString` subtype (`x[32] || y[32]`) and `P384Point` a 96-byte one (`x[48] || y[48]`), both big-endian unsigned with no prefix byte.

| Function | Signature | Description |
|----------|-----------|-------------|
| `p256Add` / `p384Add` | `(a, b) => Point` | Affine point addition. `a + (-a)` evaluates to the **all-zero point** |
| `p256Mul` / `p384Mul` | `(p, k: bigint) => Point` | Scalar multiplication; `k` is reduced mod `n` first, so any scalar is accepted |
| `p256MulGen` / `p384MulGen` | `(k: bigint) => Point` | Scalar multiplication by the hardcoded generator |
| `p256Negate` / `p384Negate` | `(p) => Point` | Point negation: `(x, p - y)` |
| `p256OnCurve` / `p384OnCurve` | `(p) => boolean` | Curve equation **and** coordinate canonicity (`x < p`, `y < p`) |
| `p256EncodeCompressed` / `p384EncodeCompressed` | `(p) => ByteString` | 33- / 49-byte compressed encoding (`02`/`03` prefix + x). Aborts unless `x < p` and `y < p` |
| `verifyECDSA_P256` | `(msg, sig, pubkey) => boolean` | ECDSA verify over `e = SHA-256(msg)` (the script hashes `msg`; pass the raw message, not a digest): 64-byte `sig` = `r[32]‖s[32]`, 33-byte compressed `pubkey` |
| `verifyECDSA_P384` | `(msg, sig, pubkey) => boolean` | ECDSA verify over `e = SHA-256(msg)`, **not SHA-384** (see the note below; pass the raw message, not a digest): 96-byte `sig` = `r[48]‖s[48]`, 49-byte compressed `pubkey` |

#### `verifyECDSA_*` argument validation

Both verifiers are **total**: every input returns a boolean, none aborts the script, so `verifyECDSA_P256(...) || fallback` is writable. They return `false` — never `true`, never an abort — for all of:

- `sig` that is not exactly `2 × coordBytes` long, or `pubkey` not exactly `coordBytes + 1`. Trailing bytes are **not** ignored: `sig ‖ junk` is rejected. That closes only the trailing-bytes variant: `s` can still be replaced by `n - s` (see the malleability note below), so signature bytes are **not** a safe nullifier or dedup key.
- `r == 0`, `s == 0`, `r >= n`, or `s >= n` (SEC1 §4.1.4 step 1 / FIPS 186-5 §6.4.2). **An all-zero signature used to verify for any message under any public key** — see [`docs/audit/2026-08-ec-degenerate-cases.md`](audit/2026-08-ec-degenerate-cases.md).
- a `pubkey` prefix byte other than `0x02` or `0x03` (SEC1 §2.3.4).
- a `pubkey` whose `x` is `>= p`, or whose `x³ - 3x + b` is a quadratic non-residue (the decompressed point would be off the curve, on the twist).

> **`verifyECDSA_P384` hashes with SHA-256, not SHA-384.** The message is hashed with `OP_SHA256` on both curves, because SHA-384 is SHA-512-based and 64-bit word arithmetic is not expressible in Bitcoin Script (see issue #137). Two consequences: a signer using the standard `SHA384withECDSA` / `ecdsa-with-SHA384` algorithm identifier produces signatures that **can never verify** here — it must sign with ECDSA-with-SHA-256 (`SHA256withECDSA`) on the P-384 key, or with raw ECDSA over the 32-byte `SHA-256(msg)` digest (used whole, no truncation), while the contract is handed the raw `msg` — passing the digest as `msg` gets `SHA-256(SHA-256(msg))` checked and never verifies; and the effective collision resistance of the scheme is 128-bit, not the 192-bit the P-384 group size suggests. Choose P-384 for group-size or compliance reasons, not for hash strength.

> **Signatures are malleable: no low-S normalisation.** `(r, s)` and `(r, n - s)` both verify, as they do in unmodified ECDSA — this is deliberate. Enforcing low-S (BIP-62 style) would reject conforming FIPS 186-5 signatures from standard signers: OpenSSL does not produce low-S, and WebAuthn authenticators routinely emit high-S. On a NIST-curve second factor that turns an interop detail into an unspendable output, which is exactly the liveness regression the totality rule above exists to avoid. If a contract needs a *unique* identifier for a signing event, derive it from the message or from `r` alone, not from the whole signature blob.
>
> **Consequence: txid malleability.** When the NIST signature travels in an unlocking script that no other signature commits to — as in `P256Wallet` / `P384Wallet` (and the `spendR1` path of `R1K1Wallet`), where the secp256k1 sighash does not cover the unlocking script — anyone relaying the spend can swap `s` for `n - s` and broadcast an equally valid transaction with a different txid. The spend still pays the same outputs, because only `s` changes; what breaks is tracking or deduplicating an unconfirmed spend by its txid. Enforcing low-S in the verifier is not done today; see above for why.

<a id="script-size-and-relay-policy"></a>
#### Script size and relay policy

These primitives are synthesized from base opcodes, so they are **large** — large enough that the binding constraint is usually the node's relay policy, not correctness. Measured with `emitMethod` on the emitter alone (fold-OFF), 2026-08:

| Builtin | Script bytes | vs. 500,000 B default policy |
|---|---:|---|
| `ecAdd` | 25,426 | 5% |
| `p256Add` | 19,906 | 4% |
| `p384Add` | 46,710 | 9% |
| `ecMul` / `ecMulGen` | 428,676 / 428,742 | 86% |
| `p256Mul` / `p256MulGen` | 459,746 / 459,812 | 92% |
| `p384Mul` / `p384MulGen` | 927,350 / 927,449 | **1.85× over** |
| `verifyECDSA_P256` | 974,024 | **1.95× over** |
| `verifyECDSA_P384` | 1,987,394 | **3.97× over** |

Conformance fixtures over the default, as compiled locking-script sizes taken from their goldens (constant folding off, before constructor arguments are spliced in). Your own contracts can exceed it too.

| Contract or builtin | Locking script bytes |
|---|---:|
| `verifySLHDSA_SHA2_128f` contract | 533,848 |
| `verifySLHDSA_SHA2_256f` contract | 733,839 |
| `verifySLHDSA_SHA2_192f` contract | 787,976 |
| SchnorrZKP | 876,208 |
| P-256 primitives | 927,607 |
| P256Wallet (hybrid) | 955,755 |
| R1K1Wallet (hybrid) | 956,217 |
| EC demo, EC primitives | 1,338,021 |
| P-384 primitives | 1,882,652 |
| P384Wallet (hybrid) | 1,958,727 |
| BN254 pairing (Go compiler only) | 4,723,146 |

The `128s`, `192s` and `256s` SLH-DSA verifier contracts (188,579, 276,565 and 369,152 bytes) are under it.

The BSV node default is `DEFAULT_MAX_SCRIPT_SIZE_POLICY_AFTER_GENESIS = 500 * ONE_KILOBYTE` (500,000 B), applied **per script** — the locking script and each unlocking script are checked separately (`src/policy/policy.h`). So a single `verifyECDSA_P256` call puts the locking script over the default on its own, before any contract logic; `verifyECDSA_P384` puts it 4× over. Even one `ecMul` plus modest surrounding logic will exceed it. There is no consensus limit in play here (`maxscriptsizepolicy` is unlimited within consensus, and `maxtxsizepolicy` defaults to 10 MB), so acceptance depends entirely on the receiving miner: a node on stock policy rejects the transaction as non-standard, a node running `maxscriptsizepolicy ≥ 2 MB` accepts and mines it. Coordinate with the target pool before the first mainnet broadcast, the same way [`docs/fri-verifier-measurements.md`](fri-verifier-measurements.md) does for the SP1 FRI verifier.

> **The in-tree on-chain evidence does not test this.** `integration/regtest.sh` starts its node with `maxscriptsizepolicy=0` (unlimited), so every regtest broadcast these primitives have ever passed was against a node with the limit **disabled**. Broadcast success in the integration suite is evidence that the script is *valid*, not that it is *relayable*.

---

## Compiler Directives

Three directives change what the compiler emits. A third, `@bindingVariant`,
exists only on `.runar.ts` and is covered in its own section
([below](#bindingvariant)); this paragraph and the table describe the other two.
On the `.runar.ts` surface they
are comments, shown below. The other eight surfaces spell each one as a native
modifier that mirrors how that surface spells `readonly` (N-093); every tier
reads all nine spellings into the same AST, so the bytes are identical:

| Surface | `@embedAlways` (readonly property) | `@sighash` (public method) |
|---|---|---|
| `.runar.ts` | `/** @embedAlways */` above the field | `/** @sighash SINGLE\|FORKID */` above the method |
| `.runar.sol` | property modifier: `ByteString immutable embedAlways deployTag;` | function modifier: `function f(...) public sighash(SINGLE \| FORKID) {` |
| `.runar.move` | attribute: `#[embed_always]` before the field | attribute: `#[sighash(SINGLE \| FORKID)]` before `public fun` |
| `.runar.go` | struct-tag option: `` `runar:"readonly,embedAlways"` `` | directive comment directly above the func: `//runar:sighash SINGLE\|FORKID` |
| `.runar.rs` | attribute: `#[embed_always]` (with `#[readonly]`) | attribute: `#[sighash(SINGLE \| FORKID)]` before `pub fn` |
| `.runar.py` | wrapper type: `deploy_tag: EmbedAlways[ByteString]` | decorator argument: `@public(sighash="SINGLE\|FORKID")` |
| `.runar.zig` | type function: `deployTag: runar.EmbedAlways(runar.ByteString)` | return type: `pub fn f(...) runar.Sighash("SINGLE\|FORKID") {` |
| `.runar.rb` | prop option: `prop :deploy_tag, ByteString, embed_always: true` | class macro before the `def`: `runar_sighash 'SINGLE\|FORKID'` |
| `.runar.java` | annotation: `@EmbedAlways` | annotation: `@Sighash("SINGLE\|FORKID")` |

The non-TS parsers drop comments, so a COMMENT directive (`// @sighash ...`) on
one of those eight surfaces is rejected rather than ignored — silently dropping
it would change signing or dead-code semantics without saying so — and the
error names that surface's native spelling. Each native spelling is validated
exactly like the comment: the same flag grammar, and the same errors for a
directive on a non-public method, two directives on one method, a malformed
argument, or a directive on the wrong kind of member. See the format guides in
[`docs/formats/`](formats/) for each surface's details.

### `@embedAlways`

A readonly property that no method body references is eliminated: its
`load_prop` is dead, so no constructor slot is emitted and the value never
reaches the locking script. That is usually what you want, and wrong for
deploy-time metadata you intend to read back off the script later.

```typescript
class Directives extends SmartContract {
  readonly pubKeyHash: Addr;

  /** @embedAlways */
  readonly deployTag: ByteString;
  ...
}
```

Without the directive the compiler emits a warning naming it:

```
warning: readonly field 'deployTag' is not referenced in any method body
and may be eliminated by DCE; mark it with the embedAlways directive to preserve
it in the on-chain script
```

The wording is the same on every surface; use that surface's native spelling
from the table above.

The effect is visible in the artifact's `constructorSlots` — the byte offsets
deploy-time values are spliced into — and **not** in `abi.constructor.params`,
which lists the declared signature and keeps the parameter either way:

| | `constructorSlots` |
|---|---|
| with `@embedAlways` | `["deployTag", "pubKeyHash", "pubKeyHash"]` |
| without | `["pubKeyHash", "pubKeyHash"]` |

So the constructor still takes the argument; the value just never reaches the
script.

### `@sighash`

A public method's auto-injected covenant — and the preimage the SDK builds for
it — commits to `ALL|FORKID` (`0x41`) by default, except in a
`StatefulSmartContract` whose continuation methods are all mutate-only, where
those methods default to `SINGLE|FORKID` (`0x43`; see "One continuation per
input (D25)"). `@sighash` declares a different BIP-143 mode for that method
alone.

```typescript
/** @sighash SINGLE|FORKID */
public spendSingle(sig: Sig, pubKey: PubKey) { ... }
```

Exactly one base type must appear — `ALL` (`0x01`), `NONE` (`0x02`) or `SINGLE`
(`0x03`) — and `FORKID` (`0x40`) and `ANYONECANPAY` (`0x80`) are modifiers. The
combined value is published on the method's ABI entry as `sigHashType`;
`ALL|FORKID` is omitted rather than written out, so a method that commits under
it has no `sigHashType` field (a mutate-only continuation defaulted to SINGLE
carries `sigHashType: 67`).

A method may carry at most one `@sighash` directive, and once the marker is
present the rest of the line must be a well-formed flag list: whitespace, then
flag names separated by `|`. Anything else is a compile error in every tier,
not a silent fall-back to the default. That includes trailing punctuation
(`@sighash SINGLE|FORKID!`), a missing space (`@sighash:SINGLE`), a `,`
separator, or an empty flag list. `@sighash` directly followed by any other
character is refused the same way, so `@sighashSINGLE|FORKID` (no space) and
`@sighashType` are errors, not prose.

Inside the contract class body, a `@sighash` that is not in a method's leading
comments, or an `@embedAlways` that is not in a property's, is a compile error
in every tier (N-199): it would otherwise be silently ignored. That covers a
comment sharing a line with the preceding code (`foo() {} // @sighash
SINGLE|FORKID` belongs to `foo`'s closing brace, not to the next method), one
above the constructor, one at the end of the class, one inside a method body,
and one on the wrong kind of member. Mentions outside the class braces (file or
class doc comments) are prose and are not checked.

`SINGLE|FORKID` commits to only the output at the same index as the input being
signed, which is what lets one party fix their own output and leave the rest of
the transaction open for a counterparty to complete.

On a `StatefulSmartContract` method, `SINGLE` changes the auto-injected
continuation too: it hashes only the method's own output, the one SINGLE
commits, so the method takes no `_changePKH` / `_changeAmount` parameters. A
caller may still add a change output after the continuation. The covenant does
not cover it; the funding input's own signature does. Because SINGLE does not
pin the value of an explicit output, an `addOutput` method under SINGLE must
emit exactly one output carrying the full protected amount (for example
`extractAmount(this.txPreimage)`). An `addRawOutput` alone is refused under
SINGLE too (F-0163, above). A mutate-only method's default
continuation is pinned by the `_newAmount` floor, and is SINGLE by default in a
contract whose continuation methods are all mutate-only (see "One continuation
per input" above). See
[`conformance/sdk-call/SingleCounter.runar.ts`](../conformance/sdk-call/SingleCounter.runar.ts).

Worked example, with both directives and their falsifications:
[`examples/ts/compiler-directives/`](../examples/ts/compiler-directives/), with a
port in every other surface under `examples/<format>/compiler-directives/`. The
conformance fixtures `compiler-directives` and `embed-always-fixed-array` pin
the bytes across all seven compilers.

### `@bindingVariant`

Every `checkPreimage` — the one auto-injected into a `StatefulSmartContract`
method, or one a stateless covenant calls itself — compiles to a fixed block of
Script that ties the pushed preimage to the real spending transaction (the
OP_PUSH_TX binding). `@bindingVariant` picks which of two such blocks a public
method gets:

| Directive | Size | Spendable when the spending tx has |
|---|---|---|
| none, or `@bindingVariant lowS` | 422 bytes | any nVersion, including 1 |
| `@bindingVariant all` | 376 bytes | nVersion greater than 1 only |

```typescript
/** @bindingVariant all */
public bump() { ... }
```

Leave it out unless you have a reason. `lowS` is the default and is what every
method without the directive gets. Its only failure case for an honest spend
has probability 2⁻²⁵⁶.

`all` saves 46 bytes by skipping the reduction that keeps the derived
signature canonical. In exchange, no spend of an `all` output is accepted at
nVersion 1. About half of spends carry a non-minimally encoded number, which is
non-standard (nodes will not relay it), and about half carry a high-S signature,
which is consensus-invalid. The compiler records the choice in the artifact
(`abi.methods[].bindingVariant`), and **`call()`, `prepareCall()` and their peers
in all seven SDKs build the spend of an `all` method with nVersion 2**. Every
other spend stays at nVersion 1. The TypeScript SDK's `assembleMultiContractCall`
builds version 2 as soon as one input needs it, and `buildContractUnlock` refuses
an `all` input in a transaction at version 1.

Two cases are left to you. An artifact from an older compiler does not have the
field, so the SDK still builds nVersion 1 for it. Compile the contract again, and
check that the script is still that of any output you want to spend. And if you build the spending transaction
yourself, or with `buildCallTransaction` directly, set the version yourself.
The relaxed rules that accept a version 2 spend also drop the push-only,
clean-stack, low-S and minimal-number checks, so a third party can change its
unlocking scripts, and with them its txid, before it is mined.

Rules:

- **`.runar.ts` only.** The other eight surface parsers have no spelling for
  it and refuse the marker with an error naming the surface, rather than
  silently compiling the default.
- **Public methods only.** On a private method it is a compile error: only
  public methods are spending entry points.
- **Exact values.** The value is case-sensitive: `lowS` or `all`. Anything
  else, or a second `@bindingVariant` on the same method, is a compile error,
  never a fall-back to the default. The marker follows the same placement rules
  as `@sighash` above.
- **Independent of `@sighash`.** A method may carry both; the sighash flag
  is part of the binding in either variant.

The ABI records only `all`; a method without `bindingVariant` uses the default.
The conformance fixture
[`conformance/preimage-binding/StatefulBindingAll.runar.ts`](../conformance/preimage-binding/StatefulBindingAll.runar.ts)
pins the `all` block across all seven compilers, next to `StatefulBinding.runar.ts`
for the default.

---

## Disallowed Features

The following TypeScript features are explicitly excluded from Rúnar, with rationale:

| Feature | Reason |
|---------|--------|
| `while` / `do-while` | No unbounded loops in Script |
| Recursion | Requires unbounded stack |
| `async` / `await` | No asynchrony on-chain |
| Closures / arrow functions | No heap-allocated environments |
| `try` / `catch` / `finally` | Script has no exception model |
| `any` / `unknown` | Defeats static analysis |
| Dynamic arrays (`T[]`) | No heap allocation |
| `number` | Ambiguous precision; use `bigint` |
| Decorators | Not representable in Script |
| Arbitrary function calls | Only Rúnar built-in functions and contract methods are allowed |
| Arbitrary imports | Sandboxed compilation |
| Multiple classes per file | One contract = one locking script |
| Enums | Use `bigint` constants |
| Interfaces / type aliases | Use concrete types only |
| Template literals | Not needed; use `toByteString` |
| Optional chaining (`?.`) / nullish coalescing (`??`) | No null/undefined in Rúnar |
| Spread operator (`...`) | Dynamic arity not supported |
| `typeof` / `instanceof` | No runtime type information |
| `new` expressions | Contract instantiation is handled by the framework |
