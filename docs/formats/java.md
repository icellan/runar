# Java Contract Format

**Status:** Experimental
**File extension:** `.runar.java`
**Supported compilers:** TypeScript, Go, Rust, Python, Zig, Ruby, Java (all seven)

---

## Overview

The Java format lets you write Rúnar contracts as plain Java classes extending `SmartContract` or `StatefulSmartContract`. Contracts use standard Java syntax with camelCase naming, annotations for Rúnar-specific metadata (`@Public`, `@Readonly`, `@Stateful`, `@EmbedAlways`, `@Sighash`), and `java.math.BigInteger` in place of a bespoke bigint literal.

The parser is built on the standard-JDK `javax.tools.JavaCompiler` + `com.sun.source.tree` API, so no third-party parser dependency is required. Non-contract Java constructs (inner classes, lambdas, switch expressions, generic types, try/catch, annotations the parser does not know) are rejected at parse time — the parser prefers loud failures over silent divergence from the other compilers.

See [`docs/java-tier-plan.md`](../java-tier-plan.md) for the full roadmap covering compiler, SDK, conformance, and integration milestones.

---

## Syntax

### Imports

```java
package runar.examples.p2pkh;

import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.Addr;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;

import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.checkSig;
import static runar.lang.Builtins.hash160;
```

The import lines are consumed by javac for type resolution but do not alter the AST. A typical contract pulls the base class from `runar.lang`, the annotations from `runar.lang.annotations`, domain types from `runar.lang.types`, and static-imports its builtins from `runar.lang.Builtins`.

### Class Declaration

```java
class P2PKH extends SmartContract {
    @Readonly Addr pubKeyHash;

    P2PKH(Addr pubKeyHash) {
        super(pubKeyHash);
        this.pubKeyHash = pubKeyHash;
    }

    @Public
    void unlock(Sig sig, PubKey pubKey) {
        assertThat(hash160(pubKey).equals(pubKeyHash));
        assertThat(checkSig(sig, pubKey));
    }
}
```

- Extend `SmartContract` (stateless) or `StatefulSmartContract` (stateful)
- One contract class per file
- Constructor must call `super(...)` as the first statement

**Contract classes in `.runar.java` files are package-private** (no `public` modifier on the class). javac rejects a public class whose compound `.runar.java` suffix does not match the class's bare simple name, so the class, its constructor, and its methods are declared without `public`. The contract stays reachable inside its own package for testing and compilation. Cross-package consumers use the typed-wrapper facade emitted by the Rúnar SDK codegen, not the raw contract class.

### Properties

```java
class Auction extends StatefulSmartContract {
    @Readonly PubKey auctioneer;      // immutable
    PubKey highestBidder;              // mutable (stateful)
    BigInteger highestBid;             // mutable (stateful)
    @Readonly BigInteger deadline;     // immutable
}
```

- In `SmartContract`, all properties are implicitly readonly regardless of whether `@Readonly` is present
- In `StatefulSmartContract`, annotate readonly properties with `@Readonly` from `runar.lang.annotations`
- Unannotated fields on a `StatefulSmartContract` are mutable state fields

Fields use plain Java declarations — no `private`/`public`/`final` decoration is required. Visibility modifiers are ignored by the parser; the `@Readonly` annotation alone determines mutability.

### Property Initializers

Fields can carry a default value using a Java field initializer. Only literal values are permitted:

```java
class GameBoard extends StatefulSmartContract {
    BigInteger count = BigInteger.ZERO;              // mutable with default
    @Readonly boolean active = true;                 // readonly with default
    @Readonly ByteString magic = ByteString.fromHex("deadbeef");
    @Readonly PubKey owner;                          // no default — required in constructor
}
```

The parser accepts these literal forms:

- `BigInteger.ZERO`, `BigInteger.ONE`, `BigInteger.TWO`, `BigInteger.TEN`
- `BigInteger.valueOf(n)` where `n` is an integer literal
- `true`, `false`
- `ByteString.fromHex("...")` and `fromHex("...")` on any ByteString subtype

Properties with initializers are excluded from the auto-generated constructor. Only properties without defaults need to be passed as constructor arguments — the same rule every other format follows.

### Method Visibility

| Java syntax | Rúnar visibility |
|-------------|------------------|
| `@Public` annotation on the method | `public` (spending entry point) |
| No annotation | `private` (inlined helper) |

```java
@Public
void unlock(Sig sig, PubKey pubKey) {
    ...
}

Bigint computeThreshold(Bigint a, Bigint b) {
    return a.times(b).plus(Bigint.ONE);
}
```

Public methods must return `void` — they are spending entry points whose success is determined by the assertions in their body. Private helpers may declare any Rúnar-legal return type.

### Name Conversion

None. Java identifiers are already camelCase, so the parser passes names through unchanged. Contrast this with Python, which converts `pub_key_hash` to `pubKeyHash` during parsing. A Java contract's `pubKeyHash` field arrives in the AST as `pubKeyHash`, and `checkSig` stays `checkSig`.

Special identifiers:

- The constructor method name becomes `constructor` in the AST
- `this.foo` becomes `PropertyAccessExpr("foo")`
- `super(...)` is preserved as a `CallExpr` against the identifier `super`

---

## Compiler Directives

Both directives are annotations from `runar.lang.annotations`:

```java
class Directives extends SmartContract {
    @Readonly Addr pubKeyHash;
    @Readonly @EmbedAlways ByteString deployTag;          // embed-always field

    @Public
    @Sighash("SINGLE|FORKID")                              // sighash flags
    void spendSingle(Sig sig, PubKey pubKey) {
        assertThat(checkSig(sig, pubKey));
    }

    Directives(Addr pubKeyHash, ByteString deployTag) {
        super(pubKeyHash, deployTag);
        this.pubKeyHash = pubKeyHash;
        this.deployTag = deployTag;
    }
}
```

- `@EmbedAlways` is a field annotation, next to `@Readonly`.
- `@Sighash("FLAGS")` is a method annotation, next to `@Public`. Its argument
  must be one string literal without escapes or tabs.

The flag list is the same as the `.runar.ts` `@sighash` directive: `|`-separated
names from `ALL`, `NONE`, `SINGLE`, `FORKID`, `ANYONECANPAY`, exactly one base
type (`ALL`/`NONE`/`SINGLE`), and `FORKID` is mandatory. Every tier refuses — it
never ignores — a sighash spelling on a non-public method, two on one method, a
malformed argument, a bad flag set, and either directive on the wrong kind of
member. A `@sighash` / `@embedAlways` COMMENT is rejected on this surface
(the parser does not read comments), with an error naming the spelling above.
See [Compiler Directives](../language-reference.md#compiler-directives) for what
the two directives do, and `examples/java/src/main/java/runar/examples/compiler-directives/` for a worked
port of both (N-093).

## Type Mappings

| Java Type | Rúnar AST Type |
|-----------|---------------|
| `BigInteger` / `Bigint` | `bigint` |
| `boolean` / `Boolean` | `boolean` |
| `Addr` | `Addr` |
| `Sig` | `Sig` |
| `PubKey` | `PubKey` |
| `ByteString` | `ByteString` |
| `Point` | `Point` |
| `P256Point` | `P256Point` |
| `P384Point` | `P384Point` |
| `Sha256Digest` | `Sha256` |
| `SigHashPreimage` | `SigHashPreimage` |
| `RabinSig` | `RabinSig` |
| `RabinPubKey` | `RabinPubKey` |
| `Ripemd160` / `Hash160` | `Ripemd160` |
| `OpCodeType` | `OpCodeType` |
| `@Readonly` | Marks property `readonly: true` |

### `FixedArray` is not supported on the Java surface

The other eight surfaces spell a fixed-size array with the length carried in
the type — `FixedArray<bigint, 9>` (TypeScript), `FixedArray[Bigint, 9]`
(Python, Ruby), `[9]runar.Bigint` (Go), `[Bigint; 9]` (Rust), `[9]i64` (Zig),
`T[N]` (Solidity-like), `FixedArray<T, N>` (Move-like). **The Java surface has
no working equivalent**, and a Java contract cannot currently declare a
`FixedArray` property.

The reason is a hard one: the Java frontend is built on `javax.tools.JavaCompiler`,
so a Rúnar Java contract must first be syntactically valid Java — and an integer
literal in a type-argument list is not. It fails in javac's *parse* phase, before
any type resolution, so no annotation, import, or compiler flag can get past it:

```
$ javac -XDshould-stop.at=PARSE Probe.java
Probe.java:2: error: illegal start of type
    FixedArray<Bigint, 9> board;
                       ^
```

That leaves no spelling the toolchain accepts. All three candidates are dead:

| Spelling | Result |
|----------|--------|
| `FixedArray<Bigint, 9>` | Java tier: `illegal start of type` (javac). The other six tiers parse it fine. |
| `FixedArray<Bigint>` | All seven tiers: `FixedArray requires 2 type arguments (element, length)` |
| `Bigint[]` | Java tier: `unsupported type node ARRAY_TYPE`. Go/Zig: `property initializer must be a literal value`. Would not reach `expand_fixed_arrays` even if it parsed, so byte parity would fail. |

`JavaParser#parseFixedArrayLength` requires a `LiteralTree` in the second
type-argument position — a tree javac's parser can never produce — so that
branch is unreachable, and the arity check above it is the only path a
`FixedArray` type ever takes.

**The decision is made: `FixedArray` is unsupported on the Java surface**, and the
exclusion is recorded here the way the Go-only crypto families are recorded in
the root `CLAUDE.md`. The alternative — introducing length-marker types
(`FixedArray<Bigint, N9>`) and teaching all seven Java-surface parsers to resolve
them — would widen the language for a feature that has never once worked. Nothing
can depend on it: every spelling was rejected by all seven compilers from the day
the Java surface landed.

What that removed:

- `runar.lang.types.FixedArray` no longer ships in `packages/runar-java`. The
  artifact-side `RunarArtifact.FixedArrayMeta` and `StateSerializer`'s
  `parseFixedArrayDims` / `unwrapFixedArrayLeaf` stay — the Java **SDK** still
  deploys and drives artifacts compiled from the other eight surfaces, which do
  have `FixedArray` state slots.
- `examples/.../tic-tac-toe-v2/TicTacToe.v2.runar.java` and
  `examples/.../fixed-array-nested/Grid2x2.v2.runar.java` are deleted. Neither
  ever compiled; their JUnit tests exercised the classes as ordinary Java objects
  and never called `CompileCheck`, which is why two permanently-broken contracts
  sat in a green suite. `packages/runar-compiler/src/__tests__/java-parser-examples.test.ts`
  now runs every `examples/java` contract through
  parse → validate → typecheck → ANF lowering, so
  a `.runar.java` file no compiler accepts fails the build.

Port array-shaped contracts to Java by declaring the elements as individual scalar
properties — which is what `expand_fixed_arrays` produces anyway, so the emitted
script is byte-identical. See
`examples/java/src/main/java/runar/examples/tic-tac-toe/TicTacToe.runar.java`,
whose nine `c0`–`c8` properties compile to the same script as the
`FixedArray`-backed versions on the other eight surfaces.

---

## Literals

Rúnar Java contracts use Java's native literal forms, with two recognised calls promoted to AST literals:

| Java source | AST literal |
|-------------|-------------|
| `7`, `42L` | `BigIntLiteral(BigInteger.valueOf(...))` |
| `BigInteger.valueOf(7)` | `BigIntLiteral(7)` |
| `BigInteger.ZERO` / `ONE` / `TWO` / `TEN` | `BigIntLiteral(0..10)` |
| `true` / `false` | `BoolLiteral` |
| `ByteString.fromHex("deadbeef")` | `ByteStringLiteral("deadbeef")` |
| `PubKey.fromHex("...")` (and other ByteString subtypes) | `ByteStringLiteral(...)` |

Bare `String` literals are rejected — use `ByteString.fromHex("...")` or a subtype's `fromHex` to author raw bytes. `char`, `float`, `double`, and `null` literals are all rejected at parse time.

`Bigint.of(n)` and `BigInteger.valueOf(n)` yield the same AST, so `count.plus(Bigint.of(1))` and `count.plus(Bigint.ONE)` compile alike.

---

## Equality

Java has no operator overloading, so ByteString and its subtypes, `Bigint` and `BigInteger` expose `.equals(...)` for value comparison. The parser treats a one-argument `.equals` call as strict equality. It compiles to the same `===` AST node that `==` produces in TypeScript:

```java
assertThat(hash160(pubKey).equals(pubKeyHash));        // ByteString equality
assertThat(x.equals(BigInteger.valueOf(7)));           // BigInteger equality
assertThat(count.eq(Bigint.ZERO));                     // Bigint equality (`neq` is the negation)
```

Do not use `==` or `!=` between two `Bigint` or `BigInteger` objects. The Rúnar compiler accepts it, but javac compares references, so a native test gets a different answer from the script. `==` is safe for `boolean` and other primitives.

There is no `Runar.eq(...)` helper.

---

## Operators

The infix operators work only where javac allows them, that is on primitives such as `boolean` and the `int` of a loop header. On `Bigint` and `BigInteger` values, call a method:

| `Bigint` | `BigInteger` | AST |
|----------|--------------|-----|
| `a.plus(b)`, `a.minus(b)`, `a.times(b)` | `a.add(b)`, `a.subtract(b)`, `a.multiply(b)` | `+`, `-`, `*` |
| `a.div(b)`, `a.mod(b)` | `a.divide(b)`, `a.mod(b)` | `/`, `%` |
| `a.eq(b)`, `a.neq(b)` | `a.equals(b)`, `!a.equals(b)` | `===`, `!==` (`!a.equals(b)` is `!(a === b)`) |
| `a.gt(b)`, `a.lt(b)`, `a.ge(b)`, `a.le(b)` | `a.compareTo(b) > 0` (and `<`, `>=`, `<=`) | comparison |
| `a.shl(b)`, `a.shr(b)` | `a.shiftLeft(n)`, `a.shiftRight(n)` | `OP_LSHIFT`, `OP_RSHIFT` |
| `a.and(b)`, `a.or(b)`, `a.xor(b)` | `a.and(b)`, `a.or(b)`, `a.xor(b)` | bitwise |

`&&`, `||` and `!` are the logical operators on `boolean`, and `cond ? a : b` is a ternary expression. `BigInteger.shiftLeft` / `shiftRight` take an `int`, so give them an integer literal.

When the contract runs as native Java, the `Bigint` methods follow the script: `div` and `mod` truncate toward zero, and `shl`, `shr`, `and`, `or` and `xor` work on the script number's bytes and throw where the script fails. The `BigInteger` methods are the JDK's and do not: the script's `-7 mod 3` is `-1`, `BigInteger.mod` returns `2`. Prefer `Bigint` in contracts that use these operators. See [Native operators are not Script operators](../testing-guide.md#native-operators-are-not-script-operators).

---

## Assertions and Loops

Assertions are function calls on `assertThat` from `runar.lang.Builtins`:

```java
assertThat(checkSig(sig, pubKey));
assertThat(count.gt(Bigint.ZERO));
```

Java does not have a first-class assertion statement in the Rúnar subset — always use the `assertThat(...)` form, and static-import it at the top of your file.

Only bounded `for` loops with a literal iteration count are supported:

```java
for (int i = 0; i < 5; i = i + 1) {
    ...
}
```

The loop must declare exactly one loop variable and have exactly one update expression. `while`, `do/while`, `for-each`, and `switch` are rejected at parse time.

---

## Examples

### Stateless Contract (P2PKH)

```java
package runar.examples.p2pkh;

import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.Addr;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;

import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.checkSig;
import static runar.lang.Builtins.hash160;

// Contract classes in .runar.java files are package-private so that javac
// accepts the compound .runar.java suffix (which does not match a bare
// public class name). Cross-package consumers use the typed wrappers
// emitted by the Rúnar SDK codegen.
class P2PKH extends SmartContract {

    @Readonly Addr pubKeyHash;

    P2PKH(Addr pubKeyHash) {
        super(pubKeyHash);
        this.pubKeyHash = pubKeyHash;
    }

    @Public
    void unlock(Sig sig, PubKey pubKey) {
        assertThat(hash160(pubKey).equals(pubKeyHash));
        assertThat(checkSig(sig, pubKey));
    }
}
```

### Stateful Contract (Counter)

```java
package runar.examples.counter;

import runar.lang.StatefulSmartContract;
import runar.lang.annotations.Public;
import runar.lang.types.Bigint;

import static runar.lang.Builtins.assertThat;

class Counter extends StatefulSmartContract {

    Bigint count;

    Counter(Bigint count) {
        super(count);
        this.count = count;
    }

    @Public
    void increment() {
        this.count = this.count.plus(Bigint.ONE);
    }

    @Public
    void decrement() {
        assertThat(this.count.gt(Bigint.ZERO));
        this.count = this.count.minus(Bigint.ONE);
    }
}
```

`count` has no `@Readonly` annotation, so it is a mutable state field on `StatefulSmartContract`. Assignments to `this.count` generate the state continuation output when the method returns.

---

## Testing Java Contracts

Java contracts are tested with JUnit 5. Builtins such as `hash160` and `checkSig` throw outside the simulator, so call the contract through `ContractSimulator`:

```java
package runar.examples.p2pkh;

import org.junit.jupiter.api.Test;
import runar.lang.runtime.ContractSimulator;
import runar.lang.runtime.MockCrypto;
import runar.lang.types.Addr;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

class P2PKHSimulatorTest {

    private static final PubKey PK = PubKey.fromHex(
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    private static final Sig ANY_SIG = Sig.fromHex("3006020101020101");

    @Test
    void unlocksWithMatchingPubKey() {
        P2PKH c = new P2PKH(MockCrypto.hash160(PK));
        assertDoesNotThrow(() -> ContractSimulator.stateless(c).call("unlock", ANY_SIG, PK));
    }

    @Test
    void rejectsWrongPubKeyHash() {
        P2PKH c = new P2PKH(Addr.fromHex("00".repeat(20)));
        assertThrows(AssertionError.class, () -> ContractSimulator.stateless(c).call("unlock", ANY_SIG, PK));
    }
}
```

`checkSig` and `checkMultiSig` are mocked: they check that the arguments are present (and, for multisig, the counts), not the signature. A test that passes here says nothing about signature validity. Hash functions (`hash160`, `hash256`, `sha256`, `ripemd160`) and the WOTS+, SLH-DSA, Rabin and NIST P-256/P-384 verifiers run real implementations. `checkPreimage` holds only for the BIP-143 preimage of the spending transaction the call describes (`callStateful`, or `callWithSpend` for a stateless contract) and throws when the call describes none.

To check that a source file is valid Rúnar, run it through the compiler frontend (parse, validate, typecheck, fixed-array expansion, ANF lowering):

```java
runar.lang.sdk.CompileCheck.run(java.nio.file.Path.of("P2PKH.runar.java"));
```

---

## Runtime Package

The `runar-java` package (`packages/runar-java/`) provides:

- **Base classes:** `SmartContract`, `StatefulSmartContract`
- **Annotations:** `@Public`, `@Readonly`, `@Stateful`, `@EmbedAlways`, `@Sighash` (all in `runar.lang.annotations`). `@EmbedAlways` goes on a field and `@Sighash` on a method.
- **Types:** `Addr`, `Sig`, `PubKey`, `ByteString`, `Point`, `P256Point`, `P384Point`, `Sha256Digest`, `SigHashPreimage`, `RabinSig`, `RabinPubKey`, `Ripemd160`, `OpCodeType` — all in `runar.lang.types`. `FixedArray` is **not** among them: it is unsupported on this surface — see [`FixedArray` is not supported on the Java surface](#fixedarray-is-not-supported-on-the-java-surface).
- **Builtins:** `Builtins.assertThat`, `Builtins.hash160`, `Builtins.checkSig`, and peers (static methods)
- **Off-chain simulator:** `runar.lang.runtime`
- **SDK:** `RunarContract`, `Provider`, `Signer`, transaction builders, `PreparedCall` (`runar.lang.sdk`), and `CompileCheck`

Requires JDK 17 as the compile target (JDK 21 LTS works for local development). The toolchain is Gradle 8; no Spring, Jakarta EE, Guice, or Guava.

---

## Current Limitations

- **Package-private contracts only.** The compound `.runar.java` filename forces contract classes to be package-private. Another package cannot instantiate the class directly.
- **No string literals in contract source.** Use `ByteString.fromHex("...")` for raw bytes.
- **No unicode escapes.** `\uXXXX` is rejected anywhere in the source, comments and strings included, because javac decodes it before it reads comments. Write the character itself.
- **`FixedArray` cannot be declared at all.** Not a "length must be a literal" restriction — an integer literal in a Java type-argument list is a javac *syntax* error, so no spelling works. It is unsupported on this surface by decision; see [`FixedArray` is not supported on the Java surface](#fixedarray-is-not-supported-on-the-java-surface). Use individual scalar properties, which emit byte-identical script.
- **No nested blocks, try/catch, lambdas, switch expressions, or non-Rúnar annotations.** The parser rejects anything outside the frozen Rúnar subset.
