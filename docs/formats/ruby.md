# Ruby Contract Format

**Status:** Experimental
**File extension:** `.runar.rb`
**Supported compilers:** TypeScript, Go, Rust, Python, Zig, Ruby, Java (all seven)

---

## Overview

The Ruby format lets you write Runar contracts as Ruby classes extending `Runar::SmartContract` or `Runar::StatefulSmartContract`. Contracts use a lightweight DSL — `prop` for typed properties, `runar_public` for public method visibility, and `params` for private method parameter types. Instance variables use `@var` syntax.

All seven compilers (TypeScript, Go, Rust, Python, Zig, Ruby, Java) support `.runar.rb` parsing, so Ruby-format contracts produce identical Bitcoin Script across all compilers.

---

## Syntax

### Imports

```ruby
require 'runar'
```

The `require 'runar'` line is consumed by the parser but does not affect compilation. All Runar types and built-in functions are available regardless.

### Class Declaration

```ruby
require 'runar'

class P2PKH < Runar::SmartContract
  prop :pub_key_hash, Addr

  def initialize(pub_key_hash)
    super(pub_key_hash)
    @pub_key_hash = pub_key_hash
  end

  runar_public sig: Sig, pub_key: PubKey
  def unlock(sig, pub_key)
    assert hash160(pub_key) == @pub_key_hash
    assert check_sig(sig, pub_key)
  end
end
```

- Extend `Runar::SmartContract` (stateless) or `Runar::StatefulSmartContract` (stateful)
- One contract class per file
- Constructor must call `super(...)` as the first statement

### Properties

Properties are declared with the `prop` class method, which provides type information to the compiler:

```ruby
class Auction < Runar::StatefulSmartContract
  prop :auctioneer, PubKey, readonly: true    # immutable
  prop :highest_bidder, PubKey                # mutable (stateful)
  prop :highest_bid, Bigint                   # mutable (stateful)
  prop :deadline, Bigint, readonly: true      # immutable
```

- In `SmartContract`, all properties are automatically readonly
- In `StatefulSmartContract`, properties are mutable by default. Use `readonly: true` for immutable properties
- `prop` calls `attr_reader` (readonly) or `attr_accessor` (mutable) internally
- Properties are accessed as `@var` (instance variables), not `self.var`

### Method Visibility

| Ruby syntax | Runar visibility |
|------------|-----------------|
| `runar_public` before `def` | `public` (spending entry point) |
| `params` before `def` | `private` (inlined helper, with typed params) |
| No annotation | `private` (inlined helper, no params) |

```ruby
# Public method with typed params
runar_public sig: Sig, pub_key: PubKey
def unlock(sig, pub_key)
  ...
end

# Public method with no params
runar_public
def increment
  ...
end

# Private method with typed params
params a: Bigint, b: Bigint
def compute_threshold(a, b)
  a * b + 1
end
```

`runar_public` and `params` describe the next `def` only, and must come
directly before it: only another `runar_public`, `params` or `runar_sighash`
line may stand between them. A `prop`, a bare `private` / `public` marker, or
the end of the class in between is refused (F-0429), because the native DSL
would attach the visibility to the `prop`'s reader instead, while the compiler
used to carry it on to the next method and publish it.

### Name Conversion

All Ruby snake_case identifiers are converted to camelCase in the AST:

| Ruby | AST |
|------|-----|
| `pub_key_hash` | `pubKeyHash` |
| `highest_bid` | `highestBid` |
| `check_sig` | `checkSig` |
| `extract_locktime` | `extractLocktime` |
| `ec_mul_gen` | `ecMulGen` |

Special cases:
- `initialize` becomes the constructor
- `@prop` becomes `this.prop`
- `verify_wots` maps to `verifyWOTS` (not `verifyWots`)
- All SLH-DSA variants have explicit mappings (e.g., `verify_slh_dsa_sha2_128s` → `verifySLHDSA_SHA2_128s`)

### Identifier Collision Rule

The snake_case to camelCase conversion is not injective: two different identifiers may convert to the same Rúnar name (e.g., `k` and `k_` both become `k`). A contract that declares two distinct source spellings that map to one Rúnar name is refused with: `identifier collision: '<a>' and '<b>' both convert to '<name>'; rename one of them`. Single use of one spelling, or one identifier that maps to a different name (`sum_` → `sum`), is fine.

### Property Access

Ruby contracts use instance variables (`@var`) to access properties:

```ruby
assert hash160(pub_key) == @pub_key_hash    # reads property
@count += 1                                  # mutates property (stateful)
@highest_bidder = bidder                     # assigns property (stateful)
```

---

## Compiler Directives

```ruby
class Directives < Runar::SmartContract
  prop :pub_key_hash, Addr
  prop :deploy_tag, ByteString, embed_always: true     # @embedAlways

  runar_sighash 'SINGLE|FORKID'                        # @sighash
  runar_public sig: Sig, pub_key: PubKey
  def spend_single(sig, pub_key)
    ...
  end
end
```

- `embed_always: true` is a `prop` option like `readonly: true`.
- `runar_sighash 'FLAGS'` is a class macro that applies to the next `def`. It
  may come before or after that method's `runar_public` line, and takes exactly
  one string literal. (It is a separate macro, not a `runar_public` keyword,
  because `runar_public`'s keywords are parameter names.) A `runar_sighash`
  with no `def` after it is an error.
- Both are understood by the `runar` gem, so the contract still runs as Ruby.

The flag list is the same as the `.runar.ts` `@sighash` directive: `|`-separated
names from `ALL`, `NONE`, `SINGLE`, `FORKID`, `ANYONECANPAY`, exactly one base
type (`ALL`/`NONE`/`SINGLE`), and `FORKID` is mandatory. Every tier refuses — it
never ignores — a sighash spelling on a non-public method, two on one method, a
malformed argument, a bad flag set, and either directive on the wrong kind of
member. A `@sighash` / `@embedAlways` COMMENT is rejected on this surface
(the parser does not read comments), with an error naming the spelling above.
See [Compiler Directives](../language-reference.md#compiler-directives) for what
the two directives do, and `examples/ruby/compiler-directives/` for a worked
port of both (N-093).

## Type Mappings

| Ruby Type | Runar AST Type |
|-----------|---------------|
| `Bigint` / `Integer` / `Int` | `bigint` |
| `Boolean` | `boolean` |
| `ByteString` | `ByteString` |
| `PubKey` | `PubKey` |
| `Sig` | `Sig` |
| `Addr` | `Addr` |
| `Sha256` | `Sha256` |
| `Ripemd160` | `Ripemd160` |
| `SigHashPreimage` | `SigHashPreimage` |
| `RabinSig` | `RabinSig` |
| `RabinPubKey` | `RabinPubKey` |
| `Point` | `Point` |
| `readonly: true` | Marks property `readonly: true` |

Types are Ruby constants resolved at class load time. A typo (`Biigint`) raises `NameError` immediately — before any Runar tooling runs.

---

## Operators

| Ruby | AST / Bitcoin Script |
|------|---------------------|
| `==` / `!=` | `===` / `!==` (strict equality) |
| `**` | `pow()` call |
| `&&` / `\|\|` / `!` | `&&` / `\|\|` / `!` |
| `<<` / `>>` | `OP_LSHIFT` / `OP_RSHIFT` |
| `x ? a : b` | ternary expression |

Two mixes need parentheses, because Ruby groups them differently than Rúnar's
other surfaces: `a | b ^ c` and `~a ** b`. Every compiler refuses them without.

---

A contract method named `send` (as in the FungibleToken example) replaces Ruby's `Object#send` on contract
instances. Host code that reflects on a contract must call `__send__`.

---

## Assertions

Ruby contracts use the `assert` keyword (no parentheses required):

```ruby
assert check_sig(sig, pub_key)
assert amount > 0
assert hash160(pub_key) == @pub_key_hash
```

Compiles to the same AST as all other formats: `CallExpr { callee: "assert", args: [...] }`.

---

## Loops

Only bounded `for` loops are supported, using Ruby's range syntax:

```ruby
for i in 0...5         # i = 0, 1, 2, 3, 4  (exclusive upper bound)
  ...
end

for i in 0..4          # i = 0, 1, 2, 3, 4  (inclusive upper bound)
  ...
end

for i in a...b do      # 'do' keyword is optional
  ...
end

for i in 5.downto(2)   # i = 5, 4, 3, 2  (counting DOWN, inclusive bound)
  ...
end
```

Ruby's range operators only ever ascend — `(5..2)` is empty — so a countdown is
spelled with `Integer#downto`, the language's own countdown verb. It returns an
Enumerator and `for x in enum` is valid Ruby over one, so the header iterates
the same values here that it does in Ruby.

---

## Byte Literals

```ruby
data = 'deadbeef'                  # single-quoted hex byte string; a backslash escape is refused
hash = "cafebabe"                  # double-quoted also works
```

---

## Examples

### Stateless Contract (P2PKH)

```ruby
require 'runar'

class P2PKH < Runar::SmartContract
  prop :pub_key_hash, Addr

  def initialize(pub_key_hash)
    super(pub_key_hash)
    @pub_key_hash = pub_key_hash
  end

  runar_public sig: Sig, pub_key: PubKey
  def unlock(sig, pub_key)
    assert hash160(pub_key) == @pub_key_hash
    assert check_sig(sig, pub_key)
  end
end
```

### Stateful Contract (Counter)

```ruby
require 'runar'

class Counter < Runar::StatefulSmartContract
  prop :count, Bigint

  def initialize(count)
    super(count)
    @count = count
  end

  runar_public
  def increment
    @count += 1
  end

  runar_public
  def decrement
    assert @count > 0
    @count -= 1
  end
end
```

### EC Operations (Schnorr ZKP)

```ruby
require 'runar'

class SchnorrZKP < Runar::SmartContract
  prop :pub_key, Point

  def initialize(pub_key)
    super(pub_key)
    @pub_key = pub_key
  end

  runar_public r_point: Point, s: Bigint
  def verify(r_point, s)
    # s in [1, n), n = the secp256k1 group order (malleability gate)
    assert within(s, 1, 115792089237316195423570985008687907852837564279074904382605163141518161494337)
    # both points on the curve (rejects the all-zero identity as pub_key)
    assert ec_on_curve(r_point)
    assert ec_on_curve(@pub_key)
    # Fiat-Shamir: the challenge is derived on-chain, never chosen by the spender
    e = bin2num(hash256(cat(r_point, @pub_key)))
    s_g = ec_mul_gen(s)
    e_p = ec_mul(@pub_key, e)
    rhs = ec_add(r_point, e_p)
    assert ec_point_x(s_g) == ec_point_x(rhs)
    assert ec_point_y(s_g) == ec_point_y(rhs)
  end
end
```

---

## Testing Ruby Contracts

Ruby contracts are tested natively using RSpec with the `runar` gem:

```ruby
require_relative '../spec_helper'
require_relative 'P2PKH.runar'

RSpec.describe P2PKH do
  it 'unlocks with valid signature' do
    pk = mock_pub_key
    c = P2PKH.new(hash160(pk))
    expect { c.unlock(mock_sig, pk) }.not_to raise_error
  end

  it 'fails with wrong public key' do
    pk = mock_pub_key
    wrong_pk = '03' + '00' * 32
    c = P2PKH.new(hash160(pk))
    expect { c.unlock(mock_sig, wrong_pk) }.to raise_error(RuntimeError)
  end
end
```

Signature checks run real verification: `check_sig` verifies ECDSA over a fixed test message, not a transaction sighash, and `mock_sig` / `mock_pub_key` are a real signature and key that pass it. Only `check_preimage` is stubbed and always returns `true`. Hash functions (`hash160`, `sha256`, etc.) use real implementations via `digest` and `openssl`.

---

## Runtime Package

The `runar-lang` gem (`packages/runar-rb/`) provides:

- **Types**: `Bigint`, `ByteString`, `PubKey`, `Sig`, `Addr`, `Point`, etc. (Ruby constants)
- **Base classes**: `Runar::SmartContract`, `Runar::StatefulSmartContract`
- **DSL methods**: `prop`, `runar_public`, `params`
- **Signature checks**: `check_sig`, `verify_wots`, `verify_slh_dsa_*` (real verification over the arguments; `check_sig` uses a fixed test message); `check_preimage` (stubbed, always returns true)
- **Real hashes**: `hash160`, `hash256`, `sha256`, `ripemd160` (via `digest`/`openssl`)
- **Real EC**: `ec_add`, `ec_mul`, `ec_mul_gen`, `ec_negate`, `ec_on_curve`, etc. (pure Ruby secp256k1)
- **Math**: `safediv`, `sqrt`, `gcd`, `clamp`, `sign`, `pow`, `mul_div`, `percent_of`, `log2`

Zero external dependencies. EC operations use pure Ruby integer arithmetic with secp256k1 curve parameters.

---

## IDE Support (Ruby LSP)

The `runar-lang` gem includes a built-in [Ruby LSP](https://shopify.github.io/ruby-lsp/) addon that provides IDE features for `.runar.rb` contract files:

- **Hover documentation** for builtin functions (`sha256`, `check_sig`, `pow`, etc.), type constants (`Bigint`, `ByteString`, etc.), and DSL methods (`prop`, `runar_public`, `params`)
- **Autocompletion** for type constants and builtin function names
- **Go-to-definition** for properties declared with `prop`
- **Instance variable indexing** — `prop :count, Bigint` teaches the LSP that `@count` exists

### Setup

1. Add `runar-lang` to your project's `Gemfile`:
   ```ruby
   gem 'runar-lang', path: 'packages/runar-rb'
   ```
2. Install the [Ruby LSP extension](https://marketplace.visualstudio.com/items?itemName=Shopify.ruby-lsp) in VS Code
3. Run `bundle install` — the addon is discovered automatically

The addon only activates for files ending in `.runar.rb`, so it won't interfere with regular Ruby code in the same project.

---

## Design Rationale

Ruby has no native type annotations for instance variables or method parameters. The `prop`/`runar_public`/`params` DSL was chosen over alternatives (YARD tags, Sorbet, RBS) because types in Runar are **compilation inputs that drive code generation**, not documentation. The DSL keeps types in the code channel where Ruby's constant resolution provides free validation (a typo raises `NameError` immediately).

See `packages/runar-rb/DESIGN.md` for the full design rationale.
