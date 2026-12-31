# Rúnar Language Grammar

**Version:** 1.0.0-rc.1
**Status:** Draft

This document defines the formal grammar for Rúnar, a strict subset of TypeScript designed for compilation to Bitcoin SV Script. Rúnar source files are valid TypeScript that can be type-checked by `tsc`, but only the constructs defined here are accepted by the Rúnar compiler.

---

## 1. Notation

The grammar is specified in Extended Backus-Naur Form (EBNF) with the following conventions:

| Notation        | Meaning                              |
|-----------------|--------------------------------------|
| `'literal'`     | Terminal string                      |
| `A B`           | Sequence                            |
| `A \| B`        | Alternation                          |
| `[ A ]`         | Optional (zero or one)               |
| `{ A }`         | Repetition (zero or more)            |
| `( A )`         | Grouping                            |
| `/* comment */` | Informal description                 |

---

## 2. Source File Structure

A Rúnar source file contains exactly one contract. Imports are restricted to the Rúnar standard library.

```ebnf
SourceFile
    = { ImportDeclaration }
      ContractDeclaration
    ;

ImportDeclaration
    = 'import' '{' ImportSpecifierList '}' 'from' StringLiteral ';'
    ;

ImportSpecifierList
    = ImportSpecifier { ',' ImportSpecifier }
    ;

ImportSpecifier
    = Identifier [ 'as' Identifier ]
    ;
```

### Import Restrictions

- The `from` path MUST be one of the allowed Rúnar library modules (e.g., `'runar-lang'`).
- Arbitrary filesystem or npm imports are **disallowed**.
- Re-exports and namespace imports (`import * as`) are **disallowed**.

---

## 3. Contract Declaration

```ebnf
ContractDeclaration
    = [ 'export' ] 'class' Identifier 'extends' BaseClass '{'
          { PropertyDeclaration }
          ConstructorDeclaration
          { MethodDeclaration }
      '}'
    ;

BaseClass
    = 'SmartContract'
    | 'StatefulSmartContract'
    | 'UnsafeSmartContract'
    ;
```

### Rules

- Exactly one class per file.
- The class MUST extend `SmartContract` (stateless), `StatefulSmartContract` (stateful), or `UnsafeSmartContract` (stateless, plus the raw `asm()` escape hatch — see the note below).
- `UnsafeSmartContract` is `SmartContract` plus one additional builtin:
  `asm({ body, in_arity, out_arity })`, which splices verbatim opcode bytes into the emitted script.
  `body` is a hex string (or an array form built from opcode helpers). The compiler does not interpret those
  bytes — it lowers them to a `raw_script` ANF node (see `spec/ir-format.md` section 4.19), which is
  opaque to every analysis: dead-code elimination must not remove it, the stack model cannot verify
  the declared arity, and no type information crosses it. Use of this base class moves the burden of
  stack-shape correctness entirely onto the contract author.
- `StatefulSmartContract` automatically handles preimage verification and state continuation for public methods. Specifically, the ANF lowerer implicitly injects a `txPreimage: SigHashPreimage` parameter, a `checkPreimage(txPreimage)` assertion at method entry, and state continuation code (via `addOutput`) at method exit. Developers do not need to write these explicitly.
- Decorators are **disallowed**.
- Generic type parameters on the class are **disallowed**.

---

## 4. Property Declarations

```ebnf
PropertyDeclaration
    = [ 'readonly' ] Identifier ':' Type [ '=' Literal ] ';'
    ;
```

### Semantics

- **`readonly`** properties are immutable. They are set in the constructor and cannot be reassigned. They are embedded in the locking script at deployment time.
- **Non-`readonly`** properties are stateful. They can be modified within public methods and their new values are propagated across transactions via `OP_PUSH_TX`. Contracts with mutable properties should extend `StatefulSmartContract`, which automatically handles preimage verification and state continuation.
- Properties MAY have literal initializers at the declaration site (e.g., `count: bigint = 0n`). Properties with initializers do not need to be passed as constructor parameters or assigned in the constructor body. Only literal values are allowed as initializers (`bigint`, `boolean`, `ByteString`).
- Access modifiers (`public`, `private`, `protected`) on properties are **optional** but have no semantic effect in Rúnar -- all properties are accessible within the contract.

---

## 5. Constructor

```ebnf
ConstructorDeclaration
    = 'constructor' '(' ParameterList ')' '{'
          SuperCall
          { ConstructorStatement }
      '}'
    ;

SuperCall
    = 'super' '(' ArgumentList ')' ';'
    ;

ConstructorStatement
    = PropertyAssignment
    | VariableDeclaration
    | ExpressionStatement
    ;

PropertyAssignment
    = 'this' '.' Identifier '=' Expression ';'
    ;
```

### Rules

- The constructor MUST call `super(...)` as its first statement.
- `super(...)` in a method is a compile error.
- The `super(...)` call MUST pass **all** declared properties that have no declaration initializer, in declaration order.
- Every property that has no declaration initializer MUST be assigned exactly once in the constructor body (via `this.x = ...`). A property with an initializer (§4) need not be passed to `super(...)` or assigned: the initializer is its value. It may still be given one: `this.x = p;`, with `p` a constructor parameter, makes the argument the value and the initializer unused.
- The constructor body is not compiled into the locking script. The only statement in it that sets a value is a top-level `this.x = p;` where `p` is a constructor parameter. Every other write to a property or to a constructor parameter is a compile error in all seven compilers: a literal or computed value over an initializer (`x: bigint = 0n` with `this.x = 5n;`), a compound assignment, `++` or `--`, an array element, a write under `if` or `for`, a value other than a parameter for a property that also receives its argument, and a write in a contract method the constructor calls. Give the property a literal initializer, or pass the value as a constructor argument.
- `init()` on `.runar.go` and `.runar.rs` holds initializers, not a constructor body. Any statement in it other than `property = value` for a declared property is a compile error.
- A constructor adds no output: `addOutput`, `addRawOutput` or `addDataOutput` in it, or in a contract method it calls, is a compile error.
- A contract has at most one constructor: a second one (`constructor`, `__init__`, `initialize`, `init` on `.runar.zig`, or the class name on `.runar.java`) is a compile error.
- An `assert` in a constructor, or in a contract method it calls, is a compile error: it would not check the deployment arguments. Check them before deploying, or assert the condition in a public method.
- A call to any built-in other than `super(...)` in a constructor, or in a contract method it calls, is a compile error, whether or not its value is used: `safediv(1n, k)` there would check nothing. Compute or check the value before deploying. Property initializers (§4) are not affected.
- A local variable in a constructor is accepted and has no effect on the locking script.
- The constructor defines the contract's deployment parameters -- the values passed become the locking script.

---

## 6. Method Declarations

```ebnf
MethodDeclaration
    = MethodVisibility Identifier '(' ParameterList ')' ':' ReturnType MethodBody
    ;

MethodVisibility
    = 'public'
    | 'private'
    ;

ReturnType
    = 'void'      /* only for public methods */
    | Type         /* for private methods */
    | 'boolean'    /* for private methods */
    ;

MethodBody
    = '{' { Statement } '}'
    ;
```

### Public Methods

- Public methods are **entry points** -- they correspond to spending paths in the locking script.
- Public methods MUST return `void`.
- A public method of a `SmartContract` MUST end with an `assert(...)` call as its final statement, or with an `if`/`else` whose branches both end with one. This assert encodes the spending condition: if it fails, the transaction is invalid. Two base classes differ: a public method of an `UnsafeSmartContract` may instead end with a terminal `asm({...})` whose `out_arity` is 1 (an `if`/`else` whose branches each end in an `assert(...)` or such an `asm` also counts); and a public method of a `StatefulSmartContract` that changes state or emits an output (`addOutput`, `addRawOutput` or `addDataOutput`, directly or through a private helper) has no final-`assert` requirement, because the compiler appends the state-continuation check after its body, so such a method may end in a state assignment (for example `this.count++;`). A terminal stateful method, one that neither changes state nor emits an output, gets no continuation check and MUST still end with `assert(...)`; the compiler rejects it otherwise.
- Public methods MUST NOT contain a `return` statement, in either spelling. This is a consequence of the two rules above and of the fact that `return` has no early-exit semantics (see §9, Statement Restrictions): `return e;` would return a value from a `void` method, and `return;` would let the method terminate without reaching the `assert` that encodes its spending condition. Restructure the guard as an `if`/`else`, or move the logic into a private helper, where `return` is allowed.
- Parameters of public methods form part of the **unlocking script** (scriptSig).

### Private Methods

- Private methods are **helpers** -- they are inlined at call sites during compilation.
- Private methods may return a value.
- Private methods MUST NOT be called from outside the contract.
- Recursion (direct or mutual) is **disallowed**.

---

## 7. Parameter Lists

```ebnf
ParameterList
    = [ Parameter { ',' Parameter } ]
    ;

Parameter
    = Identifier ':' Type
    ;
```

- Default parameter values are **disallowed**.
- Rest parameters are **disallowed**.
- Destructuring parameters are **disallowed**.

---

## 8. Types

```ebnf
Type
    = 'bigint'
    | 'boolean'
    | 'ByteString'
    | 'PubKey'
    | 'Sig'
    | 'Sha256'
    | 'Ripemd160'
    | 'Addr'
    | 'SigHashPreimage'
    | 'RabinSig'
    | 'RabinPubKey'
    | 'Point'
    | FixedArrayType
    ;

FixedArrayType
    = 'FixedArray' '<' Type ',' IntegerLiteral '>'
    ;
```

### Type Descriptions

| Type              | Description                                    | Underlying   |
|-------------------|------------------------------------------------|--------------|
| `bigint`          | Arbitrary-precision integer (Script numbers)   | Script num   |
| `boolean`         | `true` or `false`                              | `OP_TRUE`/`OP_FALSE` |
| `ByteString`      | Immutable byte sequence                        | Stack bytes  |
| `PubKey`          | 33-byte compressed public key                  | ByteString   |
| `Sig`             | DER-encoded ECDSA signature + sighash byte     | ByteString   |
| `Sha256`          | 32-byte SHA-256 hash                           | ByteString   |
| `Ripemd160`       | 20-byte RIPEMD-160 hash                        | ByteString   |
| `Addr`            | 20-byte address (hash160 of pubkey)            | ByteString   |
| `SigHashPreimage` | Transaction sighash preimage                   | ByteString   |
| `RabinSig`        | Rabin signature (big integer)                  | bigint       |
| `RabinPubKey`     | Rabin public key (big integer)                 | bigint       |
| `Point`           | secp256k1 EC point (64 bytes: x[32] \|\| y[32]) | ByteString   |
| `FixedArray<T,N>` | Fixed-length array of N elements of type T     | N stack items|

### Disallowed Types

The following TypeScript types are **not permitted** in Rúnar:

- `number` -- use `bigint` instead
- `string` -- use `ByteString` instead
- `any`, `unknown`, `never`, `void` (except as method return)
- `null`, `undefined`
- `Array<T>`, `T[]` -- use `FixedArray<T, N>` instead
- Object types, interfaces, type aliases, union types, intersection types
- `Map`, `Set`, `Promise`, and all standard library types

### Fixed-Size Arrays

`FixedArray<T, N>` declares a compile-time-sized array of `N` elements of
type `T`. It is the only array type Rúnar supports -- there is no
dynamic `T[]`, no slices, no push/pop, and no length introspection
beyond the static `N`.

**Surface syntax (by format):**

| Format         | Declaration                                         |
|----------------|-----------------------------------------------------|
| TypeScript     | `board: FixedArray<bigint, 9> = [0n, 0n, ...];`     |
| Solidity-like  | `bigint[9] board;`                                  |
| Move-style     | `board: FixedArray<bigint, 9>,`                     |
| Go DSL         | `Board [9]runar.Bigint`                             |
| Rust DSL       | `board: [Bigint; 9]`                                |
| Python         | `board: FixedArray[Bigint, 9]`                      |
| Zig            | `board: [9]runar.Bigint`                            |
| Ruby           | `board: FixedArray[Bigint, 9]`                      |

The TypeScript parser is the reference. Other formats may not yet
implement fixed arrays in v1 of this feature; they are listed here so
the surface shape is agreed across compilers.

**Allowed element types:** any Rúnar primitive (`bigint`, `boolean`,
`ByteString`, `PubKey`, `Sig`, `Sha256`, `Ripemd160`, `Addr`, `Point`,
`SigHashPreimage`) plus a nested `FixedArray<T, M>`. `FixedArray<void,
N>` is a compile error.

**Length rule:** `N` must be a bigint literal `≥ 1`. `N = 0` and
negative lengths are compile errors. `N` may not be a constant
expression or an identifier.

**Allowed positions:** `FixedArray` types may appear **only** as a
property of a contract class. They are **not** permitted as:

- method parameters
- constructor parameters
- local variables (`let` / `const`)

The validator rejects these three uses with a source-located error. A private method's declared
return type is not rejected, but the elements of an array it returns cannot be read, so do not use
`FixedArray` as a return type either. If a
caller needs to pass N elements to a method, the caller must pass them
as N individual scalar parameters.

**Initializer:** required. A `FixedArray` cannot be a constructor
parameter, so without an initializer the property has no deploy-time
value, which is a compile error. The initializer must be an array
literal with exactly `N` elements, each of which is a literal value of
the element type (or, for nested `FixedArray<FixedArray<T,
M>, N>`, a nested array literal of the correct shape). Function-call
initializers are rejected. A mismatched length is a compile error.

```ts
// ok: literal initializer
board: FixedArray<bigint, 3> = [0n, 0n, 0n];

// error: no initializer, so no deploy-time value
data: FixedArray<ByteString, 2>;

// error: length mismatch
bad: FixedArray<bigint, 3> = [0n, 0n];

// error: non-literal element
bad: FixedArray<bigint, 3> = [0n, hash(x), 0n];
```

**Indexing semantics:**

`data[i]` on a `ByteString` is the unsigned value, 0 to 255, of the byte at index `i`, and its type is `bigint`. The same holds for every type of the `ByteString` family (`PubKey`, `Sha256`, `Point`, ...). The script fails when there is no byte at `i`: when `i` is negative, or equal to or greater than the length. A byte is read-only: `data[i] = v`, `data[i] += v` and `data[i]++` are compile errors. For the byte as a `ByteString`, use `substr(data, i, 1n)`. A value of any other type cannot be indexed.

The rest of this section is about `FixedArray`.

- `this.arr[K]` where `K` is a bigint literal in `[0, N)` lowers to a
  direct field access. The emitted Bitcoin Script is identical to a
  hand-rolled `this.arr_K` reference -- there is no array-like runtime
  object, no per-access cost, and no bounds check.
- `this.arr[K]` where `K` is a literal outside `[0, N)` is a compile
  error.
- `this.arr[expr]` where `expr` is a runtime expression lowers to an
  N-way dispatch. **Writes** hard-fail with `assert(false)` on
  out-of-range indices. **Reads** silently fall through to the last
  slot -- there is no implicit bounds check. If the caller cares, they
  must write `assert(i < N)` explicitly. This asymmetry is intentional:
  a bounds-checked read would require a preamble `assert` injected
  around every expression, which is awkward to thread through
  sub-expression contexts.
- Nested literal-index chains are supported: `this.grid[0][1]` lowers
  to a direct access on `grid__0__1`. Runtime indexing on a nested
  `FixedArray` is not supported in v1 and is a compile error.
- Only elements are writable. In a method, assigning the property as a whole
  (`this.arr = [a, b]`, `this.arr = c ? [a, b] : [d, e]`, `this.arr =
  this.other`) or a whole sub-array (`this.grid[0] = [a, b]`) is a compile
  error; write each element.

**Internal lowering.** The `expand-fixed-arrays` pass rewrites every
`FixedArray` property into `N` scalar sibling properties
`<base>__<i>` (for `i = 0..N-1`). Downstream passes (ANF lowering,
stack lowering, emit) see and operate on the siblings as if they were
hand-written. State serialization, ABI, and SDK all transparently
re-group the siblings back into a single logical array on read.

**Marker invariant.** The expansion pass attaches a synthetic marker
(`__syntheticArrayBase`) to each sibling it creates. The ABI / state
re-grouping step uses the marker to recognise compiler-generated
siblings. A hand-written contract that happens to have properties
named `foo__0`, `foo__1`, `foo__2` of the same type is **not**
re-grouped -- the marker is missing, so the regrouper leaves them as
independent scalars.

---

## 9. Statements

```ebnf
Statement
    = VariableDeclaration
    | AssignmentStatement
    | IfStatement
    | ForStatement
    | IncrementStatement
    | ExpressionStatement
    | ReturnStatement
    ;

VariableDeclaration
    = ('const' | 'let' | 'var') Identifier [ ':' Type ] '=' Expression ';'
    ;

AssignmentStatement
    = AssignmentTarget AssignmentOperator Expression ';'
    ;

AssignmentOperator
    = '=' | '+=' | '-=' | '*=' | '/=' | '%='
    ;

IncrementStatement
    = AssignmentTarget ( '++' | '--' ) ';'
    | ( '++' | '--' ) AssignmentTarget ';'
    ;

AssignmentTarget
    = Identifier
    | 'this' '.' Identifier
    | Identifier '[' Expression ']'
    | 'this' '.' Identifier '[' Expression ']'
    ;

IfStatement
    = 'if' '(' Expression ')' Block [ 'else' ( IfStatement | Block ) ]
    ;

Block
    = '{' { Statement } '}'
    ;

ForStatement
    = 'for' '(' ('let' | 'var') Identifier [ ':' 'bigint' ] '=' Expression ';'
                ( Identifier RelOp Expression | Expression RelOp Identifier ) ';'
                Identifier ( '++' | '--' ) ')' Block
    ;
(* All three Identifiers denote the SAME variable -- the loop iterator.
   EBNF cannot express that equality, so it is a Statement Restriction
   below rather than a production. The condition's left-hand side in
   particular is not an arbitrary Expression: see W4. The second
   condition form is the reversed spelling (`10n > i`); the parser
   rewrites it to the first (`i < 10n`) by swapping the operands and
   mirroring RelOp, so every restriction below applies to the rewritten
   condition. See N-115 under Statement Restrictions. *)

RelOp
    = '<' | '<=' | '>' | '>='
    ;

ExpressionStatement
    = Expression ';'
    ;

ReturnStatement
    = 'return' [ Expression ] ';'
    ;
```

> **Compound assignment desugaring:** Compound assignment operators (`+=`, `-=`, `*=`, `/=`, `%=`) are desugared by the parser into simple assignments. For example, `x += e` becomes `x = x + e`, and `this.p -= e` becomes `this.p = this.p - e`. The resulting AST contains only plain `=` assignments with a binary expression on the right-hand side. This desugaring happens at parse time (pass 01) and is transparent to all subsequent compiler passes.

### Statement Restrictions

- **Expression statements**: a comparison MUST NOT be an expression statement, also under `!`, as an operand of `&&` / `||` or in an arm of `? :`. Its result would be lost, so `a == b;` would check nothing. Nor MAY any other expression be a statement, except a call, `++` or `--`: `!ok;`, `ok;` and `a + 1;` are refused. A call statement MUST NOT call a built-in that returns a boolean (`checkSig(sig, pk);`), nor a method that returns a comparison or such a call, directly or through another method, even when that method also asserts, writes state or adds outputs. It MUST NOT call another built-in that returns a value, unless the built-in can fail the script by itself (`safediv`, `sqrt`, `ecAdd`; `docs/language-reference.md` lists them). A call behind `&&`, `||` or `? :` MUST NOT be a statement. A comparison, a boolean built-in call, or a call to such a method MUST NOT be discarded with `_ = e` (`.runar.go`) or `let _ = e` (`.runar.rs`, `.runar.move`). In `.runar.rs` and `.runar.move` the last expression of a method is its return value only when the method declares a return type. (F-0717; `conformance/negatives/f0717-unused-comparison-parity.test.ts` is the seven-tier gate.)
- **Assignment targets**: the target of `=`, of a compound assignment and of `++` / `--` MUST be a local variable, a parameter, a contract property (`this.x`) or an element of a `FixedArray` property (`this.arr[i]`, with exactly as many indices as the property's declared `FixedArray` nesting: `this.grid[0][1]` on a two-dimensional `grid`). A conditional (`(c ? this.a : this.b) = 5n`), an array or tuple pattern (`[this.a, this.b] = [this.b, this.a]`), a call, an arithmetic expression, a literal, an element indexed past its property's nesting (`this.arr[i][0n] = 5n` on a one-dimensional `arr`), and an element of a `FixedArray` property reached through anything but the contract (`x.arr[0n] = 5n`) are compile errors in all seven compilers on every surface where the spelling parses (F-0034; `conformance/negatives/f0034-non-lvalue-assignment-target.test.ts` is the seven-tier gate and lists the shapes it pins). Swap two properties through an explicit temporary. A contract receiver or a target wrapped in parentheses or an `as` cast is the receiver or target itself: `(this).a = 5n`, `(this as T).a = 5n`, `(this.a) = 5n` and `(this.a as bigint) = 5n` on the TypeScript surface, and `(this).a = v` on the Java surface, compile to the script of `this.a = ...` in all seven compilers, and the rules that apply to `this.a` (readonly, affine use) apply to the wrapped spelling (F-0039; `conformance/negatives/f0039-wrapped-this-receiver.test.ts`). The rule is not yet uniform outside those shapes, and nothing here should be read as claiming it is: a non-null assertion (`this!.a = 5n`, `this.a! = 5n`) is the plain write in the TypeScript, Go and Rust compilers and a parse error in the other four, whose TypeScript-surface parsers have no postfix `!`; a parenthesised or dereferenced receiver on the Go, Python and Move surfaces (`(c).A = v`, a statement-leading `(self).a = v`, `(*contract).a = v`) is the plain write in some compilers and a parse or type error in others; and `self = 5` on the Python and Ruby surfaces declares a local in some compilers and is refused in others. In each of these a compiler that accepts the spelling emits the plain write (or, for `self = 5`, a local); none drops the write.

- **Variable declarations**: `const` variables cannot be reassigned. `let` variables can be reassigned but not re-declared in the same scope. Neither can `const` (or `var`), in any combination. A scope is one statement list -- a method or constructor body, an `if` branch, an `else` branch, a loop body -- and a method's parameters belong to its body's top-level scope, so `let p = ...` at the top of a method whose parameter is `p` is a re-declaration; a loop's iterator belongs to the loop header, not to its body. A declaration in a nested statement list that reuses an outer name is not a same-scope re-declaration and is not refused by this rule (N-509; `conformance/negatives/n509-redeclare-same-scope-parity.test.ts` is the seven-tier gate). `var` is accepted as a spelling of `let` -- a mutable local with identical semantics and identical emitted script (no function-scope hoisting, no use-before-declaration) -- on the TypeScript surface, in statement position and in a `for` initializer, in all seven compilers (N-054). A declaration list declares **exactly one** variable -- `let a = 1n, b = 2n;` is an error, in statement position and in a for-initializer alike. The VariableDeclaration production above already admits only one declarator; the rule is restated here because it is enforced, not merely implied.
  - Like the for-loop left-hand-side rule, this is a spending-condition rule. Every declarator after the first used to be discarded before the AST was built, and the value is not always what is lost: a private helper carrying the contract's guard, called from a for-initializer's second declarator, compiled to byte-identical output to the same loop with the declarator deleted (`008b519c77` either way), and `@bsv/sdk` `Spend.validate()` accepted a value the guard exists to reject. The dropped name is never referenced again, so nothing downstream can catch it as an undeclared variable. (W5; `conformance/negatives/N43-multi-declarator-statement.runar.ts` and `N44-for-init-extra-declarator.runar.ts` are the seven-tier gates.)
  - On the `.runar.py` and `.runar.rb` surfaces there is no declaration keyword: a plain `name = expr` declares a local when `name` is not yet a local of the method, and assigns otherwise. A parameter is not a local in that sense, so `b = b + 1` on a parameter `b` is a declaration. At the top level of a method it is refused by the rule above. Inside an `if` branch or a loop body it would be a block-local that shadows the parameter, leaving the parameter unchanged after the block, and it is refused with its own diagnostic; copy the parameter into a local before the block and assign to that. The compound form `b += 1` is an assignment and is accepted. (F-0035; `conformance/negatives/f0035-py-rb-parameter-rebind-in-block.test.ts` is the seven-tier gate.)
  - On the same two surfaces a `for` loop variable must not name a parameter or a local already bound in the method, nor a property of the contract (a bare name that is not a local reads the property on these surfaces). Python and Ruby keep the last iterated value in the variable after the loop, while Rúnar scopes the loop variable to the loop body, so a read after the loop would see the old value; the loop is refused with its own diagnostic. This also refuses a nested loop that reuses the enclosing loop's variable name. Two sequential loops may reuse one name. (F-0428; `conformance/negatives/f0428-py-rb-loop-variable-rebind-parity.test.ts` is the seven-tier gate.)
- **For loops**: MUST be bounded. The loop bound (the right-hand side of the comparison) MUST be a compile-time constant integer literal or `const` variable initialized to a literal. The **left**-hand side of the comparison MUST be the loop variable itself -- not a computed expression (`i + 1n < 2n`), and not a different variable (`j < 3n`). The loop variable MUST use simple increment (`++`) or decrement (`--`). Nested loops are allowed but the total unrolled iteration count must be statically determinable.
  - The reversed spelling is accepted. When the RIGHT-hand side of a `<`, `<=`, `>` or `>=` condition is the loop variable and the left-hand side is not, the parser swaps the operands and mirrors the operator before any rule above is checked: `10n > i` is `i < 10n`, `10n >= i` is `i <= 10n`, `0n < i` is `i > 0n`, `0n <= i` is `i >= 0n`. The two spellings compile to byte-identical script in every compiler and on every input format with a loop comparison (TypeScript, Solidity-like, Move `while`, Go, Zig `while`, Java). Nothing else is rewritten, so `i + 1n < 2n` and `j < 3n` are still rejected, and a mirrored condition still has to agree with the update direction. (N-115; `conformance/negatives/n115-reversed-loop-condition-parity.test.ts` is the seven-tier gate.)
  - The left-hand-side rule is a spending-condition rule, not a style rule. The loop is unrolled at compile time as `start + k*step` and the trip count comes from the bound alone, so `for (let i = 0n; i + 1n < 2n; i++)` runs ONCE in the source language and TWICE in the emitted script. A contract whose first lap checks a signature and whose second lap overwrites the result spends on an EMPTY signature: measured through `@bsv/sdk` `Spend.validate()`, `i + 1n < 2n` accepted it and the semantically identical `i < 1n` rejected it. (W4; `conformance/negatives/N40-loop-computed-condition-left.runar.ts` and `N41-loop-condition-stray-variable.runar.ts` are the seven-tier gates.)
  - The comparison direction MUST agree with the update: `<` / `<=` with `++`, `>` / `>=` with `--`. (`conformance/negatives/N42-loop-direction-mismatch.runar.ts`.)
  - The loop variable is read-only inside the loop body: `i = e`, `i += e`, `i++` and `--i` on it are refused, in any expression position and at any nesting depth. The trip count comes from the loop header alone and the loop variable is rebound on every lap, so a write to it could not change which laps run -- a lap the source skips would still execute. A body-local declaration of the same name, or a nested loop reusing it, is a different binding and stays writable. (`conformance/negatives/f0028-loop-variable-read-only.test.ts`.)
- **Output intrinsics in a loop body**: `this.addOutput`, `this.addRawOutput` and `this.addDataOutput` MUST NOT be called inside a loop body, directly or through a private helper called there. A loop body lowers into its own scope whose declared outputs never reach the method's output list, so the state continuation would commit to fewer outputs than the transaction actually creates -- a covenant no shipped SDK can spend, whose successor is unspendable. Declare the outputs at the method's top level. (R-127; `conformance/negatives/N30-output-intrinsic-in-loop.runar.ts` is the seven-tier gate.)
- **While loops, do-while loops**: **disallowed**. The one exception is a spelling: the Zig and Move surfaces have no counted `for`, so their parsers read a `while` over a declared induction variable, with a constant bound and a unit step, as a `for` loop. Every other `while` is refused.
- **Switch statements**: **disallowed** (use if/else chains).
- **Labeled statements, break, continue**: **disallowed**.
- **Throw statements**: **disallowed** (use `assert(false)`).
- **Try/catch/finally**: **disallowed**.
- **Return statements**: legal only in a **private** method, where `return e;` supplies the value the call site is inlined with (`spec/semantics.md` §4.6). There is **no early exit** in Rúnar: statement sequencing (`spec/semantics.md` §4.7) is unconditional, so a `return` never skips the statements that follow it. A `return` in a private method MUST therefore be in **tail position** (`spec/semantics.md` §4.6): the last statement of the method, of an arm of a trailing `if`, or of the then-arm of a guard `if (c) { ...; return x; }` with no `else`, whose following statements the compiler moves into the `else` arm. A `return` in a loop body, in any other `if`, or followed by another statement is an **error** (`conformance/negatives/f0040-non-tail-return.test.ts`). A `return` in a **public** method is an **error** (see §6, Public Methods).

---

## 10. Expressions

```ebnf
Expression
    = TernaryExpression
    ;

TernaryExpression
    = LogicalOrExpression [ '?' Expression ':' Expression ]
    ;

LogicalOrExpression
    = LogicalAndExpression { '||' LogicalAndExpression }
    ;

LogicalAndExpression
    = BitwiseOrExpression { '&&' BitwiseOrExpression }
    ;

BitwiseOrExpression
    = BitwiseXorExpression { '|' BitwiseXorExpression }
    ;

BitwiseXorExpression
    = BitwiseAndExpression { '^' BitwiseAndExpression }
    ;

BitwiseAndExpression
    = EqualityExpression { '&' EqualityExpression }
    ;

EqualityExpression
    = RelationalExpression { ( '==' | '===' | '!=' | '!==' ) RelationalExpression }
    ;

RelationalExpression
    = ShiftExpression { RelOp ShiftExpression }
    ;

ShiftExpression
    = AdditiveExpression { ( '<<' | '>>' ) AdditiveExpression }
    ;

AdditiveExpression
    = MultiplicativeExpression { ( '+' | '-' ) MultiplicativeExpression }
    ;

MultiplicativeExpression
    = UnaryExpression { ( '*' | '/' | '%' ) UnaryExpression }
    ;

UnaryExpression
    = ( '!' | '-' | '~' ) UnaryExpression
    | PostfixExpression
    ;

PostfixExpression
    = PrimaryExpression { PostfixOp }
    ;

PostfixOp
    = '(' ArgumentList ')'          /* function call */
    | '.' Identifier                 /* member access */
    | '[' Expression ']'             /* index access */
    ;

PrimaryExpression
    = Identifier
    | 'this'
    | Literal
    | '(' Expression ')'
    ;

ArgumentList
    = [ Expression { ',' Expression } ]
    ;
```

Ruby and Zig group some bitwise operators differently: Ruby gives `^` and `|`
one level, Zig gives `&`, `^` and `|` one level. The `.runar.rb` and
`.runar.zig` surfaces refuse an unparenthesised mix that the two readings group
differently, for example `a | b ^ c`.

### Expression Restrictions

- **Type assertions** (`as`, `<T>`): **disallowed** (all types must be structurally correct).
- **`new` expressions**: **disallowed**.
- **Template literals**: **disallowed**.
- **Spread operator** (`...`): **disallowed**.
- **`typeof`, `instanceof`**: **disallowed**.
- **Optional chaining** (`?.`): **disallowed**.
- **Nullish coalescing** (`??`): **disallowed**.
- **Comma operator**: **disallowed**.
- **`await`, `yield`**: **disallowed**.
- **Arrow functions, function expressions**: **disallowed** (no closures).

---

## 11. Literals

```ebnf
Literal
    = IntegerLiteral
    | BigIntLiteral
    | BooleanLiteral
    | ByteStringLiteral
    ;

IntegerLiteral
    = DecimalDigits
    | '0x' HexDigits
    ;

BigIntLiteral
    = IntegerLiteral 'n'
    ;

BooleanLiteral
    = 'true' | 'false'
    ;

ByteStringLiteral
    = 'toByteString' '(' StringLiteral ')'
    ;

StringLiteral
    = "'" { Character } "'"
    | '"' { Character } '"'
    ;
```

### Notes

- Integer literals without the `n` suffix are only permitted in `FixedArray` type parameters and for-loop bounds. All runtime integer values MUST use the `bigint` suffix (`0n`, `42n`, etc.).
- `ByteString` values are constructed via `toByteString(hexString)` where `hexString` contains an even number of hex characters.
- Floating-point literals are **disallowed**.
- `null`, `undefined`, `NaN`, `Infinity` are **disallowed**.

---

## 12. Identifiers

```ebnf
Identifier
    = IdentifierStart { IdentifierPart }
    ;

IdentifierStart
    = Letter | '_' | '$'
    ;

IdentifierPart
    = IdentifierStart | DecimalDigit
    ;

Letter
    = 'A' .. 'Z' | 'a' .. 'z'
    ;
```

`Letter` is ASCII only, and whitespace between tokens is space, tab, CR or LF.
On every surface, `.runar.ts` included, a non-ASCII character is allowed only
inside a comment or a string literal; anywhere else (a Unicode letter in an
identifier, U+00A0 or U+2003 between tokens) it is refused with
`Unexpected character '<c>'` (N-407, N-423).

Reserved words follow TypeScript conventions. Additionally, the following are reserved in Rúnar:

- `SmartContract` (base class)
- All type names listed in section 8
- All built-in function names (e.g., `assert`, `checkSig`, `hash256`, `hash160`)

A private method may not take the place of a built-in function it is named like.
Except on `.runar.ts`, names are compared ignoring case and underscores, so
`_check_sig`, `checkSig` and `check_sig_` all count as `checkSig`. The refusal
reads `Private method '<name>' is named like a built-in function`:

- `.runar.py`, `.runar.rs`, `.runar.go`, `.runar.move`: a bare call spelled like
  a built-in (`check_sig(...)`, `runar.CheckSig(...)`, `runar::check_sig(...)`)
  is refused when the contract has such a private method or free function. The
  method stays legal while it is only called through its receiver
  (`self.check_sig(...)`, `c.checkSig(...)`). On these formats the surface's
  built-in alias spellings also count as the built-in they alias:
  `int_to_str` as `int2str` on `.runar.py`; `reverse_byte_string` as
  `reverseBytes` and `bool_cast` as `bool` on `.runar.rs` and `.runar.move`;
  `bin2num_big` / `num2bin_big` as `bin2num` / `num2bin` on `.runar.rs`.
- `.runar.go`, in addition: a `runar.`-qualified reference (`runar.PubKey(a)`,
  `runar.Bn254FieldNegP(a)`) always means the runar package, never a contract
  function. When the contract declares a function or method spelled the same
  way (ignoring case and underscores), the reference is refused with
  `Contract function '<name>' is spelled like 'runar.<X>'`. A name spelled like
  a built-in is refused by the rule above instead.
- `.runar.zig`, `.runar.rb`, `.runar.sol`, `.runar.java`: such a private method
  is refused where it is declared.
- `.runar.ts`: a bare call `checkSig(...)` is refused when the contract has a
  private method of exactly that name with as many parameters as the call has
  arguments. (With any other parameter count the call is refused as an argument
  count mismatch.) `this.checkSig(...)` names the contract's own method and
  stays legal. A few built-ins are always compiled as the built-in, even when a
  private method has the name, so a bare call of them is not refused: `assert`,
  `checkPreimage`, `extractPrevOutputScript`, `requireOutputP2PKH`,
  `continuationAmount`, `currentBlockHeight`, and `toByteString` with a literal.

---

## 13. Built-in Functions

The following functions are available without import (provided by the Rúnar runtime).

### Assertion and Control

```ebnf
BuiltinFunction_Assert
    = 'assert'             /* assert(condition: boolean, message?: string): void */
    | 'exit'               /* exit(success: boolean): void -- OP_VERIFY */
    ;
```

### Cryptographic Hash Functions

```ebnf
BuiltinFunction_Hash
    = 'sha256'             /* sha256(data: ByteString): Sha256 */
    | 'ripemd160'          /* ripemd160(data: ByteString): Ripemd160 */
    | 'hash160'            /* hash160(data: ByteString): Ripemd160 -- SHA-256 then RIPEMD-160 */
    | 'hash256'            /* hash256(data: ByteString): Sha256 -- double SHA-256 */
    | 'sha256Compress'     /* sha256Compress(state: ByteString, block: ByteString): ByteString */
    | 'sha256Finalize'     /* sha256Finalize(state: ByteString, remaining: ByteString, msgBitLen: bigint): ByteString */
    | 'blake3Compress'     /* blake3Compress(state: ByteString, block: ByteString): ByteString */
    | 'blake3Hash'         /* blake3Hash(data: ByteString): ByteString */
    ;
```

`sha256Compress` / `sha256Finalize` expose the SHA-256 compression function so a
contract can verify a digest over data it never holds in full. `sha256Finalize`
aborts unless `msgBitLen` is in [0, 2^64), the range its 8-byte length field can
hold (GK-BUG-013: a negative or 2^64-or-larger value used to alias an honest
length), and unless `msgBitLen - 8 * len(remaining)` is a non-negative multiple
of 512, because a state exists only on a 64-byte block boundary (F-0389). The
number of blocks behind `state` is not checked. BLAKE3 is single-block (0–64 B) — see `docs/language-reference.md`.

### Signature Verification

```ebnf
BuiltinFunction_Sig
    = 'checkSig'           /* checkSig(sig: Sig, pubKey: PubKey): boolean */
    | 'checkMultiSig'      /* checkMultiSig(sigs: FixedArray<Sig, M>, pubKeys: FixedArray<PubKey, N>): boolean */
    | 'verifyRabinSig'     /* verifyRabinSig(msg: ByteString, sig: RabinSig, padding: ByteString, pubKey: RabinPubKey): boolean */
    ;
```

### Post-Quantum Signature Verification

```ebnf
BuiltinFunction_PQ
    = 'verifyWOTS'                /* verifyWOTS(msg: ByteString, sig: ByteString, pubKey: ByteString): boolean */
    | 'verifyWOTSPlus'           /* verifyWOTSPlus(msg: ByteString, sig: ByteString, pubKey: ByteString): boolean -- RFC 8391; msg = 32-byte digest, pubKey = 104 B */
    | 'verifySLHDSA_SHA2_128s'   /* verifySLHDSA_SHA2_128s(msg: ByteString, sig: ByteString, pubKey: ByteString): boolean */
    | 'verifySLHDSA_SHA2_128f'   /* verifySLHDSA_SHA2_128f(msg: ByteString, sig: ByteString, pubKey: ByteString): boolean */
    | 'verifySLHDSA_SHA2_192s'   /* verifySLHDSA_SHA2_192s(msg: ByteString, sig: ByteString, pubKey: ByteString): boolean */
    | 'verifySLHDSA_SHA2_192f'   /* verifySLHDSA_SHA2_192f(msg: ByteString, sig: ByteString, pubKey: ByteString): boolean */
    | 'verifySLHDSA_SHA2_256s'   /* verifySLHDSA_SHA2_256s(msg: ByteString, sig: ByteString, pubKey: ByteString): boolean */
    | 'verifySLHDSA_SHA2_256f'   /* verifySLHDSA_SHA2_256f(msg: ByteString, sig: ByteString, pubKey: ByteString): boolean */
    ;
```

**Interoperability.** `verifySLHDSA_SHA2_128s` and `verifySLHDSA_SHA2_128f` are FIPS 205 (SHA-256). `verifySLHDSA_SHA2_192s`, `_192f`, `_256s` and `_256f` are SHA-256-only variants at the 192/256 parameter shapes, not FIPS 205: FIPS 205 needs SHA-512 for those sets, which Bitcoin Script cannot express (issue #137), so a standard SLH-DSA-SHA2-192/256 signature will not verify. See `docs/language-reference.md`.

### Elliptic Curve (secp256k1)

```ebnf
BuiltinFunction_EC
    = 'ecAdd'              /* ecAdd(a: Point, b: Point): Point */
    | 'ecMul'              /* ecMul(p: Point, k: bigint): Point */
    | 'ecMulGen'           /* ecMulGen(k: bigint): Point */
    | 'ecNegate'           /* ecNegate(p: Point): Point */
    | 'ecOnCurve'          /* ecOnCurve(p: Point): boolean */
    | 'ecModReduce'        /* ecModReduce(value: bigint, mod: bigint): bigint */
    | 'ecEncodeCompressed' /* ecEncodeCompressed(p: Point): ByteString */
    | 'ecMakePoint'        /* ecMakePoint(x: bigint, y: bigint): Point */
    | 'ecPointX'           /* ecPointX(p: Point): bigint */
    | 'ecPointY'           /* ecPointY(p: Point): bigint */
    ;

BuiltinFunction_NistEC
    = 'p256Add'                /* p256Add(a: P256Point, b: P256Point): P256Point */
    | 'p256Mul'                /* p256Mul(p: P256Point, k: bigint): P256Point */
    | 'p256MulGen'             /* p256MulGen(k: bigint): P256Point */
    | 'p256Negate'             /* p256Negate(p: P256Point): P256Point */
    | 'p256OnCurve'            /* p256OnCurve(p: P256Point): boolean */
    | 'p256EncodeCompressed'   /* p256EncodeCompressed(p: P256Point): ByteString */
    | 'p384Add'                /* p384Add(a: P384Point, b: P384Point): P384Point */
    | 'p384Mul'                /* p384Mul(p: P384Point, k: bigint): P384Point */
    | 'p384MulGen'             /* p384MulGen(k: bigint): P384Point */
    | 'p384Negate'             /* p384Negate(p: P384Point): P384Point */
    | 'p384OnCurve'            /* p384OnCurve(p: P384Point): boolean */
    | 'p384EncodeCompressed'   /* p384EncodeCompressed(p: P384Point): ByteString */
    | 'verifyECDSA_P256'       /* verifyECDSA_P256(msg: ByteString, sig: ByteString, pubKey: ByteString): boolean */
    | 'verifyECDSA_P384'       /* verifyECDSA_P384(msg: ByteString, sig: ByteString, pubKey: ByteString): boolean */
    ;
```

The NIST curves are a separate production because of their script size: a
single `verifyECDSA_P256` call exceeds the BSV default `maxscriptsizepolicy` on
its own. The compiler emits no size diagnostic for it (or for anything else, see
`spec/semantics.md`); the size is documented, not gated. See
`docs/language-reference.md`.

Both verifiers hash their first argument with SHA-256 inside the script
(`e = SHA-256(msg)`, all 32 bytes, no truncation): `msg` is the raw message,
not a digest. `verifyECDSA_P384` does NOT use SHA-384 (Bitcoin Script has no
SHA-512 family, #137), so standard `SHA384withECDSA` signatures never verify;
the P-384 signer must use ECDSA-with-SHA-256.

### Byte-String Operations

```ebnf
BuiltinFunction_Bytes
    = 'len'                /* len(data: ByteString): bigint */
    | 'cat'                /* cat(a: ByteString, b: ByteString): ByteString */
    | 'substr'             /* substr(data: ByteString, start: bigint, len: bigint): ByteString */
    | 'left'               /* left(data: ByteString, len: bigint): ByteString */
    | 'right'              /* right(data: ByteString, len: bigint): ByteString */
    | 'split'              /* split(data: ByteString, index: bigint): ByteString */
    | 'reverseBytes'       /* reverseBytes(data: ByteString): ByteString */
    | 'toByteString'       /* toByteString(hex: string): ByteString */
    ;
```

> **Note on `split`:** `split(data, index)` is single-valued: it returns the
> bytes from `index` onwards — the RIGHT half of the cut. At the Bitcoin Script
> level `OP_SPLIT` leaves two values on the stack, so the compiler emits
> `OP_SPLIT OP_NIP` and drops the left half at the split site. `left(data,
> index)` is the other side of the same cut (`OP_SPLIT OP_DROP`), so no
> information is lost by binding one of them.
>
> Rúnar has no tuple type and no surface parser accepts array destructuring, so
> a pair return would be unnameable in all nine surfaces; this note used to say
> the left part "remains on the stack but is not directly accessible", which
> described an implementation artifact rather than a semantic. That artifact was
> a defect: the stack model carried an anonymous slot for it that nothing ever
> consumed, so any read after a split resolved to the wrong slot. The behaviour
> specified here is pinned by `conformance/split-stack-desync.test.ts` and spent
> on a consensus interpreter by
> `conformance/split_residue_execution_test.go`.

### Conversion

```ebnf
BuiltinFunction_Conv
    = 'num2bin'            /* num2bin(value: bigint, byteLen: bigint): ByteString */
    | 'bin2num'            /* bin2num(data: ByteString): bigint */
    | 'int2str'            /* int2str(value: bigint, byteLen: bigint): ByteString */
    | 'pack'               /* pack(n: bigint): ByteString -- minimal script-number encoding of n */
    | 'unpack'             /* unpack(data: ByteString): bigint -- decode Script number */
    | 'bool'               /* bool(n: bigint): boolean -- convert integer to boolean */
    ;
```

> **Note:** `pack(n)` is the minimal script-number encoding of `n`: little-endian, sign in the top bit, no padding, empty for `0`. It normalises its operand, so an unlocking argument pushed as `0500` packs to `05`. `unpack` accepts any width, so `unpack(pack(n)) == n` for every `n`, while `pack(unpack(b)) == b` only when `b` is already minimal.

### Math

```ebnf
BuiltinFunction_Math
    = 'abs'                /* abs(n: bigint): bigint */
    | 'min'                /* min(a: bigint, b: bigint): bigint */
    | 'max'                /* max(a: bigint, b: bigint): bigint */
    | 'within'             /* within(x: bigint, lo: bigint, hi: bigint): boolean */
    | 'safediv'            /* safediv(a: bigint, b: bigint): bigint -- asserts b != 0 */
    | 'safemod'            /* safemod(a: bigint, b: bigint): bigint -- asserts b != 0 */
    | 'clamp'              /* clamp(value: bigint, lo: bigint, hi: bigint): bigint */
    | 'sign'               /* sign(value: bigint): bigint -- returns -1, 0, or 1 */
    | 'pow'                /* pow(base: bigint, exp: bigint): bigint */
    | 'mulDiv'             /* mulDiv(a: bigint, b: bigint, c: bigint): bigint -- (a * b) / c */
    | 'percentOf'          /* percentOf(amount: bigint, bps: bigint): bigint -- (amount * bps) / 10000 */
    | 'sqrt'               /* sqrt(n: bigint): bigint -- integer square root */
    | 'gcd'                /* gcd(a: bigint, b: bigint): bigint -- greatest common divisor; operands that need more than 256 Euclid rounds fail the script */
    | 'divmod'             /* divmod(a: bigint, b: bigint): bigint -- quotient */
    | 'log2'               /* log2(n: bigint): bigint -- exact floor(log2(n)) for every n > 0; n <= 0 fails the script */
    ;
```

### Preimage / Transaction Introspection

```ebnf
BuiltinFunction_Preimage
    = 'checkPreimage'      /* checkPreimage(txPreimage: SigHashPreimage): boolean */
    | 'extractVersion'     /* extractVersion(txPreimage: SigHashPreimage): bigint */
    | 'extractHashPrevouts'  /* extractHashPrevouts(txPreimage: SigHashPreimage): Sha256 */
    | 'extractHashSequence'  /* extractHashSequence(txPreimage: SigHashPreimage): Sha256 */
    | 'extractOutpoint'    /* extractOutpoint(txPreimage: SigHashPreimage): ByteString */
    | 'extractInputIndex'  /* extractInputIndex(txPreimage: SigHashPreimage): bigint -- see note below */
    | 'extractScriptCode'  /* extractScriptCode(txPreimage: SigHashPreimage): ByteString */
    | 'extractAmount'      /* extractAmount(txPreimage: SigHashPreimage): bigint */
    | 'extractSequence'    /* extractSequence(txPreimage: SigHashPreimage): bigint */
    | 'extractOutputHash'  /* extractOutputHash(txPreimage: SigHashPreimage): Sha256 */
    | 'extractOutputs'     /* extractOutputs(txPreimage: SigHashPreimage): Sha256 -- alias for extractOutputHash */
    | 'extractLocktime'    /* extractLocktime(txPreimage: SigHashPreimage): bigint */
    | 'extractSigHashType' /* extractSigHashType(txPreimage: SigHashPreimage): bigint */
    ;
```

> **Note:** `extractScriptCode` returns `CompactSize(len) || scriptCode` (the bytes at preimage offset 104 up to 52 bytes before the end), i.e. the result INCLUDES the CompactSize length prefix: 1 byte for scripts shorter than 253 bytes, `0xfd` + 2 little-endian bytes up to 65535 bytes, `0xfe` + 4 bytes above that. The split points are computed at run time from the preimage length, not at compile time. A contract that compares the result with expected script bytes must strip the prefix first.

> **Note:** Despite the name, `extractInputIndex` returns the **prevout output index** (the index of the output in the *previous* transaction that created the UTXO being spent), NOT the spending input's position in the current transaction's input list.

### State Management (StatefulSmartContract only)

```ebnf
BuiltinFunction_State
    = 'addOutput'          /* this.addOutput(satoshis: bigint, ...stateValues): void */
    | 'addRawOutput'       /* this.addRawOutput(satoshis: bigint, scriptBytes: ByteString): void */
    | 'addDataOutput'      /* this.addDataOutput(satoshis: bigint, scriptBytes: ByteString): void */
    | 'buildChangeOutput'  /* buildChangeOutput(changePKH: ByteString, changeAmount: bigint): ByteString */
    ;

BuiltinFunction_Intent
    = 'requireOutputP2PKH'      /* requireOutputP2PKH(outputIndex: bigint, pubKeyHash: ByteString, amount: bigint): void */
    | 'extractPrevOutputScript' /* extractPrevOutputScript(witnessSlot: bigint, expectedHash: ByteString): ByteString -- hash-preimage check on a caller-supplied string; does NOT read an input (W6) */
                                /* also extractPrevOutputScript(witnessSlot: bigint, prefixHash: ByteString, prefixLen: bigint): ByteString -- checks a prefix only */
    | 'currentBlockHeight'      /* currentBlockHeight(): bigint */
    | 'continuationAmount'      /* continuationAmount(): bigint -- read-only _newAmount of the default continuation */
    ;
```

**Constraint:** The type checker enforces that `addOutput` receives exactly `1 + N` arguments, where `N` is the number of mutable (non-`readonly`) properties on the contract. The first argument is the satoshi amount (`bigint`). The remaining `N` arguments are the new state values, which must match the types of the mutable properties in declaration order.

`addRawOutput(satoshis, scriptBytes)` registers a state output whose script is given verbatim by the caller (instead of the contract's own code part). It is treated as a state output for continuation-hash purposes.

`addDataOutput(satoshis, scriptBytes)` registers an **additional** transaction output that is NOT a state continuation. Typical use is emitting an `OP_RETURN` data payload alongside the contract's next state.

**Continuation-hash generalization.** For a stateful public method, the compiler asserts that the spending transaction's `hashOutputs` field matches the hash256 of the concatenation of, in order:

1. state outputs — either the single auto-computed state continuation, or every `addOutput` / `addRawOutput` call in source order,
2. data outputs — every `addDataOutput` call in source order,
3. the change output — a P2PKH to the SDK-supplied `_changePKH` with value `_changeAmount`.

This is the equation `hashOutputs(txPreimage) == hash256([state outputs] || [data outputs] || changeOutput)`. Both single-output and multi-output state continuations support interleaving data outputs.

**Value conservation of the single-output continuation.** The single auto-computed state output carries the spender-supplied `_newAmount`. Before building it the compiler asserts `_newAmount >= extractAmount(txPreimage)`, lowered in every tier to the same five ANF bindings (`load_param txPreimage`, `call extractAmount`, `load_param _newAmount`, `bin_op >=`, `assert`) placed after the method body and before the change output. Methods with `addOutput` / `addRawOutput` state outputs, and terminal methods, carry no such check. `continuationAmount()` is a read-only view of `_newAmount`, lowered to `load_param _newAmount`; it is a compile error outside a public `StatefulSmartContract` method with a single-output continuation, and as an assignment or `++`/`--` target.

The complete set of built-in functions is:

```ebnf
BuiltinFunction
    = BuiltinFunction_Assert
    | BuiltinFunction_Hash
    | BuiltinFunction_Sig
    | BuiltinFunction_PQ
    | BuiltinFunction_EC
    | BuiltinFunction_NistEC
    | BuiltinFunction_Bytes
    | BuiltinFunction_Conv
    | BuiltinFunction_Math
    | BuiltinFunction_Preimage
    | BuiltinFunction_State
    | BuiltinFunction_Intent
    ;
```

The built-in constants the type checker also knows (its `KNOWN_GLOBALS`) are:

```ebnf
BuiltinConstant
    = 'EC_P'      /* secp256k1 field prime, bigint */
    | 'EC_N'      /* secp256k1 group order, bigint */
    | 'EC_G'      /* secp256k1 generator point, Point */
    | 'SigHash'   /* namespace: SigHash.ALL, SigHash.FORKID, ... */
    ;
```

**What "complete" excludes.** The productions above cover every builtin that is
part of the Rúnar language in ALL SEVEN tiers. They deliberately do not list the
EVM/STARK proof-system primitives — BabyBear (`bb*`), KoalaBear (`kb*`), BN254
(`bn254*`) and Merkle (`merkleRoot*`), 35 names in total — which are **Go-only by
project policy** (see CLAUDE.md). That scope is about
conformance testing; other tiers may carry partial ports. The fixtures for these families carry an
explicit `"compilers": ["go"]` allowlist, and the families are not a conformance target for the other
six tiers. A
contract that calls one is not portable Rúnar, so the language grammar does not
define it.

`tests/r200-grammar-lists-every-builtin.test.ts` enforces exactly that split: it
reads the type checker's own tables and requires every non-Go-only builtin to
appear here.

**Intent intrinsics.** The four in `BuiltinFunction_Intent` are cross-tier
compiler intrinsics, not library calls. `requireOutputP2PKH` and
`extractPrevOutputScript` each lower to an auto-injected witness parameter plus
the assertions that bind it to the spending transaction; `currentBlockHeight`
and `continuationAmount` desugar to reads of the preimage's `nLockTime` and of
`_newAmount` (both described below and under the continuation hash above).

`requireOutputP2PKH(i, pubKeyHash, amount)` asserts that output `i` of the
spending transaction is a standard 34-byte P2PKH paying `amount` to
`pubKeyHash`. It injects `_serialisedOutputs` and commits it to the preimage's
`hashOutputs` once per control-flow path. **`i` must be an integer literal, and
in v1 it must be `0`.**

The check reads output `i` at byte offset `i*34`, which is the start of output
`i` only if every earlier output is exactly 34 bytes. A transaction guarantees
no such thing — an output is `value[8] ‖ CompactSize(len) ‖ script[len]` and the
spender picks output 0's length — so for `i > 0` an attacker places the promised
34 P2PKH bytes inside an earlier output's OP_RETURN at that offset and sends the
real output `i` elsewhere. Offset 0 IS a boundary, so index 0 is sound; anything
beyond it needs a CompactSize walk the v1 codegen does not emit (W2).

The same 34-byte assumption is why the type checker refuses a method that also
calls `addDataOutput` (a variable-length OP_RETURN breaks the stride) or
`addOutput` / `addRawOutput` (a state-continuation output is never 34 bytes).
See R-300 — note that this is a ban on the CONTRACT's own outputs and was never
a constraint on the transaction, which is what the index rule above adds.

`extractPrevOutputScript(i, expectedHash)` injects `_prevOutScript_<i>` as a
witness parameter, asserts `hash256` of that witness equals `expectedHash`, and
returns the witness bytes. **`i` must be an integer literal** — the parameter
name is built from it at compile time.

The 3-argument form `extractPrevOutputScript(i, prefixHash, prefixLen)` asserts
`hash256(substr(witness, 0, prefixLen)) == prefixHash` and still returns the
whole witness. `prefixLen` must be an integer literal from 32 to 4 MiB. It is
weaker than the 2-argument form: the bytes after `prefixLen` are not checked, so
the spender chooses them freely. Do not trust anything read from that tail
unless the contract checks it separately.

**`i` is a label, not an input (W6 / GhostInput).** The emitted script contains
no vin lookup, no parent transaction, no outpoint comparison and no input-count
check; what it proves is that the SPENDER knows a byte string with the given
hash. A transaction with one input satisfies a covenant calling
`extractPrevOutputScript(1n, ...)`, because nothing looks for a second one. And
locking scripts are public, so knowing the bytes of a deployed covenant costs
nothing. Use it for intent-TEMPLATE matching, never as evidence that a companion
covenant is being spent alongside you. The construction that does bind a
specific companion UTXO — parse the companion input's parent tx, hash-bound to
the spending tx through the BIP-143 preimage — is written out and tested in
`examples/ts/companion-verifier/`.

`currentBlockHeight()` desugars to `extractLocktime(this.txPreimage)` plus an
asserted height-domain pin at the call (`assert(<that value> < 500000000)`, one
per call), so it is valid only where that preimage exists — inside a
`StatefulSmartContract` method — and a spend whose `nLockTime` is a Unix
timestamp fails it. D26 therefore does not apply to it; a timestamp gate must
use `extractLocktime`. **The name is misleading and
kept only for source compatibility: it does not read the chain height.** It
reads the spending transaction's own `nLockTime`, a number the spender writes.

`nLockTime` is a NOT-BEFORE. Consensus asserts only that the chain has already
reached it, and only for a non-final transaction. Therefore
`extractLocktime(p) >= T` is sound (pair it with
`extractSequence(p) !== 0xffffffffn`, or consensus ignores `nLockTime` and the
gate is script-only), while `extractLocktime(p) < T` — equivalently
`currentBlockHeight() < T` — proves nothing about the current height: a spender
at height T + 1000 simply writes a stale locktime. Closing a time window needs a
time source the contract reads as state, not the spending transaction's own
locktime.

A `>=` gate also needs its domain pinned: consensus reads an `nLockTime` of
500000000 or more as a Unix timestamp, so `extractLocktime(p) >= H` for a
height H passes for any such locktime unless the same path asserts
`extractLocktime(p) < 500000000n` (D26; `>= 500000000n` for a timestamp gate).

The cross-covenant pattern these compose into is documented in
[`docs/cross-covenant-pattern.md`](../docs/cross-covenant-pattern.md), and the
directives that change what a covenant commits to are in
[`docs/language-reference.md`](../docs/language-reference.md) under "Compiler
Directives".

---

## 14. Complete Example

```typescript
import { SmartContract, assert, checkSig, PubKey, Sig } from 'runar-lang';

export class P2PKH extends SmartContract {
    readonly pubKeyHash: Addr;

    constructor(pubKeyHash: Addr) {
        super(pubKeyHash);
        this.pubKeyHash = pubKeyHash;
    }

    public unlock(sig: Sig, pubKey: PubKey): void {
        assert(hash160(pubKey) === this.pubKeyHash);
        assert(checkSig(sig, pubKey));
    }
}
```

---

## 15. Disallowed Features Summary

The following TypeScript features are explicitly excluded from Rúnar:

| Feature | Reason |
|---|---|
| Decorators | Not representable in Script |
| Dynamic arrays (`T[]`) | No heap allocation in Script |
| `number` type | Ambiguous precision; use `bigint` |
| Unbounded loops (`while`, `do`) | Script has no looping; all loops must unroll |
| Recursion | Requires unbounded stack; cannot unroll |
| `async`/`await` | No asynchrony in Script execution |
| `try`/`catch`/`finally` | Script has no exception model |
| Closures / arrow functions | No heap-allocated environments |
| `any`, `unknown` | Defeats static analysis |
| Spread operator | Dynamic arity not supported |
| Arbitrary imports | Sandboxed compilation environment |
| Multiple classes per file | One contract = one locking script |
| Class inheritance (beyond SmartContract) | No polymorphic dispatch in Script |
| Interfaces, type aliases | Use concrete types only |
| Enums | Use `bigint` constants instead |
| Modules / namespaces | One contract per file |
| Generator functions | No coroutines in Script |
| `eval`, dynamic property access | No runtime metaprogramming |
