# Rúnar Operational Semantics

**Version:** 1.0.0-rc.1
**Status:** Draft

This document defines the operational semantics of Rúnar programs. It specifies how Rúnar expressions and statements evaluate, how they relate to Bitcoin Script execution, and the formal rules governing contract behavior.

---

## 1. Overview

Rúnar programs execute in two distinct contexts:

1. **Locking Script Context**: The compiled contract is placed in a transaction output. It encodes the spending conditions.
2. **Unlocking Script Context**: When spending the UTXO, an unlocking script (scriptSig) provides arguments to the public method being invoked.

The Bitcoin Script VM concatenates the unlocking script and locking script, then executes them on a shared stack. A transaction is valid if and only if execution terminates with a non-empty stack whose top element is truthy (non-zero, non-empty).

---

## 2. Evaluation Model

### 2.1 Environments

An **environment** `env` is a finite map from identifiers to values:

```
env : Identifier -> Value
```

A **value** is one of:
- `VInt(n)` -- a bigint value
- `VBool(b)` -- a boolean value
- `VBytes(bs)` -- a byte string value
- `VArray(vs)` -- a fixed array of values

A **store** `sigma` maps property names to values (the contract state):

```
sigma : PropertyName -> Value
```

### 2.2 Configurations

A **configuration** is a tuple `<S, env, sigma>` where:
- `S` is a statement or expression to evaluate
- `env` is the local variable environment
- `sigma` is the contract state (properties)

---

## 3. Expression Evaluation (Small-Step)

We write `<e, env, sigma> --> <e', env', sigma'>` for a single evaluation step, and `<e, env, sigma> -->* <v, env', sigma'>` for multi-step evaluation to a value.

### 3.1 Literals

```
<42n, env, sigma>  -->  VInt(42)

<true, env, sigma>  -->  VBool(true)

<false, env, sigma>  -->  VBool(false)

<toByteString('ab'), env, sigma>  -->  VBytes(0xAB)
```

### 3.2 Variable Lookup

```
    env(x) = v
    ─────────────────────
    <x, env, sigma>  -->  v
```

### 3.3 Property Access

```
    sigma(p) = v
    ──────────────────────────────
    <this.p, env, sigma>  -->  v
```

### 3.4 Binary Operators

Evaluation proceeds left-to-right:

```
    <e1, env, sigma> --> <e1', env, sigma>
    ────────────────────────────────────────────
    <e1 op e2, env, sigma> --> <e1' op e2, env, sigma>

    <e2, env, sigma> --> <e2', env, sigma>
    ────────────────────────────────────────────────────
    <v1 op e2, env, sigma> --> <v1 op e2', env, sigma>
```

When both operands are values:

```
    v1 = VInt(n1)    v2 = VInt(n2)
    ──────────────────────────────────────
    <VInt(n1) + VInt(n2), env, sigma>  -->  VInt(n1 + n2)
    <VInt(n1) - VInt(n2), env, sigma>  -->  VInt(n1 - n2)
    <VInt(n1) * VInt(n2), env, sigma>  -->  VInt(n1 * n2)
    <VInt(n1) / VInt(n2), env, sigma>  -->  VInt(n1 / n2)    /* truncating division */
    <VInt(n1) % VInt(n2), env, sigma>  -->  VInt(n1 % n2)

    v1 = VBytes(b1)    v2 = VBytes(b2)
    ──────────────────────────────────────
    <VBytes(b1) + VBytes(b2), env, sigma>  -->  VBytes(b1 || b2)    /* concatenation */
```

### 3.5 Comparison Operators

```
    v1 = VInt(n1)    v2 = VInt(n2)
    ──────────────────────────────────────
    <VInt(n1) <  VInt(n2), env, sigma>  -->  VBool(n1 <  n2)
    <VInt(n1) <= VInt(n2), env, sigma>  -->  VBool(n1 <= n2)
    <VInt(n1) >  VInt(n2), env, sigma>  -->  VBool(n1 >  n2)
    <VInt(n1) >= VInt(n2), env, sigma>  -->  VBool(n1 >= n2)
```

### 3.6 Equality Operators

```
    v1 : T    v2 : T
    ──────────────────────────────────────
    <v1 === v2, env, sigma>  -->  VBool(v1 = v2)
    <v1 !== v2, env, sigma>  -->  VBool(v1 ≠ v2)
```

Note: `==` and `===` have identical semantics in Rúnar (no type coercion). The compiler accepts both but recommends `===`.

### 3.7 Logical Operators

**Short-circuit evaluation**, as in TypeScript: the right operand is evaluated
only when the left does not already determine the result.

```
    <e1, env, sigma> -->* VBool(false)
    ──────────────────────────────────────────────
    <e1 && e2, env, sigma>  -->  VBool(false)

    <e1, env, sigma> -->* VBool(true)    <e2, env, sigma> -->* VBool(b2)
    ─────────────────────────────────────────────────────────────────────
    <e1 && e2, env, sigma>  -->  VBool(b2)

    <e1, env, sigma> -->* VBool(true)
    ──────────────────────────────────────────────
    <e1 || e2, env, sigma>  -->  VBool(true)

    <e1, env, sigma> -->* VBool(false)    <e2, env, sigma> -->* VBool(b2)
    ─────────────────────────────────────────────────────────────────────
    <e1 || e2, env, sigma>  -->  VBool(b2)
```

Note the shape of these rules: in the short-circuiting case `e2` does not appear
in the premises at all, so nothing about `e2` — including whether it *has* a
value — can affect the result. That is the whole content of the rule, and §3.9's
ternary is written the same way.

`&&` and `||` are defined by desugaring to the conditional of §3.9, which the
compiler emits as real `OP_IF` / `OP_ELSE` control flow:

```
    e1 && e2   ≡   e1 ? e2 : false
    e1 || e2   ≡   e1 ? true : e2
```

#### Why this rule changed

An earlier revision of this section specified **eager** evaluation — `&&` to
`OP_BOOLAND`, `||` to `OP_BOOLOR`, both operands always evaluated — and
justified it with: *"This is safe in Rúnar because all expressions are pure (no
side effects beyond `assert`)."*

That justification does not hold, and the counterexample is two sections further
down in this same document. **Purity is not totality.** A pure expression is one
with no side effects; a *total* expression is one that has a value for every
input. Eager evaluation is only sound when the skipped operand is total, and
§10 (Runtime Failure) lists division by zero as a failure that aborts the
script. `OP_SPLIT` and `OP_NUM2BIN` abort out of range for the same reason. So
Rúnar has pure expressions that are **partial**, and evaluating one the source
intended to skip does not produce a harmless extra value — it kills the script.

The practical consequence was that the ordinary defensive guard idiom was
unwritable:

```typescript
    assert(d === 0n || (100n / d) > 1n);   // "guard the division"
```

Under the eager rule this accepted at the source level and in the AST
interpreter, while the compiled locking script was **rejected by consensus**
with `OP_DIV cannot divide by zero!` — for exactly the input the guard exists to
protect. A contract written this way deployed to a permanently unspendable UTXO.

Laziness was already in the language: §3.9 has always specified the untaken arm
of a conditional as unevaluated, and every frontend's surface syntax
(`&&`/`||`, Python's `and`/`or`) reads as short-circuiting to anyone writing it.
`&&` and `||` were the sole eager outlier, so they were brought into line with
the ternary rather than the reverse.

Scripts using these operators get larger — a branch costs more than a single
`OP_BOOLAND` — which is the price of the operands being genuinely conditional.

### 3.8 Unary Operators

```
    <e, env, sigma> -->* VBool(b)
    ─────────────────────────────────
    <!e, env, sigma>  -->  VBool(!b)

    <e, env, sigma> -->* VInt(n)
    ────────────────────────────────
    <-e, env, sigma>  -->  VInt(-n)
```

### 3.9 Ternary Operator

```
    <e_cond, env, sigma> -->* VBool(true)
    <e_then, env, sigma> -->* v
    ──────────────────────────────────────────────────────
    <e_cond ? e_then : e_else, env, sigma>  -->  v

    <e_cond, env, sigma> -->* VBool(false)
    <e_else, env, sigma> -->* v
    ──────────────────────────────────────────────────────
    <e_cond ? e_then : e_else, env, sigma>  -->  v
```

### 3.10 Array Index Access

```
    <e_arr, env, sigma> -->* VArray(vs)
    <e_idx, env, sigma> -->* VInt(i)
    0 <= i < len(vs)
    ──────────────────────────────────────
    <e_arr[e_idx], env, sigma>  -->  vs[i]
```

For a `ByteString` the element is the unsigned value of one byte:

```
    <e_bs, env, sigma> -->* VBytes(bs)
    <e_idx, env, sigma> -->* VInt(i)
    0 <= i < len(bs)
    ──────────────────────────────────────
    <e_bs[e_idx], env, sigma>  -->  VInt(n)     n = bs[i], 0 <= n <= 255
```

Without a byte at `i` the script fails, whether or not the value is used. It compiles to `<bs> <i> OP_SPLIT OP_NIP OP_1 OP_SPLIT OP_DROP <00> OP_CAT OP_BIN2NUM`: the first split fails outside `0..len`, the second when `i` equals `len`, and the zero byte keeps `OP_BIN2NUM` from reading `0x80..0xff` as negative. A runtime index of a `FixedArray` is not checked this way; see `grammar.md`, "Indexing semantics".

### 3.11 Function Calls

Built-in functions evaluate their arguments left-to-right, then apply the built-in:

```
    <e1, env, sigma> -->* v1    ...    <en, env, sigma> -->* vn
    f is a built-in function
    result = apply_builtin(f, [v1, ..., vn])
    ────────────────────────────────────────────────
    <f(e1, ..., en), env, sigma>  -->  result
```

### 3.12 Method Calls (Private)

Private method calls are semantically inlined:

```
    method m has params [p1, ..., pn] and body S
    <e1, env, sigma> -->* v1    ...    <en, env, sigma> -->* vn
    env' = env[p1 -> v1, ..., pn -> vn]
    <S, env', sigma> -->* (v_return, sigma')
    ──────────────────────────────────────────────
    <this.m(e1, ..., en), env, sigma>  -->  (v_return, sigma')
```

---

## 4. Statement Evaluation

We write `<S, env, sigma> ==> <env', sigma'>` for statement evaluation.

### 4.1 Variable Declaration

```
    <e, env, sigma> -->* v
    ────────────────────────────────────────────
    <const x = e, env, sigma>  ==>  <env[x -> v], sigma>

    <e, env, sigma> -->* v
    ────────────────────────────────────────────
    <let x = e, env, sigma>  ==>  <env[x -> v], sigma>
```

### 4.2 Assignment

```
    <e, env, sigma> -->* v
    env(x) exists and x was declared with 'let'
    ──────────────────────────────────────────────
    <x = e, env, sigma>  ==>  <env[x -> v], sigma>

    <e, env, sigma> -->* v
    x is a parameter of the enclosing method
    ──────────────────────────────────────────────
    <x = e, env, sigma>  ==>  <env[x -> v], sigma>

    <e, env, sigma> -->* v
    p is a mutable property
    ──────────────────────────────────────────────
    <this.p = e, env, sigma>  ==>  <env, sigma[p -> v]>

    <e, env, sigma> -->* v
    p is a readonly property
    ──────────────────────────────────────────────
    <this.p = e, env, sigma>  ==>  ERROR: cannot assign to readonly property
```

Method parameters (of public and private methods alike) are assignable locals: `x = e` and compound forms such as `x += e` rebind the parameter for the rest of the method body, including after an `if` or loop whose body reassigns it, and never change the caller's argument or any property.

### 4.3 If Statement

```
    <e_cond, env, sigma> -->* VBool(true)
    <S_then, env, sigma> ==> <env', sigma'>
    ──────────────────────────────────────────────
    <if (e_cond) S_then else S_else, env, sigma>  ==>  <env', sigma'>

    <e_cond, env, sigma> -->* VBool(false)
    <S_else, env, sigma> ==> <env', sigma'>
    ──────────────────────────────────────────────
    <if (e_cond) S_then else S_else, env, sigma>  ==>  <env', sigma'>
```

If there is no `else` clause and the condition is false, the environment and store are unchanged.

### 4.4 For Loop (Bounded, Unrolled)

For loops are unrolled at compile time. The ANF IR `loop` node stores a `count` (number of iterations), an `iterVar` name, a `start` value and a `step` direction. On iteration `i` (0-based) the iteration variable holds `start + i * step`:

```
    start = evaluate_const(e_init)
    bound = evaluate_const(e_bound)
    step  = +1 for i++ / i < bound,  -1 for i-- / i > bound
    count = max(0, n), where n depends on the comparison:
        i <  bound  (i++):   n = bound - start
        i <= bound  (i++):   n = bound - start + 1
        i >  bound  (i--):   n = start - bound
        i >= bound  (i--):   n = start - bound + 1

    <S_body[i := start + 0*step], env, sigma> ==> <env_1, sigma_1>
    <S_body[i := start + 1*step], env_1, sigma_1> ==> <env_2, sigma_2>
    ...
    <S_body[i := start + (count-1)*step], env_{k}, sigma_{k}> ==> <env_final, sigma_final>
    ──────────────────────────────────────────────────────────────────────────────
    <for (let i = e_init; i < e_bound; i++) S_body, env, sigma>
        ==>  <env_final, sigma_final>
```

The loop variable `i` is substituted with the concrete iteration value in each unrolled copy of the body. This means the loop variable is effectively a compile-time constant within each iteration.

**Counting up.** `for (let i = 3n; i < 6n; i++)` unrolls to three copies with `i` bound to `3`, `4`, `5` — the emitted script pushes `OP_3 OP_4 OP_5`. A zero-start loop carries `start = 0`, `step = 1`, which is the historical lowering, byte for byte.

**Counting down.** `i--` with a `>` bound carries `step = -1`. `for (let i = 5n; i > 2n; i--)` unrolls to `i` bound to `5`, `4`, `3`, in that order.

> **Do not add the start offset yourself.** An earlier revision of this section claimed the iteration variable was always `[0 .. count-1]` regardless of the initializer, and told authors to write a 0-based loop and add the offset by hand (`const j = i + 3n`). That is now double counting: the lowerer already substitutes the absolute value, so the workaround produces `2*start` and a script that is silently wrong rather than one that fails to compile. If you are carrying that idiom forward from older code, remove it.

> **Implementers:** `start` and `step` are on-the-wire fields of the `loop` node, not optional decorations — see `ir-format.md` §4.9. Both are always serialized, including `start: 0` and `step: 1`.

**Increment and decrement as expressions.** `++` and `--` may also appear where a value is used. Postfix `x++` / `x--` yields the value before the update; prefix `++x` / `--x` yields the value after it. It is a compile error when an operand that is a bare local (not a parameter) is followed by a sibling operand that changes it with `++` / `--` (for example `x + x++`). Other shapes, such as `(x + 1n) + x++` or `p + p++` on a parameter `p`, compile and evaluate left to right.

### 4.5 Expression Statement

```
    <e, env, sigma> -->* v    (v is discarded)
    ──────────────────────────────────────────
    <e;, env, sigma>  ==>  <env, sigma>
```

`e` MUST be a call that does something besides returning a value, `++` or `--`. Any other expression has no effect here and is refused (`spec/grammar.md`, F-0717).

### 4.6 Return Statement

```
    <e, env, sigma> -->* v
    ──────────────────────────────────────
    <return e, env, sigma>  ==>  (v, sigma)
```

This is the **only** rule for `return`, and it says exactly one thing: the value
of the enclosing (private, inlined) method is `v`. There is deliberately **no
rule for a bare `return;`** and **no rule that terminates a statement sequence
early** — see §4.7, whose premises are unconditional. `return` is therefore a
private-helper construct: a `return` in a public method is a compile error
(`spec/grammar.md` §6).

Because nothing terminates a sequence early, a `return` is only meaningful when
no statement can run after it. The compiler enforces that: in a private method
a `return` MUST be in **tail position**, and any other `return` is a compile
error (`conformance/negatives/f0040-non-tail-return.test.ts`). A `return` is in
tail position when it is

- the last statement of the method body; or
- the last statement of an arm of an `if` that is itself in tail position
  (the last statement of the body, or of such an arm); or
- the last statement of the then-arm of a **guard**: an `if` with no `else`,
  followed by more statements, whose then-arm ends in a `return` (or in an
  `if`/`else` whose arms both end in one). The compiler reads
  `if (c) { ...; return x; } rest` as `if (c) { ...; return x; } else { rest }`,
  so `rest` is in tail position too. This is the one early-exit shape the
  language has, and it is a rewrite, not a jump.

A `return` inside a loop body, inside an `if` that is neither of the above, or
followed by another statement is refused. Before this rule such a `return` was
accepted and did not exit: the statements after it still ran and the last
`return` reached supplied the value, so

```typescript
private ok(a: bigint, b: bigint): boolean {
  if (a > 0n) {
    if (b !== this.secret) { return false; }   // refused: not in tail position
  }
  return true;
}
```

compiled to a helper that is always `true`. Write it as an `if`/`else`, or as
guards at the top level of the helper (`if (a <= 0n) { return true; }
return b === this.secret;`).

### 4.7 Statement Sequences

```
    <S1, env, sigma> ==> <env', sigma'>
    <S2, env', sigma'> ==> <env'', sigma''>
    ──────────────────────────────────────────
    <S1; S2, env, sigma>  ==>  <env'', sigma''>
```

`S2` is evaluated unconditionally: nothing in `S1` can skip it. Rúnar has no
early exit, no `break` and no `continue` (`spec/grammar.md` §9). The guard form
of §4.6 is not an exception: there `S2` is moved into the `else` arm before
this rule applies.

---

## 5. Assert Semantics

The `assert` built-in is central to Rúnar. Every public method of a `SmartContract` must end with an `assert` call (or a sequence of asserts). An `UnsafeSmartContract` method may instead end with a terminal `asm({...})` whose `out_arity` is 1; a `StatefulSmartContract` method that changes state or emits an output has no such requirement, because the compiler appends the state-continuation check after its body; a terminal stateful method (no state change, no output) must still end with an `assert` (see `spec/grammar.md` §6).

### 5.1 Basic Assert

```
    <e, env, sigma> -->* VBool(true)
    ──────────────────────────────────────
    <assert(e), env, sigma>  ==>  <env, sigma>

    <e, env, sigma> -->* VBool(false)
    ──────────────────────────────────────
    <assert(e), env, sigma>  ==>  SCRIPT_FAILURE
```

`SCRIPT_FAILURE` means the Bitcoin Script execution fails, the stack top is falsy, and the transaction is **invalid**.

### 5.2 Assert with Message

```
    <assert(e, "msg"), env, sigma>
```

The message string is for developer diagnostics only. It is stripped during compilation and does not appear in the Bitcoin Script.

### 5.3 Compilation

`assert(condition)` compiles to:

```
<condition_code>
OP_VERIFY
```

If `assert` is the **final** statement in the public method, `OP_VERIFY` may be omitted -- the condition value is left on the stack as the script's success/failure indicator.

---

## 6. Method Dispatch Semantics

### 6.1 Single Public Method

When a contract has a single public method, the locking script is simply the compiled body of that method. The unlocking script pushes the method's parameters onto the stack.

```
Unlocking Script: <param_1> <param_2> ... <param_n>
Locking Script:   <compiled_method_body>
```

Parameters are pushed in declaration order: the first parameter ends up deepest on the stack and the last parameter on top. For `unlock(sig, pubKey)` the unlocking script is `<sig> <pubKey>`, and `pubKey` is the top element that the P2PKH locking script's `OP_DUP OP_HASH160` hashes.

### 6.2 Multiple Public Methods

When a contract has multiple public methods, the compiler generates a **dispatch table**. The unlocking script includes an additional value indicating which method to invoke.

```
Unlocking Script: <method_params...> <method_index>
Locking Script:
    OP_DUP <0> OP_NUMEQUAL
    OP_IF
        OP_DROP
        <method_0_body>
    OP_ELSE
        OP_DUP <1> OP_NUMEQUAL
        OP_IF
            OP_DROP
            <method_1_body>
        OP_ELSE
            ...
        OP_ENDIF
    OP_ENDIF
```

The method index is a `bigint` starting from `0n`. The order of methods in the dispatch table follows their declaration order in the source.

### 6.3 Private Method Inlining

Private methods do not exist at runtime. They are inlined at every call site:

```typescript
// Source:
private square(x: bigint): bigint {
    return x * x;
}

public verify(n: bigint): void {
    assert(this.square(n) < 100n);
}

// After inlining:
public verify(n: bigint): void {
    assert(n * n < 100n);
}
```

Note: The inlined code uses temporary variables in ANF to avoid duplicating expressions with side effects.

---

## 7. State Transition Semantics

Stateful contracts use the **OP_PUSH_TX** pattern to carry state across transactions. This section formalizes the state transition model.

### 7.1 State Representation

A stateful contract's locking script has the form:

```
<code_part> OP_RETURN <field_0> <field_1> ... <field_n>
```

The `<code_part>` contains the contract logic. State data is appended after an `OP_RETURN` separator, which terminates script execution so the state fields are never executed as opcodes. The contract reads its current state from the sighash preimage (which includes the full scriptCode) rather than from the stack.

### 7.2 State Transition Rule

```
    sigma_old = {p1: v1, ..., pn: vn}     /* current state */
    <method_body, env, sigma_old> ==> <env', sigma_new>
    sigma_new = {p1: v1', ..., pn: vn'}   /* new state */

    new_locking_script = code_part ++ OP_RETURN ++ serialize_state(sigma_new)
    preimage contains output with new_locking_script
    checkPreimage(preimage) succeeds
    ──────────────────────────────────────────────────────────────
    State transition from sigma_old to sigma_new is valid
```

### 7.3 checkPreimage

`this.checkPreimage(preimage)` verifies that the sighash preimage matches the current transaction. This is the mechanism by which the contract can inspect its own outputs and ensure the new state is correctly propagated.

```
    preimage is a valid sighash preimage for the current transaction
    the output script in the preimage matches the expected new locking script
    ──────────────────────────────────────────────────────────────────────────
    <this.checkPreimage(preimage), env, sigma>  -->  VBool(true)

    otherwise
    ──────────────────────────────────────────────────────────────────────────
    <this.checkPreimage(preimage), env, sigma>  -->  VBool(false)
```

### 7.4 getStateScript

`this.getStateScript()` returns the serialized state portion of the locking script, which can be used to construct the expected output:

```
    sigma = {p1: v1, ..., pn: vn}
    serialized = serialize(v1) ++ ... ++ serialize(vn)
    ────────────────────────────────────────────────────────────────
    <this.getStateScript(), env, sigma>  -->  VBytes(serialized)
```

In a contract that has the hidden field `_spentOutpointHash` (see `spec/abi.md` section 7.4), that field is `pn`.

### 7.5 Example: Counter Contract State Transition

```
Transaction 1 (Deploy):
    Output[0].script = <counter_code> OP_RETURN <0>
                                                 ^-- initial counter value = 0

Transaction 2 (Increment by 5):
    Input[0].script  = <5> <preimage>     /* amount=5, sighash preimage */
    Output[0].script = <counter_code> OP_RETURN <5>
                                                 ^-- new counter value = 5

    The increment method:
    1. Reads current state from preimage: counter = 0
    2. Computes new state: counter = 0 + 5 = 5
    3. Constructs expected output script: <counter_code> OP_RETURN <5>
    4. Verifies preimage matches (output contains expected script)
    5. assert succeeds -> transaction is valid
```

---

## 8. Elliptic Curve Operation Semantics

Rúnar provides built-in functions for secp256k1 elliptic curve arithmetic. All EC operations use the following curve parameters:

### 8.1 secp256k1 Constants

```
p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F   (field prime)
n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141   (group order)
a = 0                                                                       (curve param a)
b = 7                                                                       (curve param b)
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,   (generator x)
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)  (generator y)
```

The curve equation is: `y^2 = x^3 + 7 (mod p)`

### 8.2 Point Representation

Points are represented as `VBytes(bs)` where `bs` is exactly 64 bytes: the x-coordinate (32 bytes, big-endian unsigned) concatenated with the y-coordinate (32 bytes, big-endian unsigned).

### 8.3 Field Arithmetic

All intermediate arithmetic in EC operations uses modular arithmetic over `F_p`:

```
    field_add(a, b)  =  (a + b) mod p
    field_sub(a, b)  =  ((a - b) mod p + p) mod p
    field_mul(a, b)  =  (a * b) mod p
    field_inv(a)     =  a^(p-2) mod p              (Fermat's little theorem)
    field_div(a, b)  =  field_mul(a, field_inv(b))
```

### 8.4 EC Operation Rules

```
    Point(x1, y1) = decode_point(a)    Point(x2, y2) = decode_point(b)
    x1 != x2    a != O    b != O
    slope = field_div(field_sub(y2, y1), field_sub(x2, x1))
    rx = field_sub(field_sub(field_mul(slope, slope), x1), x2)
    ry = field_sub(field_mul(slope, field_sub(x1, rx)), y1)
    ──────────────────────────────────────────────────────────────
    <ecAdd(a, b), env, sigma>  -->  VBytes(encode_point(rx, ry))

    Point(x1, y1) = decode_point(a)    x1 == x2 && y1 == y2    a != O
    slope = field_div(field_mul(3, field_mul(x1, x1)), field_mul(2, y1))
    rx = field_sub(field_mul(slope, slope), field_mul(2, x1))
    ry = field_sub(field_mul(slope, field_sub(x1, rx)), y1)
    ──────────────────────────────────────────────────────────────
    <ecAdd(a, a), env, sigma>  -->  VBytes(encode_point(rx, ry))    /* point doubling */

    O = 64 zero bytes    /* the encoding of the point at infinity (section 8.6) */
    a != O    -a = ecNegate(a)    b, any point
    ──────────────────────────────────────────────
    <ecAdd(a, -a), env, sigma>  -->  VBytes(O)
    <ecAdd(O, b), env, sigma>   -->  VBytes(b)
    <ecAdd(a, O), env, sigma>   -->  VBytes(a)

    <ecOnCurve(O), env, sigma>  -->  VBool(false)    /* O does not satisfy y^2 = x^3 + 7 */

    Point(x, y) = decode_point(p)    k = ((VInt(scalar) % n) + n) % n
    result = double_and_add(x, y, k + 3n, 257 iterations)
    ──────────────────────────────────────────────────────────────
    <ecMul(p, k), env, sigma>  -->  VBytes(encode_point(result))

    k = ((VInt(scalar) % n) + n) % n
    result = double_and_add(Gx, Gy, k + 3n, 257 iterations)
    ──────────────────────────────────────────────────────────────
    <ecMulGen(k), env, sigma>  -->  VBytes(encode_point(result))

    Point(x, y) = decode_point(p)
    ──────────────────────────────────────────────────
    <ecNegate(p), env, sigma>  -->  VBytes(encode_point(x, (p - y) mod p))    /* so ecNegate(O) = O */

    Point(x, y) = decode_point(p)
    canonical = (x < p_field) AND (y < p_field)
    lhs = field_mul(y, y)    rhs = field_add(field_mul(x, field_mul(x, x)), 7)
    ──────────────────────────────────────────────────
    <ecOnCurve(p), env, sigma>  -->  VBool(canonical AND lhs == rhs)

    v = VInt(value)    m = VInt(mod)
    ──────────────────────────────────────────────────
    <ecModReduce(v, m), env, sigma>  -->  VInt(((value % mod) + mod) % mod)
```

### 8.5 The ladder: 257 iterations over `k + 3n`

The `ecMul` and `ecMulGen` implementations use Jacobian projective coordinates `(X, Y, Z)` internally, where the affine point `(x, y)` corresponds to `(X/Z^2, Y/Z^3)`. This avoids expensive modular inversions during the double-and-add loop. A single conversion from Jacobian to affine (requiring one modular inverse) is performed at the end.

The ladder does **not** multiply `k`. After reducing the scalar to `[0, n-1]` (§8.6) it multiplies `k' = k + 3n`, which is congruent to `k` modulo `n` and therefore denotes the same point, but has a high bit that is set for every valid `k`: `k' ∈ [3n, 4n-1]` and `3n > 2^257`, so **bit 257 of `k'` is always 1**. That fixed bit is what lets the accumulator be initialised to `P` instead of to the point at infinity, which the affine `x‖y` encoding cannot represent.

The loop therefore runs **257 iterations**, over bits 256 down to 0, MSB-first: double the accumulator; if the bit is 1, add the base point. The count is fixed regardless of the scalar value.

> **Implementers: 256 is wrong and fails silently.** A 256-iteration loop over `k + 3n` never reaches the top set bit, so it computes a *different* multiple of `P` rather than raising an error — for roughly half of all scalar values. All seven tiers use 257 (`packages/runar-compiler/src/passes/ec-codegen.ts`, `compilers/go/codegen/ec.go` and peers), and an earlier 256-iteration version of this ladder is the historical bug the comment at `ec-codegen.ts` records. The iteration count, the `+3n` offset and the accumulator's initial value are one design: changing any of them in isolation breaks the other two.

### 8.6 Scalar domain and coordinate canonicity

`ecMul` / `ecMulGen` — and their NIST peers `p256Mul` / `p384Mul` / `pNNNMulGen` — reduce the scalar to `[0, n-1]` before the ladder runs. The ladder itself is only correct while the fixed high bit it relies on is the top set bit of `k + 3n`, which holds exactly on that interval; without the reduction a scalar at or above `n` silently produced a *different* multiple of `P` rather than an error. Consequences of the reduction:

- `k >= n` behaves as `k mod n`, and a negative `k` as `((k mod n) + n) mod n` (so `ecMul(P, -1)` is `-P`).
- `k ≡ 0 (mod n)` denotes the point at infinity, which the affine `x‖y` encoding cannot represent. It evaluates to the **all-zero point**; a contract that can be handed an untrusted scalar must treat the all-zero result as a rejection.

`ecOnCurve` / `p256OnCurve` / `p384OnCurve` additionally require both coordinates to be **canonical** — `x < p` and `y < p`. Coordinates are decoded as unsigned integers and every field operation reduces mod `p`, so `(x + p)‖y` satisfies the curve equation exactly as `x‖y` does; without the range check a point would have more than one accepted encoding, and `ecAdd` / `pNNNAdd` — which detect doubling by comparing the *raw* x-coordinates — would take the chord path on two encodings of the same point and return an off-curve result. This makes the three curves agree: `ecOnCurve` has carried the check since GAP-301, and the NIST pair now does too.

`ecPointX`, `ecPointY`, `ecEncodeCompressed`, `p256EncodeCompressed` and `p384EncodeCompressed` make the same check on both coordinates, but **abort** when it fails instead of giving `false` (F-0044). They do not check the curve equation, and accept the all-zero point.

---

## 9. Script Execution Model

### 9.1 Stack Machine

Bitcoin Script is a stack-based language. Rúnar compilation targets this stack machine.

- The stack holds byte vectors.
- Integers are encoded as Script numbers (little-endian, sign-magnitude, minimal encoding).
- Booleans are encoded as `OP_TRUE` (byte `0x01`) or `OP_FALSE` (empty byte vector `0x`).
- The alt-stack is available for temporary storage.

### 9.2 Execution Flow

```
1. Push unlocking script data onto the stack.
2. Execute locking script:
   a. Read parameters from the stack.
   b. Execute method body.
   c. Leave success/failure on top of stack.
3. Script succeeds iff stack top is truthy.
```

### 9.3 Script Size Limits

BSV (post-Genesis) has removed most script size limits, but Rúnar still enforces:

- **Stack depth**: Maximum 800 items (enforced at compile time via static analysis).
- **Script size**: No hard limit, and **no warning at any size**. The compiler emits no size diagnostic: a contract with a single `ecMul` compiles to ~425 KB with `diagnostics.length === 0`. Post-Genesis BSV has no consensus script-size cap, so there is nothing for the compiler to enforce — but do not read the absence of a diagnostic as the compiler having checked. Size is measured, not gated: see `tests/measure-script-size.test.ts` and the per-primitive table in `opcodes.md` §12.2.

### 9.4 Deterministic Execution

All Rúnar operations are deterministic. Given the same unlocking script and locking script, execution always produces the same result. There is no randomness, no I/O, and no access to external state beyond what is provided in the sighash preimage.

---

## 10. Error Conditions

| Condition | Result |
|---|---|
| `assert(false)` | Script fails, transaction invalid |
| Division by zero | Script fails (`OP_DIV` / `OP_MOD` with 0) |
| `&` / `\|` / `^` on operands of unequal byte length | Script fails (`OP_AND` / `OP_OR` / `OP_XOR`) |
| `<<` / `>>` with a negative shift count | Script fails (`OP_LSHIFT` / `OP_RSHIFT`) |
| Array index out of bounds | Compile-time error (if index is constant) or undefined behavior |
| Stack overflow (>800 items) | Compile-time rejection |
| `OP_RETURN` reached | Script execution ends there. It succeeds if the top stack item is truthy, otherwise it fails. Inside an `OP_IF` branch the conditional must still be closed |

A binding the source evaluates is evaluated by the script even when nothing
reads its value: an optimiser may delete an unused binding only if its
expression cannot fail. Deleting `let m = 41n & p;` because `m` is later
overwritten turns the abort for a multi-byte `p` into an accept.

---

## 11. Formal Properties

### 11.1 Termination

All Rúnar programs terminate. This is guaranteed by:
- No unbounded loops (all loops have compile-time bounds).
- No recursion (checked via call graph analysis).
- All built-in operations terminate.
- The stack depth is bounded.

### 11.2 Determinism

For any given `(unlocking_script, locking_script)` pair, the execution result is deterministic.

### 11.3 Type Safety

If a Rúnar program type-checks, then at runtime:
- No type errors will occur (all operations receive operands of the correct type).
- No stack underflow will occur (static stack analysis guarantees sufficient items).
- The only runtime failures are explicit `assert` failures and the partial operations listed in §10.

### 11.4 UTXO Safety (Affine Guarantee)

If a Rúnar program passes affine type checking, then:
- `SigHashPreimage` values are used exactly once.
- `Sig` values are not duplicated.
- State transitions are properly guarded by `checkPreimage`.
