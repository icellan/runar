"""Constant folding pass for ANF IR.

Evaluates compile-time-known expressions and replaces them with ``load_const``
bindings.  Constants are propagated through the binding chain so downstream
operations can be folded too.

Direct port of ``compilers/rust/src/frontend/constant_fold.rs``.
"""

from __future__ import annotations

import json
from copy import deepcopy
from typing import Any

from runar_compiler.ir.types import (
    ANFBinding,
    ANFMethod,
    ANFProgram,
    ANFValue,
    bigint_json_value,
)
from runar_compiler.ir.unknown_anf_kind_error import UnknownANFKindError

# Upper end of the domain pow is exact on, shared with the emitted script
# (codegen/stack.py#_lower_pow unrolls exactly this many conditional multiplies
# and enforces the bound with OP_DUP <0> <33> OP_WITHIN OP_VERIFY) and with the
# reference interpreter.
POW_FOLD_EXPONENT_LIMIT = 32

# Unroll count of the emitted gcd loop (codegen/stack.py). Past it the script
# aborts (F-0049), so the folder declines there (N-029). log2 is exact for every n > 0 since N-103.
GCD_FOLD_ITERATIONS = 256


# Kinds that fall through ``_fold_value`` unchanged. Listing them explicitly
# lets us raise UnknownANFKindError on any kind that isn't a known fold case,
# so a forgotten dispatch-site update fails loudly instead of silently
# corrupting downstream passes.
_FOLD_VALUE_PASSTHROUGH_KINDS: frozenset[str] = frozenset({
    "assert",
    "update_prop",
    "check_preimage",
    "deserialize_state",
    "add_output",
    "add_raw_output",
    "add_data_output",
    "array_literal",
    "get_state_script",
})


# ---------------------------------------------------------------------------
# Constant environment
# ---------------------------------------------------------------------------

# Constants are represented as (type_tag, value) tuples:
#   ("int", int_value)
#   ("bool", bool_value)
#   ("str", str_value)

ConstValue = tuple[str, Any]

ConstEnv = dict[str, ConstValue]


# ---------------------------------------------------------------------------
# Integer division helper
# ---------------------------------------------------------------------------

def _trunc_div(a: int, b: int) -> int | None:
    """Integer division with truncation toward zero (matches Bitcoin Script OP_DIV)."""
    if b == 0:
        return None
    # Python's // floors toward negative infinity; we need truncation toward zero
    q = abs(a) // abs(b)
    if (a < 0) != (b < 0):
        q = -q
    return q


# ---------------------------------------------------------------------------
# Binary operation evaluation
# ---------------------------------------------------------------------------

def _eval_bin_op(op: str, left: ConstValue, right: ConstValue) -> ConstValue | None:
    # Arithmetic/bitwise/comparison on ints
    if left[0] == "int" and right[0] == "int":
        a: int = left[1]
        b: int = right[1]
        if op == "+":
            return ("int", a + b)
        if op == "-":
            return ("int", a - b)
        if op == "*":
            return ("int", a * b)
        if op == "/":
            q = _trunc_div(a, b)
            if q is None:
                return None
            return ("int", q)
        if op == "%":
            q = _trunc_div(a, b)
            if q is None:
                return None
            # Remainder matching JS BigInt (sign follows dividend)
            return ("int", a - q * b)
        if op == "===":
            return ("bool", a == b)
        if op == "!==":
            return ("bool", a != b)
        if op == "<":
            return ("bool", a < b)
        if op == ">":
            return ("bool", a > b)
        if op == "<=":
            return ("bool", a <= b)
        if op == ">=":
            return ("bool", a >= b)
        # OP_AND/OP_OR/OP_XOR/OP_LSHIFT/OP_RSHIFT operate on the operands' raw
        # script-number BYTES, not their numeric value -- native int folding
        # produces results that differ from the deployed script (e.g. 255 << 1
        # is 254 on-chain, not 510; 255 & 1 aborts). Never fold them; emit the
        # opcode so runtime byte-array semantics govern. (See the SDK ANF
        # interpreter's _script_number_* helpers, which model the same
        # semantics for the interpreter.)
        if op in ("&", "|", "^", "<<", ">>"):
            return None
        return None

    # Boolean operations
    if left[0] == "bool" and right[0] == "bool":
        a_b: bool = left[1]
        b_b: bool = right[1]
        if op == "&&":
            return ("bool", a_b and b_b)
        if op == "||":
            return ("bool", a_b or b_b)
        if op == "===":
            return ("bool", a_b == b_b)
        if op == "!==":
            return ("bool", a_b != b_b)
        return None

    # String (ByteString) operations
    if left[0] == "str" and right[0] == "str":
        a_s: str = left[1]
        b_s: str = right[1]
        if op == "+":
            if not _is_valid_hex(a_s) or not _is_valid_hex(b_s):
                return None
            return ("str", a_s + b_s)
        # F-160: OP_EQUAL compares the DECODED bytes and hex decoding ignores
        # case, so 'aa' === 'AA' is true on-chain.
        if op == "===":
            return ("bool", _hex_equal(a_s, b_s))
        if op == "!==":
            return ("bool", not _hex_equal(a_s, b_s))
        return None

    # Cross-type equality
    if op == "===":
        return ("bool", False)
    if op == "!==":
        return ("bool", True)

    return None


def _is_valid_hex(s: str) -> bool:
    return all(c in "0123456789abcdefABCDEF" for c in s)


def _hex_equal(a: str, b: str) -> bool:
    """Compare two ByteString literals as bytes: case-insensitively when both
    are hex, by exact text otherwise."""
    if _is_valid_hex(a) and _is_valid_hex(b):
        return a.lower() == b.lower()
    return a == b


# ---------------------------------------------------------------------------
# Unary operation evaluation
# ---------------------------------------------------------------------------

def _eval_unary_op(op: str, operand: ConstValue) -> ConstValue | None:
    if operand[0] == "bool":
        if op == "!":
            return ("bool", not operand[1])
        return None
    if operand[0] == "int":
        n: int = operand[1]
        if op == "-":
            return ("int", -n)
        # OP_INVERT flips the operand's script-number bytes, not native ~n
        # (~5 is -122 on-chain, not -6). Never fold; emit the opcode so runtime
        # byte-array semantics govern.
        if op == "~":
            return None
        if op == "!":
            return ("bool", n == 0)
        return None
    return None


# ---------------------------------------------------------------------------
# Builtin call evaluation (pure math functions only)
# ---------------------------------------------------------------------------

def _eval_builtin_call(func_name: str, args: list[ConstValue]) -> ConstValue | None:
    # Only fold pure math builtins with int arguments
    int_args: list[int] = []
    for a in args:
        if a[0] != "int":
            return None
        int_args.append(a[1])

    if func_name == "abs":
        if len(int_args) != 1:
            return None
        return ("int", abs(int_args[0]))

    if func_name == "min":
        if len(int_args) != 2:
            return None
        return ("int", min(int_args[0], int_args[1]))

    if func_name == "max":
        if len(int_args) != 2:
            return None
        return ("int", max(int_args[0], int_args[1]))

    if func_name == "safediv":
        if len(int_args) != 2:
            return None
        q = _trunc_div(int_args[0], int_args[1])
        if q is None:
            return None
        return ("int", q)

    if func_name == "safemod":
        if len(int_args) != 2:
            return None
        a, b = int_args[0], int_args[1]
        q = _trunc_div(a, b)
        if q is None:
            return None
        return ("int", a - q * b)

    if func_name == "clamp":
        if len(int_args) != 3:
            return None
        val, lo, hi = int_args[0], int_args[1], int_args[2]
        # The script is `<val> <lo> OP_MAX <hi> OP_MIN`: min(max(val, lo), hi).
        # That differs from max(lo, min(val, hi)) once lo > hi (N-029).
        return ("int", min(max(val, lo), hi))

    if func_name == "sign":
        if len(int_args) != 1:
            return None
        n = int_args[0]
        if n > 0:
            return ("int", 1)
        elif n < 0:
            return ("int", -1)
        else:
            return ("int", 0)

    if func_name == "pow":
        if len(int_args) != 2:
            return None
        base, exp = int_args[0], int_args[1]
        # Decline outside the domain the emitted script GUARANTEES and ENFORCES
        # (codegen/stack.py#_lower_pow: 0 <= exp <= 32, the number of unrolled
        # conditional multiplies). The old bound was 256, which folded
        # exponents the script CLAMPED to 32 — so for 33 <= exp <= 256 the
        # fold-ON and fold-OFF scripts accepted mutually exclusive inputs
        # (R-169, the pow half).
        if exp < 0 or exp > POW_FOLD_EXPONENT_LIMIT:
            return None
        result = 1
        for _ in range(exp):
            result *= base
        return ("int", result)

    if func_name == "mulDiv":
        if len(int_args) != 3:
            return None
        tmp = int_args[0] * int_args[1]
        q = _trunc_div(tmp, int_args[2])
        if q is None:
            return None
        return ("int", q)

    if func_name == "percentOf":
        if len(int_args) != 2:
            return None
        tmp = int_args[0] * int_args[1]
        q = _trunc_div(tmp, 10000)
        if q is None:
            return None
        return ("int", q)

    if func_name == "sqrt":
        if len(int_args) != 1:
            return None
        n = int_args[0]
        if n < 0:
            return None
        # Decline outside the domain the emitted script GUARANTEES and ENFORCES
        # (codegen/stack.py _lower_sqrt): n >= 0 and n encodable in <= 62 script
        # bytes, i.e. n < 2**495. Outside it the compiled script aborts, so
        # folding to a value here would make sqrt(k) mean one thing folded and
        # another executed - R-169 at the other end of the domain.
        if n.bit_length() > 495:
            return None
        if n == 0:
            return ("int", 0)
        # Integer square root via Newton's method
        x = n
        y = (x + 1) // 2
        while y < x:
            x = y
            y = (x + n // x) // 2
        return ("int", x)

    if func_name == "gcd":
        if len(int_args) != 2:
            return None
        a, b = abs(int_args[0]), abs(int_args[1])
        # The script runs at most GCD_FOLD_ITERATIONS Euclid steps; if that is
        # not enough it aborts (F-0049). Decline, so the abort survives (N-029).
        for _ in range(GCD_FOLD_ITERATIONS):
            if b == 0:
                break
            a, b = b, a % b
        if b != 0:
            return None
        return ("int", a)

    if func_name == "divmod":
        if len(int_args) != 2:
            return None
        q = _trunc_div(int_args[0], int_args[1])
        if q is None:
            return None
        return ("int", q)

    if func_name == "log2":
        if len(int_args) != 1:
            return None
        n = int_args[0]
        # The script aborts for n <= 0 (N-103): decline, so the abort survives.
        if n <= 0:
            return None
        return ("int", n.bit_length() - 1)

    if func_name == "bool":
        if len(int_args) != 1:
            return None
        return ("bool", int_args[0] != 0)

    return None


# ---------------------------------------------------------------------------
# ANF Value <-> ConstValue conversion
# ---------------------------------------------------------------------------

def _anf_value_to_const(value: ANFValue) -> ConstValue | None:
    """Extract a constant value from a load_const ANFValue."""
    if value.kind != "load_const":
        return None

    # Skip @ref: aliases -- they are binding references, not real constants
    if value.const_string is not None and value.const_string.startswith("@ref:"):
        return None

    # Check bool BEFORE int (bool is subclass of int in Python)
    if value.const_bool is not None:
        return ("bool", value.const_bool)
    if value.const_big_int is not None:
        return ("int", value.const_big_int)
    if value.const_int is not None:
        return ("int", value.const_int)
    if value.const_string is not None:
        return ("str", value.const_string)

    # Try to decode from raw_value
    raw = value.raw_value
    if raw is None:
        return None
    if isinstance(raw, bool):
        return ("bool", raw)
    if isinstance(raw, int):
        return ("int", raw)
    if isinstance(raw, float):
        return ("int", int(raw))
    if isinstance(raw, str):
        if raw.startswith("@ref:"):
            return None
        return ("str", raw)

    return None


def _const_to_anf_value(cv: ConstValue) -> ANFValue:
    """Convert a ConstValue to a load_const ANFValue."""
    tag, val = cv
    if tag == "int":
        # Same JS-safe-integer boundary as ``_make_load_const_int``: a folded
        # constant is written to the same IR JSON and read by the same
        # double-backed consumers.
        return ANFValue(
            kind="load_const",
            raw_value=bigint_json_value(val),
            const_big_int=val,
            const_int=val,
        )
    if tag == "bool":
        return ANFValue(
            kind="load_const",
            raw_value=val,
            const_bool=val,
        )
    if tag == "str":
        return ANFValue(
            kind="load_const",
            raw_value=val,
            const_string=val,
        )
    # Fallback (shouldn't happen)
    return ANFValue(kind="load_const", raw_value=val)


# ---------------------------------------------------------------------------
# Fold bindings
# ---------------------------------------------------------------------------

def _fold_bindings(bindings: list[ANFBinding], env: ConstEnv) -> list[ANFBinding]:
    return [_fold_binding(b, env) for b in bindings]


def _bound_names(bindings: list[ANFBinding], out: set[str]) -> set[str]:
    """Every name bound in ``bindings``, including inside nested if arms and loop bodies."""
    for b in bindings:
        out.add(b.name)
        if b.value.kind == "if":
            _bound_names(b.value.then or [], out)
            _bound_names(b.value.else_ or [], out)
        elif b.value.kind == "loop":
            _bound_names(b.value.body or [], out)
    return out


def _fold_binding(binding: ANFBinding, env: ConstEnv) -> ANFBinding:
    folded_value = _fold_value(binding.value, env)

    # If the folded value is a load_const, register in the environment.
    #
    # A name may be bound more than once (reassignment, or a user local that
    # shares a compiler temp's name). The env must track the LATEST binding:
    # a rebinding to a non-constant drops the old constant, or later uses
    # would fold with a value the name no longer holds (N-064).
    #
    # N-397: an ``@ref:<t>`` alias (what ``const x = 7n`` lowers to) is not
    # itself a constant, but when its target currently holds one the alias
    # holds the same value, so later uses of the alias fold too. The binding
    # stays an alias; the prune removes it if the fold orphaned it.
    cv = _anf_value_to_const(folded_value)
    alias = None
    if folded_value.kind == "load_const":
        ref = folded_value.const_string if folded_value.const_string is not None else folded_value.raw_value
        if isinstance(ref, str) and ref.startswith("@ref:"):
            alias = ref[5:]
    if cv is not None:
        env[binding.name] = cv
    elif alias is not None and alias in env:
        env[binding.name] = env[alias]
    else:
        env.pop(binding.name, None)

    return ANFBinding(name=binding.name, value=folded_value, source_loc=binding.source_loc)


# ---------------------------------------------------------------------------
# Fold a single value
# ---------------------------------------------------------------------------

def _fold_value(value: ANFValue, env: ConstEnv) -> ANFValue:
    kind = value.kind

    if kind in ("load_const", "load_param", "load_prop"):
        return value

    if kind == "bin_op":
        left_const = env.get(value.left)
        right_const = env.get(value.right)
        if left_const is not None and right_const is not None:
            result = _eval_bin_op(value.op, left_const, right_const)
            if result is not None:
                return _const_to_anf_value(result)
        return value

    if kind == "unary_op":
        operand_const = env.get(value.operand)
        if operand_const is not None:
            result = _eval_unary_op(value.op, operand_const)
            if result is not None:
                return _const_to_anf_value(result)
        return value

    if kind == "call":
        if value.args is not None and all(a in env for a in value.args):
            const_args = [env[a] for a in value.args]
            folded = _eval_builtin_call(value.func, const_args)
            if folded is not None:
                return _const_to_anf_value(folded)
        return value

    if kind == "method_call":
        return value

    if kind == "if":
        # Fold both arms independently, ALWAYS -- including when the condition
        # is a compile-time constant.
        #
        # This pass used to "optimise" a statically-known condition by blanking
        # the untaken arm (else_=[]) while LEAVING the `if` node itself in
        # place, and by propagating the taken arm's constants into the
        # enclosing env.  Both halves were unsound:
        #
        #   * An arm is not a free-floating binding list -- it carries a
        #     STACK-SHAPE CONTRACT that ANF lowering establishes and stack
        #     lowering depends on.  For two or more branch-merged locals both
        #     arms end with the identical __merge$<i> result block, which is
        #     how lower_if learns K and adopts the K results by name.  Blanking
        #     one arm makes the merged-result count 0, the N>=2 name-matched
        #     reconcile cannot fire, and ONE stack slot is registered for K
        #     physical results -- every post-branch operand then resolves one
        #     or more slots off.  At K=2 that miscompiled SILENTLY: the
        #     deployed script accepted spends the source rejects and rejected
        #     spends the source accepts.  At K=1 it surfaced as "value not
        #     found on stack", a compile-time rejection of source that compiles
        #     with folding disabled.
        #   * Propagating the taken arm's constants outward is only sound if
        #     the other arm is really gone.  The `if` node survives this pass,
        #     so both arms are still emitted and either can run.
        #
        # Correct dead-arm elimination would have to delete the `if` and splice
        # the live arm into the parent, re-establishing the parent's shape.
        # That is a lowering-level rewrite, not a fold, so it does not live
        # here.  The bytes given up are the statically-dead arm's ops, which
        # never execute.
        then_env = dict(env)
        else_env = dict(env)
        folded_then = _fold_bindings(value.then or [], then_env)
        folded_else = _fold_bindings(value.else_ or [], else_env)
        # N-064: a name either arm rebinds may hold the arm's value after the
        # if (that is how a branch reassigns a local), so the enclosing env's
        # constant for it is stale past this point.
        for n in _bound_names(value.else_ or [], _bound_names(value.then or [], set())):
            env.pop(n, None)
        return ANFValue(
            kind="if",
            cond=value.cond,
            then=folded_then,
            else_=folded_else,
            # The declared result list survives folding untouched: folding an
            # arm's bindings cannot change WHICH slots the arm leaves, and
            # dropping the list would silently return the ``if`` to the
            # single-result reconcile it was migrated off.
            results=value.results,
        )

    if kind == "loop":
        # N-064: the body runs once per iteration, so a name it rebinds holds
        # the entry constant only in iteration 0 -- it is not a constant
        # inside the body, nor after the loop.
        rebound = _bound_names(value.body or [], set())
        body_env = {k: v for k, v in env.items() if k not in rebound}
        # F-0092: the iteration variable shadows any outer binding of the same
        # name inside the body (stack lowering resolves a body read of it to the
        # per-iteration slot), so an outer constant must not fold it.
        body_env.pop(value.iter_var, None)
        folded_body = _fold_bindings(value.body or [], body_env)
        for n in rebound:
            env.pop(n, None)
        return ANFValue(
            kind="loop",
            count=value.count,
            body=folded_body,
            iter_var=value.iter_var,
            start=value.start,
            step=value.step,
        )

    if kind == "raw_script":
        # Opaque byte span -- never folded. Bytes are byte-canonical and the
        # peephole optimizer treats it as a hard barrier.
        return value

    # Terminal / side-effecting kinds pass through.  Anything not in the
    # explicit allowlist is a forgotten dispatch-site update: fail loudly
    # so the regression is caught at the first binding instead of leaking
    # an unhandled variant into Stack IR / hex.
    if kind in _FOLD_VALUE_PASSTHROUGH_KINDS:
        return value
    raise UnknownANFKindError(kind, "constant-fold.foldValue")


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def _fold_method(method: ANFMethod) -> ANFMethod:
    env: ConstEnv = {}
    folded_body = _fold_bindings(method.body, env)
    return ANFMethod(
        name=method.name,
        params=list(method.params),
        body=folded_body,
        is_public=method.is_public,
        # Issue #123: preserve the declared @sighash type through folding.
        sighash_type=method.sighash_type,
    )


def fold_constants_and_prune(program: ANFProgram) -> ANFProgram:
    """``fold_constants`` followed by removal of the operand bindings the fold
    orphaned (N-138).

    ``fold_constants`` rewrites ``t1 = -t0`` to the constant ``t1 = -1`` but
    leaves ``t0 = 1`` in place, and stack lowering then pushes it and drops it
    again (``51 4f 7b 7c a0 77`` for ``a > -1n``). Only names that some binding
    referenced BEFORE folding are removal candidates, so a binding that was
    already dead is left exactly as it was. ``fold_constants`` itself stays a
    pure rewrite.
    """
    from runar_compiler.frontend.dce import (
        collect_refs,
        eliminate_dead_bindings,
        positional_methods,
    )

    folded = fold_constants(program)
    positional = positional_methods(program)
    for before, after in zip(program.methods, folded.methods):
        if before.name in positional:
            continue  # F-0253
        candidates: set[str] = set()
        for binding in before.body:
            collect_refs(binding.value, candidates)
        eliminate_dead_bindings(after, candidates)
    return folded


def fold_constants(program: ANFProgram) -> ANFProgram:
    """Apply constant folding to an ANF program.

    Evaluates compile-time-known expressions and replaces them with
    ``load_const`` bindings.  Does NOT run dead binding elimination --
    that is handled separately by the EC optimizer's DCE pass.
    """
    from runar_compiler.frontend.dce import positional_methods

    # F-0253: a fold drops reads of its operands, which moves the slots that a
    # positional asm() span pops. Those methods are not folded.
    positional = positional_methods(program)
    return ANFProgram(
        contract_name=program.contract_name,
        properties=list(program.properties),
        methods=[m if m.name in positional else _fold_method(m) for m in program.methods],
        parent_class=program.parent_class,
    )
