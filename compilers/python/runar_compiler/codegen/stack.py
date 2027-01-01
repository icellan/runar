"""Stack IR lowering -- converts ANF IR to Stack IR (Bitcoin Script stack ops).

This is the core code-generation pass of the Runar compiler.  It takes the
A-Normal Form intermediate representation and produces a sequence of abstract
stack-machine operations that map 1-to-1 to Bitcoin Script opcodes.

Port of ``compilers/go/codegen/stack.go``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Generator, Optional

from runar_compiler.ir.method_call_targets import method_call_target_message
from runar_compiler.ir.types import (
    ANFBinding,
    ANFMethod,
    ANFParam,
    ANFProgram,
    ANFProperty,
    ANFValue,
    MERGED_LOCAL_TEMP_PREFIX,
    SourceLocation,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

MAX_STACK_DEPTH = 800

# The largest exponent pow(base, exp) computes, and therefore the largest one
# the emitted script ACCEPTS — _lower_pow unrolls exactly this many conditional
# multiplies and refuses anything outside 0 <= exp <= POW_EXPONENT_LIMIT. The
# same number lives in frontend/constant_fold.py (which must decline to fold
# outside it); they have to move together or pow means different things folded
# and executed (R-169).
POW_EXPONENT_LIMIT = 32


# ---------------------------------------------------------------------------
# State-field type classification helpers.
#
# These mirror ``is_numeric_state_type`` / ``is_variable_length_state_type`` in
# ``compilers/rust/src/codegen/stack.rs``.  The validator accepts 14 property
# types but only three shapes matter for deserialization:
#
#   * Numeric / script-number:   require OP_BIN2NUM after extraction.
#   * Variable-length:           stored with a push-data length prefix and
#                                must be parsed with ``emit_push_data_decode``
#                                instead of a fixed OP_SPLIT.
#   * Fixed-length byte strings: extracted with a plain fixed-size OP_SPLIT.
# ---------------------------------------------------------------------------

# Fixed byte width each numeric state type occupies in the state section. This
# is the single source of truth for BOTH sides of the section: the READER
# (``is_numeric_state_type``) and the two state SERIALIZERS in
# ``_lower_get_state_script`` / ``_lower_add_output``. Those serializers used to
# carry their own literal ``prop.type == "bigint"`` test and drifted from this
# table when the reader alone was widened for RabinSig / RabinPubKey -- a writer
# that emits a value's minimal script-number encoding into a section the reader
# splits at a fixed width builds a continuation its own script cannot re-read.
_NUMERIC_STATE_TYPE_WIDTHS: dict[str, int] = {
    "bigint": 8,
    # RabinSig / RabinPubKey are bigint aliases -- same 8-byte script-number
    # layout in state.
    "RabinSig": 8,
    "RabinPubKey": 8,
    "boolean": 1,
}

_VARIABLE_LENGTH_STATE_TYPES: frozenset[str] = frozenset({
    "ByteString",
    "Sig",
    "SigHashPreimage",
})


def numeric_state_type_width(t: str) -> int:
    """Fixed byte width of a numeric state type, or 0 if it is not numeric."""
    return _NUMERIC_STATE_TYPE_WIDTHS.get(t, 0)


def is_numeric_state_type(t: str) -> bool:
    """State types that are stored as script numbers (need OP_BIN2NUM)."""
    return t in _NUMERIC_STATE_TYPE_WIDTHS


def is_variable_length_state_type(t: str) -> bool:
    """State types that are stored with a push-data length prefix."""
    return t in _VARIABLE_LENGTH_STATE_TYPES


# N-045: declared byte width of each fixed-width byte type. MUST match the
# reader's size table in ``_lower_deserialize_state`` and the shared
# STATE_FIELD_WIDTHS table. Also the width table of the #180 / #213 parameter
# entry gate.
_FIXED_WIDTH_STATE_BYTES: dict[str, int] = {
    "PubKey": 33,
    "Addr": 20,
    "Ripemd160": 20,
    "Sha256": 32,
    "Point": 64,
    "P256Point": 64,
    "P384Point": 96,
}


def fixed_width_state_bytes(t: str) -> int:
    """Declared byte width of a fixed-width byte state type, or 0."""
    return _FIXED_WIDTH_STATE_BYTES.get(t, 0)


# ---------------------------------------------------------------------------
# #180 / #213 / D13: which public-method parameters get a width gate
# ---------------------------------------------------------------------------

# Built-ins that consume a PubKey's bytes without copying them anywhere: a
# signature check, or a fixed-width digest.
_PUBKEY_VERIFY_FUNCS = frozenset({"checkSig", "checkMultiSig", "hash160"})


def _flatten_bindings(bs: list[ANFBinding], out: list[ANFBinding] | None = None) -> list[ANFBinding]:
    """Every binding reachable from ``bs``, nested ``if`` arms and loop bodies
    included (pre-order: the binding, then its then-arm, else-arm or body)."""
    if out is None:
        out = []
    for b in bs:
        out.append(b)
        v = b.value
        if v.kind == "if":
            _flatten_bindings(v.then or [], out)
            _flatten_bindings(v.else_ or [], out)
        elif v.kind == "loop":
            _flatten_bindings(v.body or [], out)
    return out


def _direct_refs(v: ANFValue) -> list[str]:
    """The temps a value reads DIRECTLY (nested arms are visited as their own
    bindings by ``_flatten_bindings``). Unlike ``collect_refs`` this does not
    descend into ``if`` / ``loop`` bodies and does not count ``load_param``.
    Every kind is listed: a new ANF kind must be added here, in all seven
    tiers and in the Lean model (``directRefs``)."""
    kind = v.kind
    if kind == "load_const":
        s = v.const_string
        return [s[5:]] if isinstance(s, str) and s.startswith("@ref:") else []
    if kind == "bin_op":
        return [v.left, v.right]
    if kind == "unary_op":
        return [v.operand]
    if kind == "call":
        return list(v.args or [])
    if kind == "method_call":
        return [v.object, *(v.args or [])]
    if kind == "if":
        return [v.cond]
    if kind in ("assert", "update_prop"):
        return [v.value_ref]
    if kind in ("check_preimage", "deserialize_state"):
        return [v.preimage]
    if kind == "add_output":
        return [v.satoshis, *(v.state_values or []), v.preimage]
    if kind in ("add_raw_output", "add_data_output"):
        return [v.satoshis, v.script_bytes]
    if kind == "array_literal":
        return list(v.elements or [])
    if kind in ("load_param", "load_prop", "get_state_script", "loop", "raw_script"):
        return []
    from runar_compiler.ir.unknown_anf_kind_error import UnknownANFKindError
    raise UnknownANFKindError(kind, "stack._direct_refs")


def _collect_value_tails(bs: list[ANFBinding], out: set[str] | None = None) -> set[str]:
    """The names of the bindings whose value flows OUT of a body without being
    referenced: the last binding of the method body (a private helper's return
    value) and of every nested ``if`` arm and loop body (an arm's value, e.g. a
    ternary). Such a temp has no direct reference to inspect, so it counts as
    an "other use" (fail closed)."""
    if out is None:
        out = set()
    if bs:
        out.add(bs[-1].name)
    for b in bs:
        v = b.value
        if v.kind == "if":
            _collect_value_tails(v.then or [], out)
            _collect_value_tails(v.else_ or [], out)
        elif v.kind == "loop":
            _collect_value_tails(v.body or [], out)
    return out


def _only_verified_temp(
    name: str,
    body: list[ANFBinding],
    tails: set[str],
    private_methods: dict[str, ANFMethod],
    on_path: set[str] | None = None,
) -> bool:
    """D13: does the temp ``name`` (defined in a method whose flattened body is
    ``body``) only ever reach ``_PUBKEY_VERIFY_FUNCS`` -- directly, through an
    ``@ref:`` alias, an array literal, or a private helper's parameter? Any
    other use (cat, comparison, output, state write, another built-in, ...)
    answers False, and so does a temp in ``tails`` (it leaves its body as an
    arm's or a helper's value; see ``_collect_value_tails``). A name already
    on the alias path (branch merges re-bind locals by name) is a cycle and
    answers False, as the Lean model's fuel-bounded walk does."""
    if name in tails:
        return False
    if on_path is None:
        on_path = set()
    if name in on_path:
        return False
    on_path.add(name)
    try:
        return _only_verified_temp_walk(name, body, tails, private_methods, on_path)
    finally:
        on_path.discard(name)


def _only_verified_temp_walk(name, body, tails, private_methods, on_path):
    for b in body:
        v = b.value
        if name not in _direct_refs(v):
            continue
        if v.kind == "call":
            if v.func in _PUBKEY_VERIFY_FUNCS:
                continue
            return False
        if v.kind in ("load_const", "array_literal"):
            if _only_verified_temp(b.name, body, tails, private_methods, on_path):
                continue
            return False
        if v.kind == "method_call" and v.object != name:
            pm = private_methods.get(v.method)
            if pm is None:
                return False
            for i, arg in enumerate(v.args or []):
                if arg != name:
                    continue
                if i >= len(pm.params) or not _only_verified_param(
                    pm.params[i].name, pm, private_methods
                ):
                    return False
            continue
        return False
    return True


def _only_verified_param(
    pname: str,
    m: ANFMethod,
    private_methods: dict[str, ANFMethod],
) -> bool:
    """Every ``load_param pname`` in ``m``'s body satisfies
    ``_only_verified_temp``."""
    body = _flatten_bindings(m.body)
    tails = _collect_value_tails(m.body)
    for b in body:
        if (b.value.kind == "load_param" and b.value.name == pname
                and not _only_verified_temp(b.name, body, tails, private_methods)):
            return False
    return True


def _param_needs_width_gate(
    name: str,
    t: str,
    method: ANFMethod,
    private_methods: dict[str, ANFMethod],
) -> bool:
    """#180 / #213 / D13 -- THE rule (spec/type-system.md, "Fixed-width
    parameters"): a public method's parameter is width-gated at entry iff its
    type is fixed-width (``fixed_width_state_bytes``), except a ``PubKey``
    whose value only ever reaches checkSig / checkMultiSig / hash160. That
    exemption keeps a plain P2PKH on its standard template; OP_CHECKSIG and the
    20-byte digest consume such a key without copying its bytes anywhere. A
    raw_script (asm) takes its operands by stack position, so one with inputs
    that the method reaches ends the exemption for all its keys (F-0408).
    ``Sig`` is never gated (variable-width DER). Mirrored by
    ``paramWidthGate?`` in runar-verification/RunarVerification/Pipeline.lean
    and by the TS reference (``paramNeedsWidthGate`` in 05-stack-lower.ts)."""
    if not fixed_width_state_bytes(t):
        return False
    if t == "PubKey":
        return not _only_verified_param(name, method, private_methods) or _pops_slots(method, private_methods)
    return True


def _pops_slots(method: ANFMethod, private_methods: dict[str, ANFMethod]) -> bool:
    """Whether ``method`` reaches an ``asm()`` span that pops stack slots."""
    return _some_reachable_binding(
        method.body, private_methods, None,
        lambda b: b.value.kind == "raw_script" and b.value.in_arity > 0,
    )


# Marks an output of an ``asm()`` span that an inlined helper left on the stack.
_SPAN_OUTPUT_SUFFIX = "#@asm"

_ARM_OUTPUT_MESSAGE = (
    "an asm() span in an arm of an `if` leaves an output below a later value of that arm. "
    "A conditional leaves at most one value, so the output would be dropped and a later "
    "asm() span would pop the wrong operands. Let the arm end with the span, and give it one output."
)


def _leaves_slot(
    name: str, m: ANFMethod, private_methods: dict[str, ANFMethod], seen: set[tuple[str, str]]
) -> bool:
    """Does every binding of ``name`` in ``m`` leave a stack slot of that name?

    One that leaves none (an assert, an array literal, a call of a helper
    without a result) still satisfies the IR scope rule, and an operand naming
    it then finds an outer slot. A name no binding of ``m`` has is a parameter
    or a loop iterator, which has a slot. ``seen`` holds the names already being
    checked."""
    if (m.name, name) in seen:
        return True
    seen.add((m.name, name))

    def tail(bs: list[ANFBinding], of: ANFMethod) -> bool:
        return bool(bs) and _leaves_slot(bs[-1].name, of, private_methods, seen)

    def leaves(v) -> bool:
        if v.kind == "load_const":
            return all(_leaves_slot(r, m, private_methods, seen) for r in _direct_refs(v))
        if v.kind == "call":
            return v.func not in ("assert", "exit", "super")
        if v.kind == "if":
            return not v.results and tail(v.then or [], m) and tail(v.else_ or [], m)
        if v.kind == "method_call":
            callee = private_methods.get(v.method)
            return callee is not None and tail(callee.body, callee)
        if v.kind == "raw_script":
            return v.out_arity == 1
        return v.kind not in ("assert", "update_prop", "deserialize_state", "array_literal", "loop")

    return all(leaves(b.value) for b in _flatten_bindings(m.body) if b.name == name)


class _KeyWalk:
    """F-0408: the first use of a PubKey parameter that
    ``_param_needs_width_gate`` does not see.

    The gate follows ``load_param`` bindings, which is how every frontend reads
    a parameter. ``--ir`` input can also name the parameter's slot directly, or
    read it through a name some method on the way gave it (an inlined helper's
    undeclared ``load_param`` finds whatever slot carries that name). This walk
    follows the key by name through every method it reaches and ignores order
    and rebinding, so it can see too many uses, never too few.

    A key named like a mutable property waits under ``__param_<name>`` (issue
    #130), so there the name itself means the state slot, not the key."""

    def __init__(self, private_methods: dict[str, ANFMethod], properties: list) -> None:
        self.private_methods = private_methods
        self.readonly = {p.name: p.readonly for p in properties}
        self.method: ANFMethod | None = None
        self.key = ""
        # The methods the key may be live in, each with the names that may hold it.
        self.reached: list[tuple[ANFMethod, set[str]]] = []
        # Those names over all methods: what an undeclared read may find.
        self.anywhere: set[str] = set()
        self.returning: set[str] = set()
        self.changed = True

    def _add(self, names: set[str], name: str) -> None:
        if name not in names:
            names.add(name)
            self.changed = True

    def _reach(self, m: ANFMethod) -> set[str]:
        for known, names in self.reached:
            if known is m:
                return names
        names = set()
        self.reached.append((m, names))
        self.changed = True
        return names

    def _read_holds(self, v, m: ANFMethod, names: set[str]) -> bool:
        """Does a ``load_param`` / ``load_prop`` in ``m`` yield the key?"""
        if v.kind == "load_prop" and v.name in self.readonly:
            return not self.readonly[v.name] and v.name in self.anywhere
        if any(p.name == v.name for p in m.params):
            return v.name in names or (m is self.method and v.name == self.key)
        if self._outer_holds(v.name):
            self._add(names, v.name)
        return v.name in names

    def _outer_holds(self, name: str) -> bool:
        """May a slot some other method named ``name``, or a hidden one
        (``__param_k``, ``k#@1``), hold the key?"""
        slot = name.split("#")[0]
        if slot.startswith("__param_"):
            slot = slot[len("__param_"):]
        return slot == self.key or slot in self.anywhere or name in self.anywhere

    def _ref_holds(self, ref: str, m: ANFMethod, names: set[str]) -> bool:
        """Does the operand ``ref`` in ``m`` yield the key?"""
        return ref in names or (
            self._outer_holds(ref)
            and ("#" in ref or not _leaves_slot(ref, m, self.private_methods, set()))
        )

    def _refs_hold(self, v, m: ANFMethod, names: set[str]) -> bool:
        return any(self._ref_holds(r, m, names) for r in _direct_refs(v))

    def _tail_holds(self, bs: list[ANFBinding], m: ANFMethod, names: set[str]) -> bool:
        """Does the last binding of ``bs``, its value, hold the key?"""
        return bool(bs) and self._ref_holds(bs[-1].name, m, names)

    def _block(self, bs: list[ANFBinding], m: ANFMethod, names: set[str]) -> str | None:
        """One pass over a block; the name of the first binding that uses the key."""
        for b in bs:
            v = b.value
            holds = False
            if v.kind in ("load_param", "load_prop"):
                holds = self._read_holds(v, m, names)
            elif v.kind in ("load_const", "array_literal"):
                holds = self._refs_hold(v, m, names)
            elif v.kind == "method_call" and v.object not in names and v.method in self.private_methods:
                callee = self.private_methods[v.method]
                callee_names = self._reach(callee)
                for arg, param in zip(v.args or [], callee.params):
                    if self._ref_holds(arg, m, names):
                        self._add(callee_names, param.name)
                        self._add(self.anywhere, param.name)
                holds = callee.name in self.returning
            elif v.kind == "get_state_script":
                if any(not ro and name in self.anywhere for name, ro in self.readonly.items()):
                    return b.name
            elif not (v.kind == "call" and v.func in _PUBKEY_VERIFY_FUNCS) and self._refs_hold(v, m, names):
                return b.name
            if v.kind == "if":
                for arm in (v.then or [], v.else_ or []):
                    use = self._block(arm, m, names)
                    if use is not None:
                        return use
                holds = self._tail_holds(v.then or [], m, names) or self._tail_holds(v.else_ or [], m, names)
            elif v.kind == "loop":
                use = self._block(v.body or [], m, names)
                if use is not None:
                    return use
                holds = self._tail_holds(v.body or [], m, names)
            if holds:
                self._add(names, b.name)
                self._add(self.anywhere, b.name)
        return None

    def find(self, method: ANFMethod, key: str) -> tuple[str, str] | None:
        """``(method, binding)`` of the first use, or None."""
        self.method, self.key = method, key
        own = {key} if self.readonly.get(key, True) else set()
        self.reached.append((method, own))
        self.anywhere |= own
        while self.changed:
            self.changed = False
            for m, names in self.reached:  # grows while it is walked
                use = self._block(m.body, m, names)
                if use is not None:
                    return m.name, use
                if self._tail_holds(m.body, m, names):
                    self._add(self.returning, m.name)
        return None


def assert_ir_pubkey_width_gates(program: ANFProgram) -> None:
    """F-0408: refuse an ``--ir`` program whose script leaves out the width
    gate of a PubKey parameter and still copies the parameter somewhere. Run on
    the ANF that was lowered, where the gate was decided. The source path does
    not run it: the frontends read a parameter's value through ``load_param``.
    Shared diagnostic, 7 tiers."""
    private_methods = {
        m.name: m for m in program.methods if not m.is_public and m.name != "constructor"
    }
    for m in program.methods:
        if not m.is_public or m.name == "constructor":
            continue
        for p in m.params:
            if p.type != "PubKey" or _param_needs_width_gate(p.name, p.type, m, private_methods):
                continue
            use = _KeyWalk(private_methods, program.properties).find(m, p.name)
            if use is not None:
                raise ValueError(
                    f"IR validation: method '{m.name}': PubKey parameter '{p.name}' is used by "
                    f"binding '{use[1]}' of method '{use[0]}' "
                    "outside checkSig / checkMultiSig / hash160, and is reached there by name, "
                    "not through load_param of the parameter; "
                    "its width gate (#180/#213) would be left out"
                )

# ---------------------------------------------------------------------------
# Stack IR types
# ---------------------------------------------------------------------------


@dataclass
class PushValue:
    """Typed value for a push operation."""

    kind: str = ""           # "bigint", "bool", "bytes"
    big_int: Optional[int] = None
    bool_val: bool = False
    bytes_val: Optional[bytes] = None


@dataclass
class StackOp:
    """A single stack-machine operation."""

    op: str = ""             # "push", "dup", "swap", "roll", "pick", "drop",
                             # "opcode", "if", "nip", "over", "rot", "tuck",
                             # "placeholder", "raw_bytes"
    value: Optional[PushValue] = None   # for push ops
    depth: int = 0           # for roll/pick (informational)
    code: str = ""           # for opcode ops (e.g. "OP_ADD")
    then: list[StackOp] = field(default_factory=list)      # for if ops
    else_ops: list[StackOp] = field(default_factory=list)   # for if ops
    param_index: int = 0     # for placeholder ops -- index into constructor params
    param_name: str = ""     # for placeholder ops -- name of constructor param
    source_loc: Optional[SourceLocation] = None  # debug source location for source maps

    # raw_bytes -- opaque opcode-byte span emitted verbatim by a raw_script
    # ANF node. Stack effect is declared via in_arity / out_arity; the bytes
    # are never inspected and the peephole optimizer treats this op as a
    # hard barrier.
    raw_bytes: Optional[bytes] = None
    in_arity: int = 0
    out_arity: int = 0

    # verify_code_part_len (R-095) -- pin SIZE(_codePart) against the code
    # part's own DEPLOYED byte length. code_part_len_delta is the deploy-time
    # byte growth of the template's OP_0 placeholders; code_part_len_exact says
    # whether that growth is fully type-determined (value final at compile
    # time) or not (N-051: the emitter records the field as a deploy-time
    # codePartLenSlots entry the SDK patches; the comparison is always
    # OP_NUMEQUAL). Both are resolved by _pin_code_part_length once every method
    # has been lowered; the emitter back-patches the length itself.
    code_part_len_delta: int = 0
    code_part_len_exact: bool = False


@dataclass
class StackMethod:
    """Stack-lowered form of a single contract method."""

    name: str = ""
    ops: list[StackOp] = field(default_factory=list)
    max_stack_depth: int = 0
    # True if the unlocking script is prefixed with _codePart — needed for
    # continuation builders OR terminal methods that read variable-length
    # (ByteString) state (issue #100). Propagated to ABIMethod.usesCodePart.
    uses_code_part: bool = False
    # True if this method's lowering needs the script-level OP_CODESEPARATOR
    # the emitter places at offset 1 of the locking script (R-010).
    # Contract-level: true for every method of a contract in which ANY method
    # authenticates a `_codePart` witness.
    needs_code_separator: bool = False


# ---------------------------------------------------------------------------
# OP_PUSH_TX on-chain signature derivation (BUG-100 fix)
# ---------------------------------------------------------------------------
#
# The insecure legacy checkPreimage accepted a witness signature over the real
# spending transaction and checked it against pubkey G, never reading the pushed
# preimage — so the preimage was decoupled from the tx. This derives the ECDSA
# signature FROM the preimage on-chain (s = (hash256(preimage) + r)*k^-1 mod n,
# fixed nonce, privkey d=1, low-S, minimal DER), so OP_CHECKSIG passes only when
# hash256(preimage) equals the real tx sighash.
#
# The construction compiles to a FIXED byte sequence identical across all seven
# tiers; it is the canonical output of the TypeScript reference
# (packages/runar-compiler/src/passes/oppushtx-codegen.ts). Emitted as a single
# opaque raw_bytes op (peephole barrier). The cross-tier conformance suite
# guards that this constant matches every other tier byte-for-byte.
_CHECK_PREIMAGE_BINDING_HEX = (
    "76aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f"
    "517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e"
    "7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e"
    "7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffff"
    "ffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f"
    "82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f8292"
    "7f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82"
    "927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e"
    "7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e230220"
    "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e"
    "01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c190560"
    "8b9218ad"
)

# The ``@bindingVariant all`` blob (376 bytes; ports #170): s = z + 1 with no
# mod-n and no low-S fixup, so it is only spendable when the spending tx has
# nVersion > 1. Same C=1 key and tail as the default.
_CHECK_PREIMAGE_BINDING_ALL_HEX = (
    "76aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f"
    "517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e"
    "7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e"
    "7c7e7c7e7c7e7c7e7c7e7c7e01007e8b82927f82927f82927f82927f82927f82927f82927f82"
    "927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f"
    "82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e"
    "7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e"
    "7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac"
    "55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e21"
    "038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad"
)

# SIGHASH_ALL | SIGHASH_FORKID — default appended sighash flag byte in the
# binding blob above. The append is encoded ``01<flag>7e`` (OP_DATA_1, flag byte,
# OP_CAT); this pattern occurs exactly once in the canonical blob (issue #123).
_SIGHASH_ALL_FORKID = 0x41
_DEFAULT_SIGHASH_APPEND = "01417e"


def _binding_hex_with_sighash_flag(sighash_flag: int, base_hex: str = _CHECK_PREIMAGE_BINDING_HEX) -> str:
    """Return the canonical preimage-binding blob with its appended sighash flag
    byte swapped for ``sighash_flag`` (issue #123).

    The default blob appends ``push(0x41) OP_CAT`` (``01417e``) exactly once. A
    non-default @sighash mode changes ONLY that byte — byte-exact equivalent to
    the TS reference regenerating the blob with a different flag.
    """
    replacement = f"01{sighash_flag & 0xFF:02x}7e"
    if base_hex.count(_DEFAULT_SIGHASH_APPEND) != 1:
        # Defensive: the anchor must be unique or the substitution is unsafe.
        raise AssertionError(
            "check-preimage binding blob no longer has a unique sighash-flag anchor"
        )
    return base_hex.replace(_DEFAULT_SIGHASH_APPEND, replacement)


# ---------------------------------------------------------------------------
# Builtin function -> opcode mapping
# ---------------------------------------------------------------------------

BUILTIN_OPCODES: dict[str, list[str]] = {
    "sha256":        ["OP_SHA256"],
    "ripemd160":     ["OP_RIPEMD160"],
    "hash160":       ["OP_HASH160"],
    "hash256":       ["OP_HASH256"],
    "checkSig":      ["OP_CHECKSIG"],
    "checkMultiSig": ["OP_CHECKMULTISIG"],
    "len":           ["OP_SIZE"],
    "cat":           ["OP_CAT"],
    "num2bin":       ["OP_NUM2BIN"],
    "bin2num":       ["OP_BIN2NUM"],
    "abs":           ["OP_ABS"],
    "min":           ["OP_MIN"],
    "max":           ["OP_MAX"],
    "within":        ["OP_WITHIN"],
    "split":         ["OP_SPLIT"],
    "left":          ["OP_SPLIT", "OP_DROP"],
    "int2str":       ["OP_NUM2BIN"],
    "bool":          ["OP_0NOTEQUAL"],
    "unpack":        ["OP_BIN2NUM"],
}

# ---------------------------------------------------------------------------
# Binary operator -> opcode mapping
# ---------------------------------------------------------------------------

BINOP_OPCODES: dict[str, list[str]] = {
    "+":   ["OP_ADD"],
    "-":   ["OP_SUB"],
    "*":   ["OP_MUL"],
    "/":   ["OP_DIV"],
    "%":   ["OP_MOD"],
    "===": ["OP_NUMEQUAL"],
    "!==": ["OP_NUMEQUAL", "OP_NOT"],
    "<":   ["OP_LESSTHAN"],
    ">":   ["OP_GREATERTHAN"],
    "<=":  ["OP_LESSTHANOREQUAL"],
    ">=":  ["OP_GREATERTHANOREQUAL"],
    "&&":  ["OP_BOOLAND"],
    "||":  ["OP_BOOLOR"],
    "&":   ["OP_AND"],
    "|":   ["OP_OR"],
    "^":   ["OP_XOR"],
    "<<":  ["OP_LSHIFT"],
    ">>":  ["OP_RSHIFT"],
}

# ---------------------------------------------------------------------------
# Unary operator -> opcode mapping
# ---------------------------------------------------------------------------

UNARYOP_OPCODES: dict[str, list[str]] = {
    "!": ["OP_NOT"],
    "-": ["OP_NEGATE"],
    "~": ["OP_INVERT"],
}


# ---------------------------------------------------------------------------
# Stack map -- tracks named values on the stack
# ---------------------------------------------------------------------------

def _roll_sequence(depth: int, rolls: list[int]) -> list[int]:
    """Replay ``rolls`` (arm indices, in turn) over a stack of ``depth`` slots
    and return the depth each one rolls from."""
    current = list(range(depth))
    depths: list[int] = []
    for index in rolls:
        pos = current.index(index)
        depths.append(len(current) - 1 - pos)
        current.pop(pos)
        current.append(index)
    return depths


class StackMap:
    """Tracks named values on the stack.

    Element is variable name or ``""`` for anonymous values.
    """

    __slots__ = ("slots",)

    def __init__(self, initial: Optional[list[str]] = None) -> None:
        self.slots: list[str] = list(initial) if initial else []

    def depth(self) -> int:
        return len(self.slots)

    def push(self, name: str) -> None:
        self.slots.append(name)

    def pop(self) -> str:
        if not self.slots:
            raise RuntimeError("stack underflow")
        return self.slots.pop()

    def find_depth(self, name: str) -> int:
        """Return distance from top of stack to *name*.  0 = TOS.  -1 if absent."""
        for i in range(len(self.slots) - 1, -1, -1):
            if self.slots[i] == name:
                return len(self.slots) - 1 - i
        return -1

    def has(self, name: str) -> bool:
        return name in self.slots

    def count(self, name: str) -> int:
        """How many slots carry the given name (F-0165)."""
        return self.slots.count(name)

    def remove_at_depth(self, depth_from_top: int) -> str:
        index = len(self.slots) - 1 - depth_from_top
        if index < 0 or index >= len(self.slots):
            raise RuntimeError(f"invalid stack depth: {depth_from_top}")
        removed = self.slots[index]
        del self.slots[index]
        return removed

    def peek_at_depth(self, depth_from_top: int) -> str:
        index = len(self.slots) - 1 - depth_from_top
        if index < 0 or index >= len(self.slots):
            raise RuntimeError(f"invalid stack depth: {depth_from_top}")
        return self.slots[index]

    def clone(self) -> StackMap:
        sm = StackMap()
        sm.slots = list(self.slots)
        return sm

    def swap(self) -> None:
        n = len(self.slots)
        if n < 2:
            raise RuntimeError("stack underflow on swap")
        self.slots[n - 1], self.slots[n - 2] = self.slots[n - 2], self.slots[n - 1]

    def dup(self) -> None:
        if not self.slots:
            raise RuntimeError("stack underflow on dup")
        self.slots.append(self.slots[-1])

    def rename_at_depth(self, depth_from_top: int, new_name: Optional[str]) -> None:
        """Rename a slot at a given depth from top."""
        idx = len(self.slots) - 1 - depth_from_top
        if idx < 0 or idx >= len(self.slots):
            raise RuntimeError(f"invalid stack depth for rename: {depth_from_top}")
        self.slots[idx] = new_name if new_name is not None else ""

    def named_slots(self) -> set[str]:
        """Return the set of all non-empty slot names."""
        return {s for s in self.slots if s}

    def name_counts(self) -> dict[str, int]:
        """How many slots carry each name.

        The model resolves a name to its SHALLOWEST slot, so a name held more
        than once has one live slot and the rest are dead residue -- but they
        are all still "the name" to a set-membership test, which is what
        NEW-018 turned on. See ``_lower_if``.
        """
        counts: dict[str, int] = {}
        for s in self.slots:
            if s:
                counts[s] = counts.get(s, 0) + 1
        return counts

    def drop_depths_for(self, names: list[str]) -> list[int]:
        """The depths to drop for a MULTISET of names, deepest-first.

        Takes the SHALLOWEST occurrences of a name listed more than once -- the
        shallowest slot is the live one, and it is the one the sibling arm
        consumed. Returned deepest-first so removing a deeper slot does not
        shift a shallower one. For a name listed once this is exactly
        ``find_depth``, which also resolves to the shallowest slot.
        """
        need: dict[str, int] = {}
        for n in names:
            need[n] = need.get(n, 0) + 1
        depths: list[int] = []
        for d in range(self.depth()):
            name = self.peek_at_depth(d)
            if not name:
                continue
            if need.get(name, 0) > 0:
                depths.append(d)
                need[name] -= 1
        return sorted(depths, reverse=True)

    def debug_slots(self) -> str:
        """Debug string of the slot names (bottom -> top) for error messages."""
        return ", ".join(self.slots)


# ---------------------------------------------------------------------------
# Use analysis -- determine last-use sites for each variable
# ---------------------------------------------------------------------------

def inlined_helper_names(method: ANFMethod) -> list[str]:
    """X-0004 / X-0005: every name an inlined private method can put a slot
    under: its parameters, the bindings of its body (temporaries included,
    through if arms and loop bodies) and its loops' iteration variables. Names
    of the methods IT calls are not included: each of those calls is inlined,
    and hidden from, on its own. Mirrors ``inlinedHelperNames`` in
    05-stack-lower.ts.
    """
    names: dict[str, None] = {}
    for p in method.params:
        names[p.name] = None
    work: list[list] = [method.body or []]
    while work:
        for b in work.pop():
            names[b.name] = None
            v = b.value
            if v.kind == "if":
                work.append(v.then or [])
                work.append(v.else_ or [])
            elif v.kind == "loop":
                names[v.iter_var] = None
                work.append(v.body or [])
    return list(names)


def helper_outer_reads(
    method: ANFMethod,
    private_methods: dict[str, ANFMethod],
    property_names: set[str],
    memo: dict[str, frozenset[str]],
) -> frozenset[str]:
    """The caller-scope stack slots a private method reads: every
    ``load_param`` name that is not one of its own parameters and every
    ``load_prop`` name that is not a contract property (``this.txPreimage``
    and ``currentBlockHeight()`` in a helper lower to ``load_prop
    txPreimage``, the CALLER's preimage slot), including what the helpers it
    calls read, minus its own parameters (bound by the call). Searched
    through if arms and loop bodies. Private methods are inlined, so these are
    reads of the caller's slots at the call site; ``collect_refs`` of a
    ``method_call`` is its arguments only, so without
    ``_extend_last_uses_for_helpers`` the caller consumed its preimage before
    the helper read it. N-264: an explicit work list over both the nesting
    and the call graph; a call cycle (``--ir`` only) contributes nothing.
    Mirrors ``helperOuterReads`` in 05-stack-lower.ts.
    """

    def direct(m: ANFMethod) -> tuple[set[str], list[ANFMethod]]:
        reads: set[str] = set()
        callees: list[ANFMethod] = []
        # F-0165: ``iters`` holds the iteration variables of the loops
        # enclosing a block of THIS method. A loop reads its iterator through
        # ``load_param <iter_var>``, and that read resolves to the iterator's
        # own slot, never to a caller slot of the same name; counting it made
        # the caller protect its same-named slot across the call, so a helper
        # local of that name was left above it and answered the caller's later
        # read.
        work: list[tuple[list, frozenset[str]]] = [(m.body or [], frozenset())]
        while work:
            bs, iters = work.pop()
            for b in bs:
                v = b.value
                if v.kind == "load_param":
                    if v.name not in iters:
                        reads.add(v.name)
                elif v.kind == "load_prop" and v.name not in property_names:
                    reads.add(v.name)
                elif v.kind == "if":
                    work.append((v.then or [], iters))
                    work.append((v.else_ or [], iters))
                elif v.kind == "loop":
                    work.append((v.body or [], iters | {v.iter_var}))
                elif v.kind == "method_call":
                    callee = private_methods.get(v.method)
                    if callee is not None:
                        callees.append(callee)
        return reads, callees

    on_path: set[str] = set()
    stack: list[list] = [[method, None]]
    while stack:
        top = stack[-1]
        m = top[0]
        if m.name in memo:
            stack.pop()
            continue
        if top[1] is None:
            top[1] = direct(m)
            on_path.add(m.name)
            for c in top[1][1]:
                if c.name not in memo and c.name not in on_path:
                    stack.append([c, None])
            continue
        stack.pop()
        reads = set(top[1][0])
        for c in top[1][1]:
            reads.update(memo.get(c.name, frozenset()))
        for p in m.params or []:
            reads.discard(p.name)
        memo[m.name] = frozenset(reads)
        on_path.discard(m.name)
    return memo.get(method.name, frozenset())


def compute_last_uses(
    bindings: list[ANFBinding],
    inherited_arrays: dict[str, list[str]] | None = None,
) -> dict[str, int]:
    last_use: dict[str, int] = {}
    # Pre-scan: map each array_literal binding to its element refs. Used to
    # propagate last-use across the array indirection (the array binding is
    # pure metadata in _lower_array_literal -- its elements must remain live
    # until the array's consumer, not until the array_literal binding itself).
    #
    # F-081: an if-arm or loop body can consume an array declared in an
    # ENCLOSING scope. Its bindings do not contain that array_literal, so the
    # enclosing scope's array metadata is seeded first; without it an element
    # reached only through the outer array had no last-use here and was
    # consumed at its first read.
    array_elems: dict[str, list[str]] = dict(inherited_arrays or {})
    # Followed in binding order: a name bound to a second array keeps the first
    # one's elements alive for the reads before that.
    for i, binding in enumerate(bindings):
        # array_literal is metadata-only -- do NOT advance its elements'
        # last-use to here; defer to the array's consumer.
        if binding.value.kind == "array_literal":
            array_elems[binding.name] = list(binding.value.elements)
            continue
        # F-081: ``const sigs = [a, b]`` lowers to ``t = array_literal`` plus the
        # alias ``sigs = @ref:t``, and checkMultiSig reads the ALIAS. Without
        # following it the elements got no last-use at all and were consumed at
        # the first checkMultiSig, so a second read failed.
        target = _ref_target(binding.value)
        if target in array_elems:
            array_elems[binding.name] = list(array_elems[target])
        refs = collect_refs(binding.value)
        for ref in refs:
            last_use[ref] = i
            if ref in array_elems:
                for e in array_elems[ref]:
                    last_use[e] = i
    return last_use


def _ref_target(value: ANFValue) -> str | None:
    """The name an ``@ref:<name>`` load_const reads."""
    if value.kind == "load_const" and value.const_string is not None and value.const_string.startswith("@ref:"):
        return value.const_string[5:]
    return None


def collect_deep_binding_names(bindings: list[ANFBinding]) -> set[str]:
    """Collect every binding name defined anywhere in a binding sequence,
    recursing into nested if-branches and loop bodies. Used by _lower_loop to
    distinguish loop-internal (re)definitions from true outer-scope refs.
    """
    names: set[str] = set()

    def walk(bs: list[ANFBinding]) -> None:
        for b in bs:
            names.add(b.name)
            if b.value.kind == "if":
                walk(b.value.then)
                walk(b.value.else_)
            elif b.value.kind == "loop":
                walk(b.value.body)

    walk(bindings)
    return names


def collect_loop_carried_rebinds(body: list[ANFBinding]) -> set[str]:
    """Locals a loop body REBINDS and then READS AGAIN in the same iteration.

    ``compute_last_uses`` maps a name to the MAXIMUM index that references it,
    so for a body like::

        t3   = acc + step     (index 1 -- reads the value carried in)
        acc  = @ref:t3        (index 2 -- rebinds: renames t3's slot to `acc`)
        t4   = wacc + acc     (index 3 -- reads the value just rebound)

    ``acc`` gets last-use 3. Index 1 is therefore NOT a last use and copies
    (PICK) instead of consuming, leaving the incoming slot on the stack under
    the same name as the rebound one; index 3 then IS the last use, and
    ``find_depth`` resolves to the topmost match -- so it consumes the UPDATED
    value and leaves the dead incoming one. The next iteration reads that dead
    slot, and every iteration recomputes from the pre-loop value:
    ``for (let i = 0n; i < N; i++) { acc = acc + step; wacc = wacc + acc; }``
    produced ``wacc = step*N`` where the source says ``step*N*(N+1)/2`` --
    silently in a stateless contract, and as a permanently unspendable UTXO in
    a stateful one (the covenant commits to a continuation the SDK never
    builds). ``outer_refs`` does not cover it: ``acc`` is excluded there
    precisely because the body binds it.

    The value these names hold at the end of an iteration is live at the start
    of the next one, so ``_lower_loop`` protects them from consumption exactly
    like an outer ref. The incoming slot each rebinding shadows is left behind
    and drained with the rest of the frame at method exit -- a name always
    resolves to its newest slot, so the reads stay correct.

    Both halves of the predicate are load-bearing:

    - read BEFORE the first rebinding: the name is carried IN from the
      enclosing scope, rather than being a body-private temp that merely
      happens to be read after it is bound;
    - read AFTER the last rebinding: without it the rebound value is dead at
      the end of the iteration and consuming it is correct. This is what keeps
      every shipped accumulator (``sum = sum + i``, ``off = off + len``)
      byte-for-byte unchanged.

    NESTED loops: the scan runs over ``flatten_nested_loop_bodies(body)``, not
    over ``body`` itself. A name rebound only inside an INNER loop is bound at
    no top-level index of the outer body, so the raw scan classified it as
    neither an outer ref (``collect_deep_binding_names`` excludes it -- the
    body does bind it, deeply) nor a carried rebind, and the outer loop never
    marked it live. The inner loop's final iteration then consumed it, because
    ``used_after_loop`` asks the enclosing scope and the enclosing scope had
    not been told either, so every outer iteration restarted from the slot the
    previous one left behind:
    ``for (i<2) { for (j<2) { acc = acc + step; wacc = wacc + acc; } }`` with
    step = 3 produced ``wacc = 24`` where the source says 30. Splicing the
    inner body in at the loop's position preserves the read/rebind/read
    ordering the inner level already sees, so the outer level draws the same
    conclusion.
    """
    flat = flatten_nested_loop_bodies(body)

    first_bind: dict[str, int] = {}
    last_bind: dict[str, int] = {}
    for i, b in enumerate(flat):
        if b.name not in first_bind:
            first_bind[b.name] = i
        last_bind[b.name] = i

    read_before_bind: set[str] = set()
    read_after_bind: set[str] = set()
    for i, b in enumerate(flat):
        for ref in collect_refs(b.value):
            first = first_bind.get(ref)
            if first is not None and i < first:
                read_before_bind.add(ref)
            last = last_bind.get(ref)
            if last is not None and i > last:
                read_after_bind.add(ref)

    return read_before_bind & read_after_bind


def flatten_nested_loop_bodies(body: list[ANFBinding]) -> list[ANFBinding]:
    """The binding sequence with every nested ``loop`` binding -- and every
    ``if`` binding -- replaced, in place, by its own (recursively flattened)
    body.

    Only ``collect_loop_carried_rebinds`` uses this, and only to order reads
    against rebindings. Neither replaced binding contributes a stack slot that
    predicate reasons about, so dropping it loses nothing; splicing the sub-body
    in at its position is what lets an enclosing loop see a rebinding one level
    down.

    ``if`` arms ARE spliced, in ``then ++ else`` order, even though they are
    alternatives rather than a sequence. The predicate asks only "is this name
    read, then rebound, then read again", and treating the arms as a sequence
    can only ADD names to the carried set, never remove one -- conservative in
    the safe direction. Without it a local rebound ONLY inside an ``if`` arm was
    bound at no index the predicate could see: neither an outer ref
    (``collect_deep_binding_names`` excludes it, since the body does bind it,
    deeply) nor a carried rebind. The loop consumed it and the next iteration
    had nothing to read, so ``for (i<2) { if (i<5) { acc = acc + step; }
    wacc = wacc + acc; }`` was REJECTED outright with
    ``Value 'acc' not found on stack`` -- the loud face of the same gap the
    merged-local protection in ``_lower_if`` fixes silently at K>=2.

    The ``if`` binding itself is NOT re-appended after its arms. Appending it
    would count the arms' reads a second time at an index past every arm
    rebinding, making a local that BOTH arms rebind look "read after its last
    rebinding" -- which protected a K=1 alias that must stay consumable.

    A body with no nested loop and no ``if`` is returned entry-for-entry
    unchanged, which is what makes this byte-neutral for every flat loop.
    """
    if not any(b.value.kind in ("loop", "if") for b in body):
        return body
    flat: list[ANFBinding] = []
    for b in body:
        if b.value.kind == "loop":
            flat.extend(flatten_nested_loop_bodies(b.value.body))
        elif b.value.kind == "if":
            flat.extend(flatten_nested_loop_bodies(b.value.then))
            flat.extend(flatten_nested_loop_bodies(b.value.else_))
        else:
            flat.append(b)
    return flat


class _NameFlow:
    """F-0032: which names a binding sequence reads and rebinds, path by path.

    The two arms of an ``if`` are alternatives: a rebinding in one arm only is
    not on every path, and a read in one arm does not see the other arm's
    rebinding. A loop body counts as run once, which gives the same three sets
    as running it any larger number of times; a loop with a zero count binds
    nothing (its reads are still counted, as ``collect_refs`` counts them).

    - ``read_first``: read on some path before that path rebinds the name;
    - ``always_bound``: rebound on every path;
    - ``read_last``: read on some path and not rebound after that read.
    """

    __slots__ = ("read_first", "always_bound", "read_last")

    def __init__(self, read_first: set[str], always_bound: set[str], read_last: set[str]) -> None:
        self.read_first = read_first
        self.always_bound = always_bound
        self.read_last = read_last

    def then(self, following: "_NameFlow") -> None:
        """Append the flow of the code that runs next."""
        self.read_first |= following.read_first - self.always_bound
        self.always_bound |= following.always_bound
        self.read_last -= following.always_bound
        self.read_last |= following.read_last


def _name_flow(bindings: list[ANFBinding]) -> _NameFlow:
    flow = _NameFlow(set(), set(), set())
    for b in bindings:
        value = b.value
        if value.kind == "if":
            flow.then(_NameFlow({value.cond}, set(), {value.cond}))
            t = _name_flow(value.then)
            e = _name_flow(value.else_)
            flow.then(_NameFlow(
                t.read_first | e.read_first,
                t.always_bound & e.always_bound,
                t.read_last | e.read_last,
            ))
        elif value.kind == "loop":
            f = _name_flow(value.body)
            if not value.count:
                f.always_bound = set()
            flow.then(f)
        else:
            refs = set(collect_refs(value))
            flow.then(_NameFlow(refs, set(), set(refs)))
        flow.then(_NameFlow(set(), {b.name}, set()))
    return flow


def _last_rebinds(names: set[str], bindings: list[ANFBinding]) -> dict[str, int]:
    """F-0032: for each of ``names``, the index of the last of ``bindings`` that
    rebinds it on every path, or -1."""
    last = dict.fromkeys(names, -1)
    if names:
        for i, b in enumerate(bindings):
            for n in _name_flow([b]).always_bound & names:
                last[n] = i
    return last


def _last_reads_reaching_end(body: list[ANFBinding]) -> set[str]:
    """F-0032: the names whose LAST read in a loop body can consume the value the
    lap ends with: the read is not followed by a rebinding on some path.

    The last-use map knows nothing past the end of the body, so that read ROLLs
    the slot away. When the next lap or the code after the loop still reads the
    name, it finds the slot of an EARLIER value under the same name:
    ``for (i<2) { acc = step + i; w = w + acc; } assert(acc === e)`` checked
    ``e`` against the value ``acc`` had before the loop, byte-identically in all
    seven tiers. ``_lower_loop_task`` keeps such a slot when the value is live at
    the end of the lap.

    ``x + x`` is left out: a name read by both operands is copied for each of
    them, so its slot survives anyway.
    """
    reaching: set[str] = set()
    decided: set[str] = set()
    for b in reversed(body):
        f = _name_flow([b])
        copied = b.value.kind == "bin_op" and b.value.left == b.value.right
        if not copied:
            reaching |= f.read_last - decided
        decided |= f.always_bound
        decided.update(collect_refs(b.value))
    return reaching


def collect_refs(value: ANFValue) -> list[str]:
    refs: list[str] = []
    kind = value.kind

    if kind == "load_param":
        refs.append(value.name)
    elif kind in ("load_prop", "get_state_script"):
        pass  # no refs
    elif kind == "load_const":
        if value.const_string is not None and len(value.const_string) > 5 and value.const_string[:5] == "@ref:":
            refs.append(value.const_string[5:])
    elif kind == "bin_op":
        refs.append(value.left)
        refs.append(value.right)
    elif kind == "unary_op":
        refs.append(value.operand)
    elif kind == "call":
        refs.extend(value.args)
    elif kind == "method_call":
        refs.append(value.object)
        refs.extend(value.args)
    elif kind == "if":
        refs.append(value.cond)
        for b in value.then:
            refs.extend(collect_refs(b.value))
        for b in value.else_:
            refs.extend(collect_refs(b.value))
    elif kind == "loop":
        for b in value.body:
            refs.extend(collect_refs(b.value))
    elif kind == "assert":
        refs.append(value.value_ref)
    elif kind == "update_prop":
        refs.append(value.value_ref)
    elif kind == "check_preimage":
        refs.append(value.preimage)
    elif kind == "deserialize_state":
        refs.append(value.preimage)
    elif kind == "add_output":
        refs.append(value.satoshis)
        refs.extend(value.state_values)
        if value.preimage:
            refs.append(value.preimage)
    elif kind == "add_raw_output":
        refs.append(value.satoshis)
        refs.append(value.script_bytes)
    elif kind == "add_data_output":
        refs.append(value.satoshis)
        refs.append(value.script_bytes)
    elif kind == "array_literal":
        refs.extend(value.elements)
    elif kind == "raw_script":
        # Opaque byte span -- no SSA operand refs. Stack effect is declared
        # via in_arity / out_arity.
        pass
    else:
        # Exhaustiveness guard. A silent empty-refs fall-through would let
        # computeLastUses miss a live operand and corrupt the stack plan.
        from runar_compiler.ir.unknown_anf_kind_error import UnknownANFKindError
        raise UnknownANFKindError(kind, "stack.collect_refs")

    return refs


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def big_int_push(n: int) -> PushValue:
    return PushValue(kind="bigint", big_int=n)


_STRICT_HEX = re.compile(r"(?:[0-9a-fA-F]{2})*")


def _hex_to_bytes(h: str) -> bytes:
    # F-0528: bytes.fromhex skips ASCII whitespace, so an --ir byte literal
    # "ca fe" used to compile as cafe while every other tier refused it. Only
    # an even number of ASCII hex digits is a byte string.
    if not _STRICT_HEX.fullmatch(h):
        raise ValueError(f"invalid hex string: {h!r}")
    return bytes.fromhex(h)


# ---------------------------------------------------------------------------
# Lowering context
# ---------------------------------------------------------------------------

# N-264: a suspended step of the lowering. ``lower_bindings``,
# ``_lower_binding``, ``_lower_if``, ``_lower_loop``, ``_lower_method_call``
# and ``_inline_method_call`` are generators (``*_task``), and each place one
# used to CALL another (an if's two arms, a loop body, an inlined private
# method's body) now YIELDS the child generator instead. ``_run_lower_tasks``
# keeps the suspended parents on an explicit heap stack, so lowering depth no
# longer consumes the interpreter stack.
#
# Why: private methods are inlined at every call site, so F-213's per-method
# nesting bound (128) and N-180's call-depth bound (128) compose
# multiplicatively -- a chain of D helpers that each call the next under K
# nested ifs is D*K nested ifs here, and the recursive lowering hit
# "maximum recursion depth exceeded" at D=32 x 120 (user decision R106: lower
# iteratively). A generator resumes exactly where it yielded, so every
# statement runs in the same order with the same state as the recursive
# version did -- the emitted ops are unchanged. Never ``yield from`` a child:
# that resumes the delegation chain recursively.
_LowerTask = Generator["_LowerTask", None, None]


def _run_lower_tasks(root: _LowerTask) -> None:
    """Run ``root`` and every task it yields, depth-first, on an explicit stack."""
    stack: list[_LowerTask] = [root]
    error: BaseException | None = None
    while stack:
        top = stack[-1]
        try:
            if error is not None:
                e, error = error, None
                child = top.throw(e)
            else:
                child = next(top)
        except StopIteration:
            stack.pop()
            continue
        except BaseException as e:  # noqa: BLE001 -- re-raised at the parent's yield
            # ``top`` raised (or did not catch what a child raised): it is
            # finished, and its parent sees the exception at its ``yield``.
            stack.pop()
            if not stack:
                raise
            error = e
            continue
        stack.append(child)


def _binds_nested(value: ANFValue, name: str) -> bool:
    """Whether an if arm or loop body inside ``value``, at any depth, binds
    ``name``, or a loop iterates it."""
    if value.kind == "loop" and value.iter_var == name:
        return True
    return any(
        b.name == name or _binds_nested(b.value, name)
        for body in (value.then, value.else_, value.body)
        for b in body or []
    )


class _LoweringContext:
    """Mutable state for the stack-lowering pass."""

    def __init__(self, params: Optional[list[str]], properties: list[ANFProperty]) -> None:
        self.sm: StackMap = StackMap(params if params else [])
        self.ops: list[StackOp] = []
        self.max_depth: int = 0
        self.properties: list[ANFProperty] = properties
        self.private_methods: dict[str, ANFMethod] = {}
        # R-010: True when the emitter supplies the script-level
        # OP_CODESEPARATOR, so _lower_check_preimage must not emit its own.
        self.script_level_code_separator: bool = False
        self.local_bindings: dict[str, bool] = {}
        self.outer_protected_refs: Optional[set[str]] = None
        # Memo for helper_outer_reads, per private method name.
        self._helper_reads_memo: dict[str, frozenset[str]] = {}
        # F-0048: for each getStateScript() in the method body or an if arm of
        # it (keyed by id() of the ANF value), the mutable properties it may
        # CONSUME -- those no later binding reads. Shared by every arm context.
        # A call not in the map (loop body, inlined helper) copies every slot.
        self._gss_consumable: dict[int, frozenset[str]] = {}
        self.inside_branch: bool = False
        # F-0130: also set on the arms of an ``if`` without results that is nested
        # in such an arm (its own, empty, results apply).
        # F-0130: set on the arm of an ``if`` that declares results, as
        # ``(parent name counts, declared results)``. None everywhere else, and
        # while an inlined helper's body is lowered. See
        # ``_drop_rebind_predecessors``.
        self.declared_arm: Optional[tuple[dict[str, int], list[str]]] = None
        # F-0130: True while an inlined helper's body is lowered, and in every
        # arm context created under it. An ``if`` there never sets
        # ``declared_arm``: the helper's bindings are numbered from ``t0``
        # again, so a name its loop body binds can also name a slot of the
        # CALLER that is live across the call.
        self.in_inlined_helper: bool = False
        # True when the public method being lowered reaches an ``asm()`` span
        # that pops slots (raw_script with in_arity above 0), in every arm
        # context too. Such a span finds its operands by position, so an inlined
        # helper may leave only its result. See _drop_helper_leftovers.
        self.slots_read_by_position: bool = False
        # Names of slots that hold an output of an ``asm()`` span, in the method
        # being lowered. A call or an ``if`` whose result is such a slot adds
        # its own name, so the output is still known after it was renamed.
        self.span_outputs: set[str] = set()
        # Names of the slots that ``asm()`` spans popped in this context,
        # without the own slots of inlined helpers. _lower_if_task keeps those
        # the arm inherited.
        self.span_pops: list[str] = []
        # While helpers are inlined in this context: the name a slot had in the
        # body the context lowers, or None for a slot that one of the helpers
        # owns. A name that is not in the map stands for itself.
        self.slot_origins: dict[str, Optional[str]] = {}
        # How many outputs of ``asm()`` spans helpers left; numbers the next one.
        self.helper_outputs: int = 0
        # F-0032: enclosing-loop locals whose value at the end of the sequence
        # being lowered is read again, by the next lap or after the loop. The
        # last-use map does not say so for a name the sequence does not read
        # last, so ``_lower_if_task`` checks this map before it lets a stale copy
        # of such a name win. Emits nothing.
        self.live_at_end: dict[str, int] = {}
        # In an ``if`` arm: how often the parent held each name when the arm began.
        self.parent_counts: dict[str, int] = {}
        self.current_source_loc: Optional[SourceLocation] = None
        # The binding list being lowered; _lower_binding_task's index points into it.
        self.current_body: list[ANFBinding] = []
        # Element counts for array_literal bindings (used by checkMultiSig).
        self.array_lengths: dict[str, int] = {}
        # Element refs for array_literal bindings (used by checkMultiSig).
        self.array_elements: dict[str, list[str]] = {}

        # Issue #130 (stack layer): a method param whose name collides with a
        # MUTABLE property gets a duplicate stackMap slot once
        # ``deserialize_state`` pushes that property under the same name. Name
        # lookups resolve to the shallowest match (the deserialized property),
        # so ``load_param`` would read the stale on-chain state instead of the
        # witness value. Rename the colliding param's slot to a reserved,
        # collision-proof name up front and remember the mapping so
        # ``_lower_load_param`` targets the real param slot. Only mutable
        # properties are deserialized onto the stack, so readonly shadows
        # (handled purely by ANF resolution) never enter this map, and
        # non-colliding contracts get an empty map -- byte-identical output.
        self.renamed_params: dict[str, str] = {}
        mutable_prop_names = {p.name for p in properties if not p.readonly}
        for name in (params or []):
            if name in mutable_prop_names:
                renamed = f"__param_{name}"
                self.sm.rename_at_depth(self.sm.find_depth(name), renamed)
                self.renamed_params[name] = renamed

        self._track_depth()

    def _track_depth(self) -> None:
        if self.sm.depth() > self.max_depth:
            self.max_depth = self.sm.depth()

    def emit_op(self, op: StackOp) -> None:
        if self.current_source_loc and op.source_loc is None:
            op.source_loc = self.current_source_loc
        self.ops.append(op)
        self._track_depth()

    def emit_varint_encoding(self) -> None:
        """Emit Bitcoin varint encoding of the length on top of the stack.

        Expects stack: [..., script, len]
        Leaves stack:  [..., script, varint_bytes]

        Bitcoin varint format:
          len < 0xfd:        1 byte (len itself)
          len <= 0xffff:     0xfd + 2 bytes LE                (3 bytes)
          len <= 0xffffffff: 0xfe + 4 bytes LE                (5 bytes)
          otherwise:         0xff + 8 bytes LE                (9 bytes — never
                                                               used in practice
                                                               for BSV scripts)

        We must support all four shapes; emitting a 3-byte varint for a script
        whose length exceeds 0xffff produces a truncated value that no longer
        matches what the BSV node uses for hashOutputs, breaking the
        state-continuation hash equality assertion downstream. (This is the
        second of the two bugs fixed alongside the variable-length state
        varint stripping — see `integration/go/contracts/RollupBug.runar.go`.)

        OP_NUM2BIN uses sign-magnitude encoding where high-bit values need an
        extra sign byte; we generate one extra byte and then SPLIT off the
        unsigned low bytes to get the correct unsigned varint payload.
        """
        # Stack: [..., script, len]

        # emit_num_to_low_bytes: [..., len] -> [..., low_n_bytes]. Uses
        # NUM2BIN(n+1) then SPLIT(n) DROP to drop the sign byte.
        def emit_num_to_low_bytes(n_bytes: int) -> None:
            self.emit_op(StackOp(op="push", value=big_int_push(n_bytes + 1)))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_NUM2BIN"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
            self.emit_op(StackOp(op="push", value=big_int_push(n_bytes)))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
            self.sm.push("")
            self.emit_op(StackOp(op="drop"))
            self.sm.pop()

        # emit_prefix: [..., script, low_bytes] -> [..., script, prefix||low_bytes].
        def emit_prefix(prefix_byte: int) -> None:
            self.emit_op(StackOp(op="push", value=PushValue(kind="bytes", bytes_val=bytes([prefix_byte]))))
            self.sm.push("")
            self.emit_op(StackOp(op="swap"))
            self.sm.swap()
            self.sm.pop()
            self.sm.pop()
            self.emit_op(StackOp(op="opcode", code="OP_CAT"))
            self.sm.push("")

        # IF len < 253: 1-byte varint.
        self.emit_op(StackOp(op="dup"))
        self.sm.dup()
        self.emit_op(StackOp(op="push", value=big_int_push(253)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_LESSTHAN"))
        self.sm.pop()
        self.sm.pop()
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_IF"))
        self.sm.pop()
        sm_at_1_byte = self.sm.clone()
        emit_num_to_low_bytes(1)
        self.emit_op(StackOp(op="opcode", code="OP_ELSE"))
        self.sm = sm_at_1_byte.clone()

        # ELSE-IF len <= 0xffff: 0xfd + 2-byte LE.
        self.emit_op(StackOp(op="dup"))
        self.sm.dup()
        self.emit_op(StackOp(op="push", value=big_int_push(0x10000)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_LESSTHAN"))
        self.sm.pop()
        self.sm.pop()
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_IF"))
        self.sm.pop()
        sm_at_3_byte = self.sm.clone()
        emit_num_to_low_bytes(2)
        emit_prefix(0xFD)
        self.emit_op(StackOp(op="opcode", code="OP_ELSE"))
        self.sm = sm_at_3_byte.clone()

        # ELSE-IF len <= 0xffffffff: 0xfe + 4-byte LE.
        self.emit_op(StackOp(op="dup"))
        self.sm.dup()
        self.emit_op(StackOp(op="push", value=big_int_push(0x100000000)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_LESSTHAN"))
        self.sm.pop()
        self.sm.pop()
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_IF"))
        self.sm.pop()
        sm_at_5_byte = self.sm.clone()
        emit_num_to_low_bytes(4)
        emit_prefix(0xFE)
        self.emit_op(StackOp(op="opcode", code="OP_ELSE"))
        self.sm = sm_at_5_byte.clone()

        # ELSE: 0xff + 8-byte LE. (>= 4 GiB script — practically unreachable
        # on BSV but kept for spec completeness so we never silently truncate.)
        emit_num_to_low_bytes(8)
        emit_prefix(0xFF)

        self.emit_op(StackOp(op="opcode", code="OP_ENDIF"))
        self.emit_op(StackOp(op="opcode", code="OP_ENDIF"))
        self.emit_op(StackOp(op="opcode", code="OP_ENDIF"))
        # --- Stack: [..., script, varint] ---

    def emit_push_data_encode(self) -> None:
        """Emit push-data encoding for a ByteString value on top of the stack.

        Expects stack: [..., bs_value]
        Leaves stack:  [..., pushdata_encoded_value]
        """
        self.emit_op(StackOp(op="opcode", code="OP_SIZE"))
        self.sm.push("")
        self.emit_op(StackOp(op="dup"))
        self.sm.push("")
        self.emit_op(StackOp(op="push", value=big_int_push(76)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_LESSTHAN"))
        self.sm.pop(); self.sm.pop()
        self.sm.push("")

        self.emit_op(StackOp(op="opcode", code="OP_IF"))
        self.sm.pop()
        sm_after_outer_if = self.sm.clone()

        # THEN: len <= 75
        self.emit_op(StackOp(op="push", value=big_int_push(2)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_NUM2BIN"))
        self.sm.pop(); self.sm.pop()
        self.sm.push("")
        self.emit_op(StackOp(op="push", value=big_int_push(1)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
        self.sm.pop(); self.sm.pop()
        self.sm.push(""); self.sm.push("")
        self.emit_op(StackOp(op="drop")); self.sm.pop()
        self.emit_op(StackOp(op="swap")); self.sm.swap()
        self.sm.pop(); self.sm.pop()
        self.emit_op(StackOp(op="opcode", code="OP_CAT"))
        self.sm.push("")
        sm_end_target = self.sm.clone()

        self.emit_op(StackOp(op="opcode", code="OP_ELSE"))
        self.sm = sm_after_outer_if.clone()

        self.emit_op(StackOp(op="dup"))
        self.sm.push("")
        self.emit_op(StackOp(op="push", value=big_int_push(256)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_LESSTHAN"))
        self.sm.pop(); self.sm.pop()
        self.sm.push("")

        self.emit_op(StackOp(op="opcode", code="OP_IF"))
        self.sm.pop()
        sm_after_inner_if = self.sm.clone()

        # THEN: 76-255 -> 0x4c + 1-byte
        self.emit_op(StackOp(op="push", value=big_int_push(2)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_NUM2BIN"))
        self.sm.pop(); self.sm.pop()
        self.sm.push("")
        self.emit_op(StackOp(op="push", value=big_int_push(1)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
        self.sm.pop(); self.sm.pop()
        self.sm.push(""); self.sm.push("")
        self.emit_op(StackOp(op="drop")); self.sm.pop()
        self.emit_op(StackOp(op="push", value=PushValue(kind="bytes", bytes_val=bytes([0x4C]))))
        self.sm.push("")
        self.emit_op(StackOp(op="swap")); self.sm.swap()
        self.sm.pop(); self.sm.pop()
        self.emit_op(StackOp(op="opcode", code="OP_CAT"))
        self.sm.push("")
        self.emit_op(StackOp(op="swap")); self.sm.swap()
        self.sm.pop(); self.sm.pop()
        self.emit_op(StackOp(op="opcode", code="OP_CAT"))
        self.sm.push("")

        self.emit_op(StackOp(op="opcode", code="OP_ELSE"))
        self.sm = sm_after_inner_if

        # ELSE: >= 256
        self.emit_op(StackOp(op="dup"))
        self.sm.push("")
        self.emit_op(StackOp(op="push", value=big_int_push(65536)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_LESSTHAN"))
        self.sm.pop(); self.sm.pop()
        self.sm.push("")

        self.emit_op(StackOp(op="opcode", code="OP_IF"))
        self.sm.pop()
        sm_after_pd4_if = self.sm.clone()

        # THEN: 256-65535 -> 0x4d + 2-byte LE
        self.emit_op(StackOp(op="push", value=big_int_push(4)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_NUM2BIN"))
        self.sm.pop(); self.sm.pop()
        self.sm.push("")
        self.emit_op(StackOp(op="push", value=big_int_push(2)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
        self.sm.pop(); self.sm.pop()
        self.sm.push(""); self.sm.push("")
        self.emit_op(StackOp(op="drop")); self.sm.pop()
        self.emit_op(StackOp(op="push", value=PushValue(kind="bytes", bytes_val=bytes([0x4D]))))
        self.sm.push("")
        self.emit_op(StackOp(op="swap")); self.sm.swap()
        self.sm.pop(); self.sm.pop()
        self.emit_op(StackOp(op="opcode", code="OP_CAT"))
        self.sm.push("")
        self.emit_op(StackOp(op="swap")); self.sm.swap()
        self.sm.pop(); self.sm.pop()
        self.emit_op(StackOp(op="opcode", code="OP_CAT"))
        self.sm.push("")

        self.emit_op(StackOp(op="opcode", code="OP_ELSE"))
        self.sm = sm_after_pd4_if

        # ELSE: >= 65536 -> 0x4e + 4-byte LE (N-044 / F-194: this arm was
        # missing, so the length was silently truncated mod 65536).
        # NUM2BIN 5 + SPLIT 4 gives the unsigned 4-byte LE length.
        self.emit_op(StackOp(op="push", value=big_int_push(5)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_NUM2BIN"))
        self.sm.pop(); self.sm.pop()
        self.sm.push("")
        self.emit_op(StackOp(op="push", value=big_int_push(4)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
        self.sm.pop(); self.sm.pop()
        self.sm.push(""); self.sm.push("")
        self.emit_op(StackOp(op="drop")); self.sm.pop()
        self.emit_op(StackOp(op="push", value=PushValue(kind="bytes", bytes_val=bytes([0x4E]))))
        self.sm.push("")
        self.emit_op(StackOp(op="swap")); self.sm.swap()
        self.sm.pop(); self.sm.pop()
        self.emit_op(StackOp(op="opcode", code="OP_CAT"))
        self.sm.push("")
        self.emit_op(StackOp(op="swap")); self.sm.swap()
        self.sm.pop(); self.sm.pop()
        self.emit_op(StackOp(op="opcode", code="OP_CAT"))
        self.sm.push("")

        self.emit_op(StackOp(op="opcode", code="OP_ENDIF"))
        self.emit_op(StackOp(op="opcode", code="OP_ENDIF"))
        self.emit_op(StackOp(op="opcode", code="OP_ENDIF"))
        self.sm = sm_end_target

    def emit_push_data_decode(self) -> None:
        """Emit push-data decoding for a ByteString state field.

        Expects stack: [..., state_bytes]
        Leaves stack:  [..., data, remaining_state]

        Accepts exactly the headers ``emit_push_data_encode`` writes: < 76
        (the header is the length), 0x4c (1-byte length), 0x4d (2-byte LE),
        0x4e (4-byte LE); any other header fails the script. The header and
        every length are read UNSIGNED (``_emit_unsigned_bin2num``) — bare
        OP_BIN2NUM read 0x80 as 0 and 0x81..0xff as negative (N-044).
        """
        self.emit_op(StackOp(op="push", value=big_int_push(1)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
        self.sm.pop(); self.sm.pop()
        self.sm.push(""); self.sm.push("")
        self.emit_op(StackOp(op="swap")); self.sm.swap()
        self._emit_unsigned_bin2num()  # [..., rest, hb]
        self.emit_op(StackOp(op="dup"))
        self.sm.push("")
        self.emit_op(StackOp(op="push", value=big_int_push(76)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_LESSTHAN"))
        self.sm.pop(); self.sm.pop()
        self.sm.push("")

        self.emit_op(StackOp(op="opcode", code="OP_IF"))
        self.sm.pop()
        sm_after_outer_if = self.sm.clone()

        # THEN: hb < 76 -> direct length
        self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
        self.sm.pop(); self.sm.pop()
        self.sm.push(""); self.sm.push("")
        sm_end_target = self.sm.clone()

        self.emit_op(StackOp(op="opcode", code="OP_ELSE"))
        self.sm = sm_after_outer_if.clone()

        # ELSE: map the header to its length width (1, 2 or 4).
        self.emit_op(StackOp(op="dup"))
        self.sm.push("")
        self.emit_op(StackOp(op="push", value=big_int_push(76)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_NUMEQUAL"))
        self.sm.pop(); self.sm.pop()
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_IF"))
        self.sm.pop()
        sm_after_pd1_if = self.sm.clone()
        # 0x4c -> width 1
        self.emit_op(StackOp(op="drop")); self.sm.pop()
        self.emit_op(StackOp(op="push", value=big_int_push(1)))
        self.sm.push("")
        sm_width = self.sm.clone()

        self.emit_op(StackOp(op="opcode", code="OP_ELSE"))
        self.sm = sm_after_pd1_if
        self.emit_op(StackOp(op="dup"))
        self.sm.push("")
        self.emit_op(StackOp(op="push", value=big_int_push(77)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_NUMEQUAL"))
        self.sm.pop(); self.sm.pop()
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_IF"))
        self.sm.pop()
        sm_after_pd2_if = self.sm.clone()
        # 0x4d -> width 2
        self.emit_op(StackOp(op="drop")); self.sm.pop()
        self.emit_op(StackOp(op="push", value=big_int_push(2)))
        self.sm.push("")

        self.emit_op(StackOp(op="opcode", code="OP_ELSE"))
        self.sm = sm_after_pd2_if
        # 0x4e -> width 4; any other header fails the script
        self.emit_op(StackOp(op="push", value=big_int_push(78)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_NUMEQUALVERIFY"))
        self.sm.pop(); self.sm.pop()
        self.emit_op(StackOp(op="push", value=big_int_push(4)))
        self.sm.push("")

        self.emit_op(StackOp(op="opcode", code="OP_ENDIF"))
        self.emit_op(StackOp(op="opcode", code="OP_ENDIF"))
        self.sm = sm_width
        # [..., rest, width]
        self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
        self.sm.pop(); self.sm.pop()
        self.sm.push(""); self.sm.push("")
        self.emit_op(StackOp(op="swap")); self.sm.swap()
        self._emit_unsigned_bin2num()  # [..., rest2, len]
        self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
        self.sm.pop(); self.sm.pop()
        self.sm.push(""); self.sm.push("")

        self.emit_op(StackOp(op="opcode", code="OP_ENDIF"))
        self.sm = sm_end_target

    def emit_assert_state_consumed(self) -> None:
        """Fail the script unless the value on top (the rest of the state
        section after the last field) is empty, and pop it: the last state
        field must consume the state section exactly (N-044)."""
        self.emit_op(StackOp(op="push", value=big_int_push(0)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_EQUALVERIFY"))
        self.sm.pop(); self.sm.pop()

    def _emit_fixed_width_check(self, t: str) -> None:
        """Assert that the value on top of the stack has exactly the declared
        width of its fixed-width type (Sha256, PubKey, Addr, Ripemd160, Point,
        P256Point, P384Point)::

            [..., value] OP_SIZE <width> OP_NUMEQUALVERIFY -> [..., value]

        No-op for every other type. Two callers:

        - N-045, state writes: before a fixed-width state value is committed to
          a continuation. The writer copies these values as they are and the
          next spend's reader slices each at its declared width, so a
          wrong-width value shifts every later field.
        - #180 / #213, public-method parameters: ``emit_fixed_width_param_gate``,
          at method entry (this includes the compiler-injected ``_changePKH``)."""
        width = fixed_width_state_bytes(t)
        if not width:
            return
        self.emit_op(StackOp(op="opcode", code="OP_SIZE"))
        self.sm.push("")
        self.emit_op(StackOp(op="push", value=big_int_push(width)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_NUMEQUALVERIFY"))
        self.sm.pop()
        self.sm.pop()

    # -----------------------------------------------------------------
    # bring_to_top
    # -----------------------------------------------------------------

    def bring_to_top(self, name: str, consume: bool) -> None:
        """Move *name* to TOS.  ROLL if *consume*, else PICK (copy)."""
        depth = self.sm.find_depth(name)
        if depth < 0:
            raise RuntimeError(f"value {name!r} not found on stack")

        if depth == 0:
            if not consume:
                self.emit_op(StackOp(op="dup"))
                self.sm.dup()
            return

        if depth == 1 and consume:
            self.emit_op(StackOp(op="swap"))
            self.sm.swap()
            return

        if consume:
            if depth == 2:
                # ROT is ROLL 2
                self.emit_op(StackOp(op="rot"))
                removed = self.sm.remove_at_depth(2)
                self.sm.push(removed)
            else:
                self.emit_op(StackOp(op="push", value=big_int_push(depth)))
                self.sm.push("")  # temporary depth literal on stack map
                self.emit_op(StackOp(op="roll", depth=depth))
                self.sm.pop()  # remove depth literal
                rolled = self.sm.remove_at_depth(depth)
                self.sm.push(rolled)
        else:
            if depth == 1:
                self.emit_op(StackOp(op="over"))
                picked = self.sm.peek_at_depth(1)
                self.sm.push(picked)
            else:
                self.emit_op(StackOp(op="push", value=big_int_push(depth)))
                self.sm.push("")  # temporary depth literal
                self.emit_op(StackOp(op="pick", depth=depth))
                self.sm.pop()  # remove depth literal
                picked = self.sm.peek_at_depth(depth)
                self.sm.push(picked)

        self._track_depth()

    def emit_fixed_width_param_gate(self, name: str, t: str) -> None:
        """#180 / #213 -- enforce a fixed-width parameter's declared width
        on-chain.

        A public method's witness items are arbitrary bytes. A ``Point`` /
        ``Sha256`` / ``Ripemd160`` / ... parameter that the body splices into a
        script (``cat`` into ``addRawOutput``, a state write, the change output)
        could otherwise carry extra bytes, opcodes included. The
        compiler-injected ``_changePKH`` (Ripemd160) is such a parameter:
        without the gate a spender extended it so the covenant's change output
        serialised as the change output followed by an extra output of the
        spender's choosing (#213).

        Emitted at the unlocking boundary for each parameter
        ``_param_needs_width_gate`` selects, in declaration order together with
        the boolean gate::

            <copy of param>  OP_SIZE <width> OP_NUMEQUALVERIFY  OP_DROP

        Net stack effect is zero.
        """
        slot = self.renamed_params.get(name, name)
        self.bring_to_top(slot, False)
        self._emit_fixed_width_check(t)
        self.emit_op(StackOp(op="drop"))
        self.sm.pop()
        self._track_depth()

    def emit_boolean_param_gate(self, name: str) -> None:
        """W3 / BoolBamboozle — enforce the ``boolean`` ABI domain on-chain.

        The source type ``boolean`` denotes ``{true, false}``, but a witness
        item is arbitrary bytes.  Nothing used to check the domain, and
        comparisons lower to ``OP_NUMEQUAL``, so a raw spender pushing ``OP_2``
        matched neither ``=== true`` nor ``=== false``: an exhaustive-looking
        two-arm split took NEITHER arm and every guard inside both arms was
        skipped.

        Emitted once per ``boolean`` parameter of a PUBLIC method, at the
        unlocking boundary, before any of the method body runs.  Private helpers
        inherit the guarantee because their arguments come from an already-gated
        caller::

            <copy of param>  OP_DUP OP_0 OP_EQUAL OP_SWAP OP_1 OP_EQUAL
                             OP_BOOLOR OP_VERIFY

        ``OP_EQUAL`` (bytewise), not ``OP_NUMEQUAL``: the ABI encoding is
        exactly the empty item or ``{0x01}``, so non-minimal spellings of 0/1
        are rejected too, and an over-long witness item fails cleanly instead of
        overflowing the script-number decoder.

        Deliberately NOT ``OP_0NOTEQUAL``: canonicalising to truthiness would
        map ``2`` onto ``true`` and silently run an arm the author never
        authorised for it.

        Net stack effect is zero.
        """
        slot = self.renamed_params.get(name, name)

        # Copy of the witness value on top; the original stays in its slot.
        self.bring_to_top(slot, False)

        self.emit_op(StackOp(op="dup"))
        self.sm.dup()

        self.emit_op(StackOp(op="push", value=big_int_push(0)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_EQUAL"))
        self.sm.pop()
        self.sm.pop()
        self.sm.push("")  # isFalse

        self.emit_op(StackOp(op="swap"))
        self.sm.swap()

        self.emit_op(StackOp(op="push", value=big_int_push(1)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_EQUAL"))
        self.sm.pop()
        self.sm.pop()
        self.sm.push("")  # isTrue

        self.emit_op(StackOp(op="opcode", code="OP_BOOLOR"))
        self.sm.pop()
        self.sm.pop()
        self.sm.push("")

        self.emit_op(StackOp(op="opcode", code="OP_VERIFY"))
        self.sm.pop()

        self._track_depth()

    def _note_span_pop(self, name: str) -> None:
        """An ``asm()`` span popped the slot ``name``."""
        origin = self.slot_origins.get(name, name) if name else ""
        if origin is not None:
            self.span_pops.append(origin)

    def _arm_span_effect(self, parent: StackMap) -> tuple[list[str], int]:
        """An arm of an ``if`` in a method whose slots are read by position: the
        slots of the enclosing scope (``parent``) that its ``asm()`` spans
        popped, sorted, and how many span outputs it leaves.
        """
        pops = [n for n in self.span_pops if parent.has(n)]
        outputs = sum(
            max(0, self.sm.count(n) - parent.count(n))
            for n in set(self._slot_names()) if self._is_span_output(n)
        )
        return sorted(pops), outputs

    def _refuse_unequal_span_effects(self, then_ctx: "_LoweringContext", else_ctx: "_LoweringContext") -> None:
        """OP_ENDIF needs the same slots from both arms. Where only one arm has
        an ``asm()`` span that pops a slot of the enclosing scope or leaves an
        output, the other would have to drop that slot or push a made-up output,
        and the next span would pop a value the source never put there. Refuse
        instead.
        """
        then_pops, then_outputs = then_ctx._arm_span_effect(self.sm)
        else_pops, else_outputs = else_ctx._arm_span_effect(self.sm)
        if then_outputs > 1 or else_outputs > 1:
            raise ValueError(_ARM_OUTPUT_MESSAGE)
        if then_outputs != else_outputs or then_pops != else_pops:
            raise ValueError(
                "the arms of an `if` have asm() spans with different effects on the stack: only one arm "
                "leaves an output, or the arms pop different slots of the enclosing scope (a missing `else` "
                "counts as an arm that does neither). The other path would get an operand the source does "
                "not have. Give both arms spans with the same effect, or move the span out of the `if`."
            )
        for n in then_ctx.span_pops:
            self._note_span_pop(n)
        self.helper_outputs = max(then_ctx.helper_outputs, else_ctx.helper_outputs)

    def _is_span_output(self, name: Optional[str]) -> bool:
        """Whether the slot ``name`` holds an output of an ``asm()`` span."""
        return bool(name) and (name.endswith(_SPAN_OUTPUT_SUFFIX) or name in self.span_outputs)

    def _leaves_span_output(self) -> bool:
        """Whether the top slot, the result an ``if`` arm or a helper leaves, is
        a span output."""
        return self.sm.depth() > 0 and self._is_span_output(self.sm.peek_at_depth(0))

    def _slot_names(self) -> list[Optional[str]]:
        """The slot names, bottom first."""
        return [self.sm.peek_at_depth(d) for d in reversed(range(self.sm.depth()))]

    def _drop_helper_leftovers(
        self, caller_slots: list[Optional[str]], result_on_top: bool,
    ) -> None:
        """Drop what an inlined helper leaves on the stack besides its result:
        an unread parameter or local. Everywhere else the method epilogue
        removes it, but an ``asm()`` span in the caller would pop it as if it
        were a value the caller computed. The outputs of a span in the helper
        stay: leaving them there is what the span declares.

        ``caller_slots`` are the slots below the helper's arguments when its
        body started. The body can consume some of them; what is left of them is
        still at the bottom, in the same order.
        """
        slots = self._slot_names()
        own = 0
        c = 0
        while own < len(slots):
            while c < len(caller_slots) and caller_slots[c] != slots[own]:
                c += 1
            if c >= len(caller_slots):
                break
            c += 1
            own += 1
        for i in range(own, len(slots) - (1 if result_on_top else 0)):
            depth = len(slots) - 1 - i
            n = slots[i] or ""
            if n.endswith(_SPAN_OUTPUT_SUFFIX):
                continue
            if self._is_span_output(n):
                self.helper_outputs += 1
                self.sm.rename_at_depth(depth, f"{n}#{self.helper_outputs}{_SPAN_OUTPUT_SUFFIX}")
            else:
                self.drop_slot_at_depth(depth)

    def _refuse_unread_result(self, b: ANFBinding, last_uses: dict[str, int]) -> None:
        """The call or ``if`` ``b`` has just been lowered as a statement: refuse it when it
        left a value on top that nothing reads (a returned value that is not used, or
        the last local of a helper or an arm; ANF cannot tell the two apart). An ``asm()``
        span would pop it as an operand. An output of a span is meant to stay.
        """
        if not self.slots_read_by_position or b.value.kind not in ("method_call", "if"):
            return
        if b.name in last_uses or self.sm.depth() == 0 or self.sm.peek_at_depth(0) != b.name:
            return
        if not self._leaves_span_output():
            raise ValueError(
                "nothing reads the value that a call or an `if` leaves here, and an asm() span in this method "
                "pops its operands by position, so it could pop that value. To pass it to the span, assign it: "
                "`const v = this.f(x);`. If not, remove the local that the called method or the arm ends with."
            )

    def drop_slot_at_depth(self, depth: int) -> None:
        """Physically remove the stack slot ``depth`` places below the top."""
        if depth == 0:
            self.emit_op(StackOp(op="drop"))
            self.sm.pop()
            return
        if depth == 1:
            self.emit_op(StackOp(op="nip"))
            self.sm.remove_at_depth(1)
            return
        self.emit_op(StackOp(op="push", value=big_int_push(depth)))
        self.sm.push("")
        self.emit_op(StackOp(op="roll", depth=depth))
        self.sm.pop()
        rolled = self.sm.remove_at_depth(depth)
        self.sm.push(rolled)
        self.emit_op(StackOp(op="drop"))
        self.sm.pop()

    def drain_branch_private_residue(self, pre_if_names: set[str]) -> None:
        """Drain branch-private residue from below TOS at the end of a branch
        body, so both branches converge to a layout the parent stack model can
        faithfully describe before OP_ENDIF (issue #36).

        A slot is residue when its name is NOT in ``pre_if_names`` (the
        snapshot of the parent's named slots taken before the branch ran).
        This catches both anonymous slots (empty-named, pushed by intrinsics
        like substr's OP_SPLIT residue) and named branch-local bindings that
        lingered past their last-use (e.g. dead-code load_const intermediates
        the optimizer didn't fold).

        Slots whose name was already in ``pre_if_names`` are kept --
        including duplicates created by reassigning an outer-scope local from
        inside the branch. The TOS slot is also kept regardless.
        """
        drain_depths: list[int] = []
        for d in range(1, self.sm.depth()):
            name = self.sm.peek_at_depth(d)
            if not name:
                drain_depths.append(d)
            elif name not in pre_if_names:
                drain_depths.append(d)
        if not drain_depths:
            return
        if self.slots_read_by_position and any(
            self._is_span_output(self.sm.peek_at_depth(d)) for d in drain_depths
        ):
            raise ValueError(_ARM_OUTPUT_MESSAGE)
        drain_depths.sort(reverse=True)
        for depth in drain_depths:
            if depth == 1:
                self.emit_op(StackOp(op="nip"))
                self.sm.remove_at_depth(1)
            else:
                self.emit_op(StackOp(op="push", value=big_int_push(depth)))
                self.sm.push("")
                self.emit_op(StackOp(op="roll", depth=depth))
                self.sm.pop()
                rolled = self.sm.remove_at_depth(depth)
                self.sm.push(rolled)
                self.emit_op(StackOp(op="drop"))
                self.sm.pop()

    def _drop_rebind_predecessors(self, name: str) -> None:
        """F-0130: a loop body in the arm of an ``if`` that declares results
        has just bound ``name``. When ``name`` is an enclosing name that is not
        one of those results, drop the slots it supersedes, so the arm goes on
        holding the name exactly as often as the parent does, the new value on
        top.

        An arm rebinds such a name in place when the rebinding consumes the old
        slot. A loop body often cannot: a local it rebinds and reads back
        (``acc += 1n; b = acc;``) is loop-carried, so the old slot is COPIED,
        and a plain assignment (``x = i;``) never reads the old slot at all.
        The arm then held the name once more than the parent, the live value on
        top of the stale one. ``_inherited_slots`` matches a name's DEEPEST
        occurrences to the parent, so the trim to the declared results kept the
        stale slot and dropped the live one, and everything after the ``if``
        read the pre-``if`` value: a script that accepts what the source
        rejects, byte-identical in all seven tiers.

        Done here, at the rebinding, because this is the one place the new slot
        is known to BE that name's new value: a block-scoped shadow has its own
        ANF name (``x@1``), and an inlined helper's parameters and locals,
        which can share a caller's name, are lowered with ``declared_arm``
        cleared (and an ``if`` inside the helper never sets it, see
        ``in_inlined_helper``). Dropping the extra same-named slots at the end of the arm
        instead cannot tell a rebinding from such a helper leftover.

        Emits nothing outside such an arm, for a result, or for a name the arm
        still holds no more often than the parent.
        """
        if self.declared_arm is None:
            return
        parent_counts, results = self.declared_arm
        if name in results:
            return
        held = parent_counts.get(name, 0)
        if held == 0:
            return
        self._drop_superseded_slots(name, held)

    def _drop_superseded_slots(self, name: str, held: int) -> None:
        """``name`` has just been bound, on top of the stack: drop the slots under
        it that carry the same name, shallowest first, until ``held`` are left.
        Emits nothing when ``name`` is not on top."""
        if self.sm.depth() == 0 or self.sm.peek_at_depth(0) != name:
            return
        while True:
            count = 0
            predecessor = -1
            for d in range(self.sm.depth()):
                if self.sm.peek_at_depth(d) != name:
                    continue
                count += 1
                if count == 2:
                    predecessor = d
            if count <= held:
                return
            self.drop_slot_at_depth(predecessor)

    def _inherited_slots(self, parent: StackMap) -> list[int]:
        """The slots this arm inherited from the parent, as arm stack indices
        (bottom = 0) in the arm's current order. A slot is matched to the parent
        by name and multiplicity: for each name, the deepest
        ``min(parent count, arm count)`` occurrences. Everything else the arm
        holds (its results, a rebound local's new value) is not inherited.
        """
        parent_counts = parent.name_counts()
        seen: dict[str, int] = {}
        inherited: list[int] = []
        for i, n in enumerate(self.sm.slots):
            if not n:
                continue
            k = seen.get(n, 0)
            seen[n] = k + 1
            if k < parent_counts.get(n, 0):
                inherited.append(i)
        return inherited

    def parent_order(self, parent: StackMap) -> list[str]:
        """The parent's order for the slots this arm inherited: the parent's
        named slots, bottom first, keeping for each name only its deepest
        occurrences, as many as the arm inherited. Phase 2 drops the SHALLOWEST
        occurrence of a name a sibling consumed, and the post-ENDIF reconcile
        removes the parent's shallowest occurrence, so this is exactly the
        order the parent goes on modelling after OP_ENDIF."""
        want: dict[str, int] = {}
        for i in self._inherited_slots(parent):
            n = self.sm.slots[i]
            want[n] = want.get(n, 0) + 1
        order: list[str] = []
        for n in parent.slots:
            if n and want.get(n, 0) > 0:
                order.append(n)
                want[n] -= 1
        return order

    def _alignment_rolls(self, parent: StackMap, order: list[str]) -> list[int]:
        """The arm slots to roll to the top, in turn, so that the inherited
        slots stand in ``order`` (names, bottom first) with everything else
        above them in its current order. The longest run at the bottom already
        in place stays. Same-named slots keep their relative order, so a name
        held twice keeps its dead-below-live layout.
        """
        inherited = self._inherited_slots(parent)
        by_name: dict[str, list[int]] = {}
        for i in inherited:
            by_name.setdefault(self.sm.slots[i], []).append(i)
        target: list[int] = []
        taken: dict[str, int] = {}
        for n in order:
            k = taken.get(n, 0)
            taken[n] = k + 1
            target.append(by_name[n][k])
        in_set = set(inherited)
        target.extend(i for i in range(self.sm.depth()) if i not in in_set)
        # Slots never rolled keep their relative order and sink to the bottom,
        # so the longest increasing prefix of ``target`` stays and the rest is
        # rolled.
        keep = 0
        while keep < len(target) and (keep == 0 or target[keep] > target[keep - 1]):
            keep += 1
        return target[keep:]

    def align_inherited_layout(self, parent: StackMap, order: list[str]) -> None:
        """Put this arm's inherited slots in ``order`` (issue #178): see
        ``_alignment_rolls``. Emits nothing when they already are."""
        rolls = self._alignment_rolls(parent, order)
        for depth in _roll_sequence(self.sm.depth(), rolls):
            if depth == 0:
                continue
            if depth == 1:
                self.emit_op(StackOp(op="swap"))
                self.sm.swap()
            elif depth == 2:
                self.emit_op(StackOp(op="rot"))
                self.sm.push(self.sm.remove_at_depth(2))
            else:
                self.emit_op(StackOp(op="push", value=big_int_push(depth)))
                self.sm.push("")
                self.emit_op(StackOp(op="roll", depth=depth))
                self.sm.pop()
                self.sm.push(self.sm.remove_at_depth(depth))

    def _helper_reads(self, method: ANFMethod) -> frozenset[str]:
        """The caller-scope slots ``method`` reads (see helper_outer_reads)."""
        return helper_outer_reads(
            method, self.private_methods, {p.name for p in self.properties}, self._helper_reads_memo,
        )

    def _extend_last_uses_for_helpers(self, bindings: list[ANFBinding], last_uses: dict[str, int]) -> None:
        """A ``method_call`` to a private method at binding ``i`` (anywhere
        inside it, if arms and loop bodies included) is a use, at ``i``, of
        every caller-scope slot the helper reads, so the caller keeps that
        slot on the stack through the call. Only ever moves a last use LATER,
        and only for a slot a helper reads. Mirrors extendLastUsesForHelpers.
        """
        # N-264: an explicit work list over the nesting, not recursion.
        for i, b in enumerate(bindings):
            work = [b.value]
            while work:
                v = work.pop()
                if v.kind == "method_call":
                    callee = self.private_methods.get(v.method)
                    if callee is None:
                        continue
                    for n in self._helper_reads(callee):
                        if last_uses.get(n, -1) < i:
                            last_uses[n] = i
                elif v.kind == "if":
                    work.extend(x.value for x in v.then or [])
                    work.extend(x.value for x in v.else_ or [])
                elif v.kind == "loop":
                    work.extend(x.value for x in v.body or [])

    def _is_last_use(self, ref: str, current_index: int, last_uses: dict[str, int]) -> bool:
        last = last_uses.get(ref)
        if last is None:
            return True
        return last <= current_index

    def _operand_consume(self, ref: str, operands: list[str], binding_index: int,
                         last_uses: dict[str, int]) -> bool:
        """Consume-vs-copy decision for one operand of a multi-operand ANF value.

        ``operands`` is the FULL operand-ref list of the value (including
        ``ref`` itself). The load may consume (ROLL / move) the ref only when
        this binding is the ref's last use AND the ref occurs exactly once in
        the operand list. A ref read at more than one operand position of the
        same value must be copied (PICK / DUP) at EVERY position: a
        consume-mode bring_to_top of a ref already on top of the stack is a
        no-op, so two consume-mode loads of the same ref would leave a single
        slot for an opcode that pops one item per operand (e.g. ``t := x + x``
        underflowing OP_ADD), or silently pair the opcode with the wrong slot.
        The original then stays on the stack and the existing method epilogue
        cleans it up. Unreachable from the frontend (pass 04 gives every
        operand a fresh temp); reachable via compile_from_ir hand-written ANF.
        """
        if not self._is_last_use(ref, binding_index, last_uses):
            return False
        return operands.count(ref) <= 1

    # -----------------------------------------------------------------
    # lower_bindings
    # -----------------------------------------------------------------

    def lower_bindings(
        self,
        bindings: list[ANFBinding],
        terminal_assert: bool,
        inherited_arrays: dict[str, list[str]] | None = None,
    ) -> None:
        _run_lower_tasks(self._lower_bindings_task(bindings, terminal_assert, inherited_arrays))

    def _lower_bindings_task(
        self,
        bindings: list[ANFBinding],
        terminal_assert: bool,
        inherited_arrays: dict[str, list[str]] | None = None,
    ) -> _LowerTask:
        self.local_bindings = {b.name: True for b in bindings}
        last_uses = compute_last_uses(bindings, inherited_arrays)
        self._extend_last_uses_for_helpers(bindings, last_uses)

        # Protect parent-scope refs that are still needed after this scope
        if self.outer_protected_refs is not None:
            for ref in self.outer_protected_refs:
                last_uses[ref] = len(bindings)

        # Find terminal binding index.
        # Only an assert that IS the last binding may leave its value as the
        # result (N-005): any later binding (e.g. a terminal asm() raw_script
        # with out_arity 1) pushes its own result, the cleanup NIPs the
        # assert's value away, and the check is never enforced. Such an
        # assert gets OP_VERIFY.
        last_assert_idx = -1
        terminal_if_idx = -1
        if terminal_assert:
            last_binding = bindings[-1]
            if last_binding.value.kind == "if":
                terminal_if_idx = len(bindings) - 1
            elif last_binding.value.kind == "assert":
                last_assert_idx = len(bindings) - 1

        for i, binding in enumerate(bindings):
            # Propagate source location from ANF binding to StackOps
            self.current_source_loc = binding.source_loc
            if binding.value.kind == "assert" and i == last_assert_idx:
                # Terminal assert: leave value on stack instead of OP_VERIFY
                self._lower_assert(binding.value.value_ref, i, last_uses, True)
            elif binding.value.kind == "if" and i == terminal_if_idx:
                # Terminal if: propagate terminalAssert into both branches
                yield self._lower_if_task(
                    binding.name, binding.value.cond,
                    binding.value.then, binding.value.else_,
                    binding.value.results or [],
                    i, last_uses, True,
                )
            else:
                self.current_body = bindings
                yield self._lower_binding_task(binding, i, last_uses)
                if i < len(bindings) - 1:
                    self._refuse_unread_result(binding, last_uses)
            self.current_source_loc = None

    def _lower_bindings_protected(self, bindings: list[ANFBinding], protected_names: set[str]) -> None:
        """Like lower_bindings but never consumes protected names."""
        last_uses = compute_last_uses(bindings)

        # Remove + re-add with very high index so isLastUse always returns false
        for name in protected_names:
            last_uses[name] = (1 << 31) - 1

        for i, binding in enumerate(bindings):
            self.current_source_loc = binding.source_loc
            self.current_body = bindings
            self._lower_binding(binding, i, last_uses)
            self.current_source_loc = None

    # -----------------------------------------------------------------
    # lower_binding dispatch
    # -----------------------------------------------------------------

    def _lower_binding(self, binding: ANFBinding, binding_index: int, last_uses: dict[str, int]) -> None:
        _run_lower_tasks(self._lower_binding_task(binding, binding_index, last_uses))

    def _lower_binding_task(self, binding: ANFBinding, binding_index: int, last_uses: dict[str, int]) -> _LowerTask:
        name = binding.name
        value = binding.value
        kind = value.kind
        self._forget_arrays(name, kind == "array_literal" or _ref_target(value) in self.array_elements)

        if kind == "load_param":
            self._lower_load_param(name, value.name, binding_index, last_uses)
        elif kind == "load_prop":
            self._lower_load_prop(name, value.name)
        elif kind == "load_const":
            self._lower_load_const(name, value, binding_index, last_uses)
        elif kind == "bin_op":
            self._lower_bin_op(name, value.op, value.left, value.right, binding_index, last_uses, value.result_type)
        elif kind == "unary_op":
            self._lower_unary_op(name, value.op, value.operand, binding_index, last_uses)
        elif kind == "call":
            self._lower_call(name, value.func, value.args, binding_index, last_uses)
        elif kind == "method_call":
            yield self._lower_method_call_task(name, value.object, value.method, value.args, binding_index, last_uses,
                                               value)
        elif kind == "if":
            yield self._lower_if_task(name, value.cond, value.then, value.else_,
                                      value.results or [], binding_index, last_uses)
            for arm in (value.then, value.else_):
                for n in collect_deep_binding_names(arm or []):
                    self._forget_arrays(n, False)
        elif kind == "loop":
            yield self._lower_loop_task(name, value.count, value.body, value.iter_var,
                                        value.start, value.step, binding_index, last_uses)
        elif kind == "assert":
            self._lower_assert(value.value_ref, binding_index, last_uses, False)
        elif kind == "update_prop":
            self._lower_update_prop(value.name, value.value_ref, binding_index, last_uses)
        elif kind == "get_state_script":
            self._lower_get_state_script(name, value)
        elif kind == "check_preimage":
            self._lower_check_preimage(name, value.preimage, value.sighash_flag, binding_index, last_uses,
                                       binding_variant=value.binding_variant)
        elif kind == "deserialize_state":
            self._lower_deserialize_state(value.preimage, binding_index, last_uses)
        elif kind == "add_output":
            self._lower_add_output(name, value.satoshis, value.state_values, value.preimage, binding_index, last_uses)
        elif kind == "add_raw_output":
            self._lower_add_raw_output(name, value.satoshis, value.script_bytes, binding_index, last_uses)
        elif kind == "add_data_output":
            # Wire shape is identical to add_raw_output; the distinction only
            # matters at the continuation-hash composition stage in ANF.
            self._lower_add_raw_output(name, value.satoshis, value.script_bytes, binding_index, last_uses)
        elif kind == "array_literal":
            self._lower_array_literal(name, value.elements, binding_index, last_uses)
        elif kind == "raw_script":
            self._lower_raw_script(name, value.bytes, value.in_arity, value.out_arity)
        else:
            # Exhaustiveness guard. A silent no-op fall-through would emit
            # zero opcodes for a binding the caller expects to leave a value
            # on the stack, desynchronizing every subsequent lowering step.
            from runar_compiler.ir.unknown_anf_kind_error import UnknownANFKindError
            raise UnknownANFKindError(kind, "stack.lower_binding")

    # -----------------------------------------------------------------
    # Individual lowering methods
    # -----------------------------------------------------------------

    def _lower_load_param(self, binding_name: str, param_name: str,
                          binding_index: int, last_uses: dict[str, int]) -> None:
        # The parameter is already on the stack under its original name -- or,
        # for a param that shadows a mutable property, under a reserved renamed
        # slot (issue #130) so it is not confused with the deserialized
        # property slot.
        slot_name = self.renamed_params.get(param_name, param_name)
        if self.sm.has(slot_name):
            is_last = self._is_last_use(param_name, binding_index, last_uses)
            self.bring_to_top(slot_name, is_last)
            self.sm.pop()
            self.sm.push(binding_name)
        else:
            # Parameter no longer on the stack -- a compiler invariant
            # violation (historically caused by unrolled loops consuming outer
            # refs; see _lower_loop). Silently emitting OP_0 here produced
            # scripts that compiled, passed the env-based interpreter, and then
            # failed on chain -- fail loudly instead.
            raise RuntimeError(
                f"Stack lowering: method parameter '{param_name}' is not on the "
                f"stack at a post-consumption reference (stack: [{self.sm.debug_slots()}]). "
                f"Refusing to emit a silent OP_0 placeholder."
            )

    def _lower_load_prop(self, binding_name: str, prop_name: str) -> None:
        prop: Optional[ANFProperty] = None
        for p in self.properties:
            if p.name == prop_name:
                prop = p
                break

        # N-016: only a MUTABLE property ever lives on the stack
        # (deserialize_state / update_prop). A readonly property is a
        # deploy-time constant, so a slot that merely shares its name is a
        # param, local or temp -- reading it made ``this.target`` return
        # whatever that slot held.
        if (prop is None or not prop.readonly) and self.sm.has(prop_name):
            # Property has been updated -- use the stack value
            self.bring_to_top(prop_name, False)
            self.sm.pop()
        elif prop is not None and prop.initial_value is not None:
            self._push_property_value(prop.initial_value, prop.name)
        else:
            # Property value will be provided at deployment time; emit placeholder
            # for its constructor slot.
            #
            # #119 tail (H1): a property that reaches this fallback with no
            # matching constructor slot has no deploy-time bytes of its own. The
            # previous behaviour left param_index at the count of ctor-param
            # props, silently emitting a placeholder for an UNRELATED
            # constructor argument's slot and splicing the wrong deploy-time
            # bytes into the locking script -- a silent-wrong-code path. Fail
            # loudly instead. (A real constructor-param property -- readonly, or
            # a mutable state field whose initial value is spliced at deploy --
            # is found here and is unaffected.)
            param_index = 0
            found = False
            ctor_params: list[str] = []
            for p in self.properties:
                if p.initial_value is not None:
                    continue
                ctor_params.append(p.name)
                if p.name == prop_name:
                    found = True
                    break
                param_index += 1
            # A name absent from the registered constructor-param list is a
            # ghost, whether or not that list is empty. The empty-list
            # carve-out that used to sit here kept a slot-0 placeholder for an
            # inline ``constructor(readonly n)`` property, a shape every tier's
            # validator now refuses ("constructor parameter 'n' does not
            # initialise any property"); all it still did was compile a
            # stateless contract reading an undeclared property (``this.ghost``,
            # ``this.txPreimage``) into a script whose spend aborts on the empty
            # placeholder -- funds locked for good -- where Go, Zig and Ruby
            # refuse it here and TS, Rust and Java refuse it earlier.
            if not found:
                loc = ""
                if self.current_source_loc is not None:
                    sl = self.current_source_loc
                    loc = f" at {sl.file}:{sl.line}:{sl.column}"
                raise RuntimeError(
                    f"Stack lowering: property '{prop_name}'{loc} is neither on "
                    f"the stack, initialized, nor a constructor parameter, so it "
                    f"has no deploy-time slot. Refusing to emit a placeholder for "
                    f"an unrelated constructor argument (slot 0). Known "
                    f"constructor-param properties: [{', '.join(ctor_params)}]."
                )
            self.emit_op(StackOp(op="placeholder", param_index=param_index, param_name=prop_name))
        self.sm.push(binding_name)

    def _push_property_value(self, val: object, prop_name: str) -> None:
        if isinstance(val, bool):
            self.emit_op(StackOp(op="push", value=PushValue(kind="bool", bool_val=val)))
        elif isinstance(val, int):
            self.emit_op(StackOp(op="push", value=big_int_push(val)))
        elif isinstance(val, float):
            self.emit_op(StackOp(op="push", value=big_int_push(int(val))))
        elif isinstance(val, str):
            self.emit_op(StackOp(op="push", value=PushValue(kind="bytes", bytes_val=_hex_to_bytes(val))))
        else:
            # F-258 / CL-BUG-151: a property initializer is supposed to be a
            # literal (bool/int/float/str) -- the language only allows
            # BigIntLiteral / BoolLiteral / ByteStringLiteral initializers.
            # `--ir` skips the frontend that enforces that, so a hand-written
            # IR file can hand this an array or object. Silently pushing 0
            # compiled a working-looking script whose property reads whatever
            # the caller named `secret`, `threshold`, etc. always as 0 --
            # fail loudly instead.
            raise RuntimeError(
                f"Stack lowering: property '{prop_name}' has a non-literal "
                f"initializer of type {type(val).__name__!r} ({val!r}). "
                f"Refusing to emit a silent OP_0 placeholder."
            )

    def _lower_load_const(self, binding_name: str, value: ANFValue,
                          binding_index: int, last_uses: dict[str, int]) -> None:
        # Handle @ref: aliases (ANF variable aliasing)
        if (value.const_string is not None
                and len(value.const_string) > 5
                and value.const_string[:5] == "@ref:"):
            ref_name = value.const_string[5:]
            # Special case: aliasing an array_literal (metadata-only binding,
            # not present in the stack-map). Copy the array metadata under
            # the new binding name and emit no stack moves.
            if ref_name in self.array_elements:
                self.array_elements[binding_name] = list(self.array_elements[ref_name])
                if ref_name in self.array_lengths:
                    self.array_lengths[binding_name] = self.array_lengths[ref_name]
                return
            if self.sm.has(ref_name):
                # CRITICAL: Only consume (ROLL) if the ref target is a local binding
                # in the current scope.  Outer-scope refs must be copied (PICK) so
                # the parent stackMap stays in sync.
                consume = (
                    self.local_bindings.get(ref_name, False)
                    and self._is_last_use(ref_name, binding_index, last_uses)
                )
                self.bring_to_top(ref_name, consume)
                self.sm.pop()
                self.sm.push(binding_name)
            else:
                # Referenced value no longer on the stack -- a compiler
                # invariant violation (see _lower_load_param for the
                # loop-consumption history). Fail loudly instead of silently
                # emitting OP_0.
                raise RuntimeError(
                    f"Stack lowering: value '{ref_name}' referenced by "
                    f"'{binding_name}' is not on the stack "
                    f"(stack: [{self.sm.debug_slots()}]). "
                    f"Refusing to emit a silent OP_0 placeholder."
                )
            return

        # Handle @this marker -- compile-time concept, not a runtime value
        if value.const_string is not None and value.const_string == "@this":
            self.emit_op(StackOp(op="push", value=big_int_push(0)))
            self.sm.push(binding_name)
            return

        if value.const_bool is not None:
            self.emit_op(StackOp(op="push", value=PushValue(kind="bool", bool_val=value.const_bool)))
        elif value.const_int is not None:
            self.emit_op(StackOp(op="push", value=big_int_push(value.const_int)))
        elif value.const_string is not None:
            self.emit_op(StackOp(op="push", value=PushValue(kind="bytes", bytes_val=_hex_to_bytes(value.const_string))))
        else:
            # Fallback: push 0
            self.emit_op(StackOp(op="push", value=big_int_push(0)))
        self.sm.push(binding_name)

    # -----------------------------------------------------------------
    # Binary / unary ops
    # -----------------------------------------------------------------

    def _lower_bin_op(self, binding_name: str, op: str, left: str, right: str,
                      binding_index: int, last_uses: dict[str, int], result_type: str) -> None:
        left_consume = self._operand_consume(left, [left, right], binding_index, last_uses)
        self.bring_to_top(left, left_consume)

        right_consume = self._operand_consume(right, [left, right], binding_index, last_uses)
        self.bring_to_top(right, right_consume)

        self.sm.pop()
        self.sm.pop()

        # For equality operators, choose OP_EQUAL vs OP_NUMEQUAL based on operand type
        if result_type == "bytes" and op in ("===", "!=="):
            self.emit_op(StackOp(op="opcode", code="OP_EQUAL"))
            if op == "!==":
                self.emit_op(StackOp(op="opcode", code="OP_NOT"))
        elif result_type == "bytes" and op == "+":
            # ByteString concatenation: + on byte types emits OP_CAT, not OP_ADD.
            self.emit_op(StackOp(op="opcode", code="OP_CAT"))
        else:
            opcodes = BINOP_OPCODES.get(op)
            if opcodes is None:
                raise RuntimeError(f"unknown binary operator: {op}")
            for code in opcodes:
                self.emit_op(StackOp(op="opcode", code=code))

        self.sm.push(binding_name)
        self._track_depth()

    def _lower_unary_op(self, binding_name: str, op: str, operand: str,
                        binding_index: int, last_uses: dict[str, int]) -> None:
        is_last = self._is_last_use(operand, binding_index, last_uses)
        self.bring_to_top(operand, is_last)
        self.sm.pop()

        opcodes = UNARYOP_OPCODES.get(op)
        if opcodes is None:
            raise RuntimeError(f"unknown unary operator: {op}")
        for code in opcodes:
            self.emit_op(StackOp(op="opcode", code=code))

        self.sm.push(binding_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # call
    # -----------------------------------------------------------------

    def _lower_call(self, binding_name: str, func_name: str, args: list[str],
                    binding_index: int, last_uses: dict[str, int]) -> None:
        # Special handling for assert
        if func_name == "assert":
            if args:
                is_last = self._is_last_use(args[0], binding_index, last_uses)
                self.bring_to_top(args[0], is_last)
                self.sm.pop()
                self.emit_op(StackOp(op="opcode", code="OP_VERIFY"))
                # No result slot: OP_VERIFY leaves nothing behind, and a
                # model-only slot puts every later PICK/ROLL one item too
                # deep (F-072). Same model as the dedicated assert lowering.
            return

        # exit(condition) => condition OP_VERIFY — same as assert
        if func_name == "exit":
            if args:
                is_last = self._is_last_use(args[0], binding_index, last_uses)
                self.bring_to_top(args[0], is_last)
                self.sm.pop()
                self.emit_op(StackOp(op="opcode", code="OP_VERIFY"))
                # No result slot: OP_VERIFY leaves nothing behind, and a
                # model-only slot puts every later PICK/ROLL one item too
                # deep (F-072). Same model as the dedicated assert lowering.
            return

        # super() in constructor
        if func_name == "super":
            # No opcode, so no stack slot either (F-072).
            return

        # checkMultiSig(sigs, pks) -- special handling for OP_CHECKMULTISIG.
        if func_name == "checkMultiSig" and len(args) == 2:
            self._lower_check_multi_sig(binding_name, args, binding_index, last_uses)
            return

        if func_name == "reverseBytes":
            self._lower_reverse_bytes(binding_name, args, binding_index, last_uses)
            return

        if func_name == "__array_access":
            self._lower_array_access(binding_name, args, binding_index, last_uses)
            return

        if func_name == "substr":
            self._lower_substr(binding_name, args, binding_index, last_uses)
            return

        if func_name == "verifyRabinSig":
            self._lower_verify_rabin_sig(binding_name, args, binding_index, last_uses)
            return

        if func_name == "verifyWOTSPlus":
            self._lower_verify_wots_plus(binding_name, args, binding_index, last_uses)
            return
        if func_name == "verifyWOTS":
            self._lower_verify_wots(binding_name, args, binding_index, last_uses)
            return

        if func_name.startswith("verifySLHDSA_SHA2_"):
            param_key = func_name[len("verifySLHDSA_"):]
            self._lower_verify_slh_dsa(binding_name, param_key, args, binding_index, last_uses)
            return

        if func_name == "sha256Compress":
            self._lower_sha256_compress(binding_name, args, binding_index, last_uses)
            return

        if func_name == "sha256Finalize":
            self._lower_sha256_finalize(binding_name, args, binding_index, last_uses)
            return

        if func_name == "blake3Compress":
            self._lower_blake3_compress(binding_name, args, binding_index, last_uses)
            return

        if func_name == "blake3Hash":
            self._lower_blake3_hash(binding_name, args, binding_index, last_uses)
            return

        if _is_ec_builtin(func_name):
            self._lower_ec_builtin(binding_name, func_name, args, binding_index, last_uses)
            return

        if _is_nist_ec_builtin(func_name):
            self._lower_nist_ec_builtin(binding_name, func_name, args, binding_index, last_uses)
            return

        if func_name in ("verifyECDSA_P256", "verifyECDSA_P384"):
            self._lower_verify_ecdsa(binding_name, func_name, args, binding_index, last_uses)
            return

        if _is_bb_builtin(func_name):
            self._lower_bb_builtin(binding_name, func_name, args, binding_index, last_uses)
            return

        if _is_kb_builtin(func_name):
            self._lower_kb_builtin(binding_name, func_name, args, binding_index, last_uses)
            return

        if _is_bn254_builtin(func_name):
            self._lower_bn254_builtin(binding_name, func_name, args, binding_index, last_uses)
            return

        if func_name == "merkleRootPoseidon2KB":
            self._lower_merkle_root_poseidon2_kb(binding_name, args, binding_index, last_uses)
            return

        if _is_merkle_builtin(func_name):
            self._lower_merkle_root(binding_name, func_name, args, binding_index, last_uses)
            return

        if func_name in ("safediv", "safemod"):
            self._lower_safe_div_mod(binding_name, func_name, args, binding_index, last_uses)
            return

        if func_name == "clamp":
            self._lower_clamp(binding_name, args, binding_index, last_uses)
            return

        if func_name == "pow":
            self._lower_pow(binding_name, args, binding_index, last_uses)
            return

        if func_name == "mulDiv":
            self._lower_mul_div(binding_name, args, binding_index, last_uses)
            return

        if func_name == "percentOf":
            self._lower_percent_of(binding_name, args, binding_index, last_uses)
            return

        if func_name == "sqrt":
            self._lower_sqrt(binding_name, args, binding_index, last_uses)
            return

        if func_name == "gcd":
            self._lower_gcd(binding_name, args, binding_index, last_uses)
            return

        if func_name == "divmod":
            self._lower_divmod(binding_name, args, binding_index, last_uses)
            return

        if func_name == "log2":
            self._lower_log2(binding_name, args, binding_index, last_uses)
            return

        if func_name == "sign":
            self._lower_sign(binding_name, args, binding_index, last_uses)
            return

        if func_name == "right":
            self._lower_right(binding_name, args, binding_index, last_uses)
            return

        # pack(n) is the MINIMAL script-number encoding of n (#320). It is not a
        # cast: an unlocking argument is spender-chosen and may be padded, so
        # OP_BIN2NUM normalises it first; OP_SIZE OP_NUM2BIN then yields those bytes.
        if func_name == "pack":
            if args:
                arg = args[0]
                self.bring_to_top(arg, self._is_last_use(arg, binding_index, last_uses))
                self.emit_op(StackOp(op="opcode", code="OP_BIN2NUM"))
                self.emit_op(StackOp(op="opcode", code="OP_SIZE"))
                self.sm.push("")
                self._track_depth()
                self.emit_op(StackOp(op="opcode", code="OP_NUM2BIN"))
                self.sm.pop()
                self.sm.pop()
                self.sm.push(binding_name)
            return

        # toByteString() is a type-level cast -- a no-op at the script level
        if func_name == "toByteString":
            if args:
                arg = args[0]
                is_last = self._is_last_use(arg, binding_index, last_uses)
                self.bring_to_top(arg, is_last)
                self.sm.pop()
                self.sm.push(binding_name)
            return

        # computeStateOutputHash(preimage, stateBytes)
        if func_name == "computeStateOutputHash":
            self._lower_compute_state_output_hash(binding_name, args, binding_index, last_uses)
            return

        # computeStateOutput(preimage, stateBytes) — same as computeStateOutputHash
        # but returns raw output bytes WITHOUT the final OP_HASH256
        if func_name == "computeStateOutput":
            self._lower_compute_state_output(binding_name, args, binding_index, last_uses)
            return

        # buildChangeOutput(pkh, amount) — builds a P2PKH output serialization
        if func_name == "buildChangeOutput":
            self._lower_build_change_output(binding_name, args, binding_index, last_uses)
            return

        # Preimage field extractors
        if len(func_name) > 7 and func_name[:7] == "extract":
            self._lower_extractor(binding_name, func_name, args, binding_index, last_uses)
            return

        # General builtin: push args in order, then emit opcodes
        for arg in args:
            consume = self._operand_consume(arg, args, binding_index, last_uses)
            self.bring_to_top(arg, consume)

        # Pop all args
        for _ in args:
            self.sm.pop()

        opcodes = BUILTIN_OPCODES.get(func_name)
        if opcodes is None:
            # R-124 / R-128. This used to push OP_0 and carry on. The
            # placeholder does not stay unused: it is pushed where the call's
            # result belongs, so it becomes the value the contract asserts on,
            # and a name this tier does not know compiled into an
            # unconditionally FALSE spend rather than a rejected program.
            #
            # Unreachable from source (the typechecker rejects unknown
            # functions first), reachable from `--ir`, which runs no frontend.
            # Measured on one IR file: go / rust / zig / java refused it, ruby
            # and python emitted the placeholder.
            raise RuntimeError(
                f"Stack lowering: call to unknown function {func_name!r} "
                f"(binding {binding_name!r}). Refusing to emit a silent OP_0 placeholder -- "
                f"the value would become the contract's assert operand, making the spend "
                f"unconditionally false rather than rejecting the program."
            )

        for code in opcodes:
            self.emit_op(StackOp(op="opcode", code=code))

        # Some builtins leave more on the runtime stack than the binding names.
        if func_name == "split":
            # OP_SPLIT leaves [left, right]. `split(data, index)` is single-valued -- it
            # binds the RIGHT half (spec/grammar.md, spec/type-system.md, and all seven
            # typecheckers) -- so the left half is dropped here, exactly as `substr`,
            # `right` and `__array_access` already drop the halves they do not bind.
            #
            # It used to be recorded as an anonymous empty-named slot instead. Nothing
            # ever consumed that slot -- it is unnameable, because no surface parser
            # accepts array destructuring -- so every later bringToTop had to step over
            # it and any read after a split resolved to the wrong slot.
            # conformance/split_residue_execution_test.go spends the result.
            self.emit_op(StackOp(op="opcode", code="OP_NIP"))
            self.sm.push(binding_name)
        elif func_name == "len":
            self.emit_op(StackOp(op="opcode", code="OP_NIP"))  # remove original value, keep only size
            self.sm.push(binding_name)
        else:
            self.sm.push(binding_name)

        self._track_depth()

    # -----------------------------------------------------------------
    # method_call
    # -----------------------------------------------------------------

    def _lower_method_call_task(self, binding_name: str, _obj: str, method: str,
                                args: list[str], binding_index: int, last_uses: dict[str, int],
                                value=None) -> _LowerTask:
        # Check if this is a private method call that should be inlined
        private_method = self.private_methods.get(method)
        if private_method is not None:
            # Consume the @this object reference — compile-time concept, not a runtime value.
            if self.sm.has(_obj):
                self.bring_to_top(_obj, True)
                self.emit_op(StackOp(op="drop"))
                self.sm.pop()
            yield self._inline_method_call_task(binding_name, private_method, args, binding_index, last_uses)
            return

        # F-0173: a method_call that names no private method used to fall
        # through to the builtin of that name, as if it were a ``call``,
        # skipping every IR rule keyed on kind ``call``. The source path
        # reaches it too (``this.<publicName>(...)``), so it is refused here,
        # not only in the IR gate (ir/method_call_targets.py).
        # ``getStateScript`` is not exempt: the frontend lowers
        # ``this.getStateScript()`` to the ``get_state_script`` kind.
        raise RuntimeError(method_call_target_message(method))

    def _inline_method_call_task(self, binding_name: str, method: ANFMethod,
                                 args: list[str], binding_index: int, last_uses: dict[str, int]) -> _LowerTask:
        """Inline a private method by lowering its body in the current context."""
        # N-055: see _IR_OUTPUT_DELEGATION_ERROR.
        if _contains_output_intrinsic(method.body):
            raise RuntimeError(_IR_OUTPUT_DELEGATION_ERROR)

        # N-111: arity is checked HERE, for the same reason lowerCheckMultiSig
        # checks its own -- checking in the lowerer rather than the typechecker also
        # covers the `--ir` input path, which never runs a typecheck.
        #
        # The binding loop below skips every argument past the last parameter. Skipped
        # is not the same as ignored: a surplus argument never reaches
        # operandConsume/bringToTop, so a ref that would otherwise have been CONSUMED
        # at this call site stays live on the stack and every later depth shifts under
        # it. The emitted script changes, with no diagnostic.
        #
        # Measured on the checked-in `multi-method` golden, whose `computeThreshold`
        # takes two parameters:
        #
        #   args ["t0","t1"]        76009c637552958b5aa06900ac67519d00ac68
        #   args ["t0","t1","t0"]   76009c637552787c958b5aa0697c00ac7767519d00ac68
        #
        # All seven tiers agreed on BOTH, which is why no parity gate saw it -- the
        # tiers were identical and identically wrong. A surplus ref naming a binding
        # that does not exist at all (`tZZZ`) was likewise accepted silently.
        #
        # Only the surplus side is checked. Too FEW arguments already fails, naming
        # the unbound parameter ("method parameter 'b' is not on the stack at a
        # post-consumption reference"); that path works and is pinned by existing
        # tests.
        if len(args) > len(method.params):
            plural = "" if len(method.params) == 1 else "s"
            raise RuntimeError(
                f"method_call to '{method.name}' passes {len(args)} arguments but "
                f"'{method.name}' declares {len(method.params)} parameter{plural}: "
                "surplus arguments are not bound to any parameter, and leaving them "
                "unconsumed on the stack silently changes the emitted script"
            )

        # Bring all args to top and rename them to the method param names.
        # X-0004: each bound argument waits under a placeholder until every
        # argument is on top, so a later argument that names a caller slot
        # (``h(a, i)`` with the caller's ``i``) can never resolve to an earlier
        # parameter of the same name.
        for i, arg in enumerate(args):
            if i < len(method.params):
                param_name = method.params[i].name
                consume = self._operand_consume(arg, args, binding_index, last_uses)
                self.bring_to_top(arg, consume)
                self.sm.pop()
                self.sm.push(f"{param_name}#@arg")
        for i in range(len(args)):
            self.sm.rename_at_depth(len(args) - 1 - i, method.params[i].name)

        # X-0004 / X-0005: the caller's slots that carry one of the helper's
        # own names are out of the helper's sight while its body is lowered.
        hidden_names, own_names, hidden_suffix = self._hide_caller_slots(method, len(args))
        caller_slots: list[Optional[str]] = []
        if self.slots_read_by_position:
            caller_slots = self._slot_names()[:self.sm.depth() - len(args)]

        # Lower the method body
        # A caller-scope slot the helper reads and the caller reads again after
        # this call must survive the helper's body: protect it exactly as
        # lower_if protects a parent-scope ref still needed after the ``if``.
        # One whose last caller use IS this call may be consumed by the
        # helper's own last read.
        prev_protected = self.outer_protected_refs
        protected_refs: set[str] = set(prev_protected or ())
        for n in self._helper_reads(method):
            if last_uses.get(n, -1) > binding_index and self.sm.has(n):
                protected_refs.add(n)
        # An enclosing ``if`` protects names of its own scope. A parameter or
        # local of the helper that shares one gives up its slot at its last read
        # as always; kept, it would be an operand of the next ``asm()`` span.
        if self.slots_read_by_position:
            protected_refs -= own_names
        if protected_refs or self.slots_read_by_position:
            self.outer_protected_refs = protected_refs
        # F-0130: the helper's own bindings are not rebindings of the caller's
        # names, even where they share one. See _drop_rebind_predecessors.
        prev_declared_arm = self.declared_arm
        prev_in_inlined_helper = self.in_inlined_helper
        self.declared_arm = None
        self.in_inlined_helper = True
        prev_live_at_end = self.live_at_end  # F-0032
        self.live_at_end = {}
        # The helper's arrays and the caller's share no names either way.
        caller_arrays = (self.array_elements, self.array_lengths)
        self.array_elements, self.array_lengths = {}, {}
        # The caller's own bindings, for its ``@ref:`` aliases after the call:
        # with the helper's names left here, each of them was copied and the
        # original stayed on the stack.
        prev_local_bindings = self.local_bindings
        prev_span_outputs = self.span_outputs
        self.span_outputs = set()
        prev_origins = self.slot_origins
        self.slot_origins = dict(prev_origins)
        for n in hidden_names:
            self.slot_origins[n + hidden_suffix] = prev_origins.get(n, n)
        for n in own_names:
            self.slot_origins[n] = None
        yield self._lower_bindings_task(method.body, False)
        self.local_bindings = prev_local_bindings
        top_is_span_output = self._leaves_span_output()
        self.array_elements, self.array_lengths = caller_arrays
        self.live_at_end = prev_live_at_end
        self.in_inlined_helper = prev_in_inlined_helper
        self.declared_arm = prev_declared_arm
        self.outer_protected_refs = prev_protected

        # The last binding's result should be on top of the stack. It is
        # identified here, by position, before any renaming below.
        result_on_top = bool(method.body) and self.sm.depth() > 0 and \
            self.sm.peek_at_depth(0) == method.body[-1].name
        if self.slots_read_by_position:
            self._drop_helper_leftovers(caller_slots, result_on_top)
        self.span_outputs = prev_span_outputs
        self.slot_origins = prev_origins
        if result_on_top and top_is_span_output:
            self.span_outputs.add(binding_name)

        # X-0004 / X-0005: what the helper left below its result under a name
        # it hid from the caller (an unread parameter, an unread local) must
        # not answer the caller's later read of that name once the caller's
        # slots are back under their names. It is renamed to a name no source
        # identifier can spell; the epilogue still removes it as before.
        for d in range(1 if result_on_top else 0, self.sm.depth()):
            n = self.sm.peek_at_depth(d)
            if n in hidden_names:
                self.sm.rename_at_depth(d, f"{n}#{method.name}")

        # Rename the result to the calling binding name.
        if result_on_top:
            self.sm.pop()
            self.sm.push(binding_name)

        # The caller's hidden slots get their names back.
        for d in range(self.sm.depth()):
            n = self.sm.peek_at_depth(d)
            if n and n.endswith(hidden_suffix):
                self.sm.rename_at_depth(d, n[: len(n) - len(hidden_suffix)])

    def _hide_caller_slots(self, method: ANFMethod, arg_count: int) -> tuple[set[str], set[str], str]:
        """X-0004 / X-0005: rename, for the duration of an inlined helper's
        body, every CALLER slot whose name is also one of the helper's own
        names (its parameters, its bindings including temporaries and
        arm-local ones, its loops' iteration variables; see
        ``inlined_helper_names``).

        Private helpers are inlined into the caller's stack, and slots are
        found by name, shallowest first. While the two methods shared one
        namespace, a name of the helper could resolve to, consume, or "rebind"
        a caller slot: an arm-local ``let i`` of the helper was merged as a
        rebind of the caller's ``i`` and consumed it (X-0005), and after the
        call a helper slot left under its name (an unread parameter or local)
        answered the caller's later read (X-0004). Hiding the caller's slot
        removes the collision before the body is lowered instead of repairing
        it afterwards. This replaces the old ``__shadowed_`` renaming, which
        only covered the topmost caller slot named like a parameter.

        Exempt (still visible) unless the name is one of the helper's
        parameters: a name the helper reads from its caller's scope
        (``_helper_reads``, e.g. ``txPreimage``) and a contract property name,
        both of which the body has to find on the caller's side. The
        ``arg_count`` parameter slots on top are the helper's own and are never
        hidden.

        The hidden name is the original plus ``#@<level>``, where level is one
        more than the deepest level already on the stack, so a helper inlined
        inside another helper (or inside one of its arms, whose stack is a
        copy) can never confuse its hidden slots with the outer call's. Only
        names change: no opcode is emitted. With no shared name nothing is
        renamed. Mirrors ``hideCallerSlots`` in 05-stack-lower.ts.
        """
        helper_names = set(inlined_helper_names(method))
        params = {p.name for p in method.params}
        exempt = set(self._helper_reads(method)) | {p.name for p in self.properties}
        level = 0
        for d in range(self.sm.depth()):
            n = self.sm.peek_at_depth(d) or ""
            i = n.rfind("#@")
            if i >= 0 and n[i + 2:].isdigit():
                level = max(level, int(n[i + 2:]))
        suffix = f"#@{level + 1}"
        names: set[str] = set()
        for d in range(arg_count, self.sm.depth()):
            n = self.sm.peek_at_depth(d)
            if not n or n not in helper_names:
                continue
            if n not in params and n in exempt:
                continue
            self.sm.rename_at_depth(d, n + suffix)
            names.add(n)
        own = {n for n in helper_names if n in params or n not in exempt}
        return names, own, suffix

    # -----------------------------------------------------------------
    # if
    # -----------------------------------------------------------------

    def _lower_if_task(self, binding_name: str, cond: str,
                       then_bindings: list[ANFBinding], else_bindings: list[ANFBinding],
                       results: list[str],
                       binding_index: int, last_uses: dict[str, int],
                       terminal_assert: bool = False) -> _LowerTask:
        """``results`` is the ``if`` node's declared result slots, deepest
        first (see ``ANFValue.results``).  Empty for an ``if`` that carries at
        most one result, and then every path below behaves exactly as it did
        before the multi-result contract existed.
        """
        # The ANF wire format has no version field, and ``--ir`` / ``--ir-parity``
        # are documented surfaces that feed a checked-in ANF JSON straight into
        # this pass. An ANF produced BEFORE the multi-result node carries the
        # trailing ``__merge$`` block WITHOUT ``results`` -- back then the block
        # was a naming CONVENTION this pass recognised, and no tier recognises
        # it any more. It deserialises cleanly, the declared count is 0, and the
        # result count falls back to ``then_depth - parent_depth``, which counts
        # the arm's untrimmed block residue as results. Refuse it: the block can
        # only be emitted by ``_append_branch_results``, which only runs for an
        # ``if`` that declares ``results``. Emits no opcodes.
        if not results:
            for _b in list(then_bindings) + list(else_bindings):
                if _b.name.startswith(MERGED_LOCAL_TEMP_PREFIX):
                    raise ValueError(
                        f"ANF produced by a pre-multi-result compiler: the "
                        f"conditional's arm carries a '{MERGED_LOCAL_TEMP_PREFIX}' "
                        f"block but the node declares no results (binding "
                        f"'{_b.name}'). That block used to be a naming convention "
                        f"this pass inferred results from; it is now a declared "
                        f"contract, and no tier reads the convention any more. "
                        f"Recompile the source with the current compiler instead "
                        f"of reusing the stored ANF. binding='{binding_name}'."
                    )

        # Result slots are identified BY NAME -- two identically-named results
        # are indistinguishable, so the layout assertion would be satisfied by
        # coincidence while one value silently replaced the other. ANF lowering
        # refuses the source shape; this guards the ``--ir`` path, where the
        # list arrives as data.
        if len(results) > 1 and len(set(results)) != len(results):
            raise ValueError(
                f"Internal codegen error: the conditional declares duplicate "
                f"result names [{', '.join(results)}]. Result slots are matched "
                f"by name, so duplicates cannot be told apart and one value "
                f"would silently replace the other. binding='{binding_name}'."
            )

        # NEW-015: does an ARM read the condition again?
        #
        # ``last_uses`` is keyed by the index of the ENCLOSING binding, and
        # ``collect_refs`` deliberately recurses into ``then`` / ``else`` so an
        # arm-only ref is not dropped early. Both facts together mean an arm's
        # read of the condition lands on THIS binding's index --
        # indistinguishable from a ref used only as the condition.
        # ``_is_last_use`` then said "yes, consume it", ``bring_to_top`` ROLLed
        # the slot away, and the arm looked for a value that was no longer
        # there:
        #
        #     let f: boolean = c > 0n;
        #     assert(f ? c > 10n : !f);
        #     #  Value 'f' not found on stack (stack has 1 items: [c])
        #
        # Legal source, accepted by validate and typecheck, rejected here -- so
        # there was no diagnostic a developer could act on. It only ever bit
        # when the condition local was DEAD after the ``if``; one that stayed
        # live was already covered by the ``last_idx > binding_index`` rule
        # below, which is why the shape looked like it worked. ``&&`` / ``||``
        # desugar to this node, so ``f || !f`` routes through the same path.
        cond_read_in_arms = any(
            cond in collect_refs(b.value) for b in list(then_bindings) + list(else_bindings)
        )

        is_last = not cond_read_in_arms and self._is_last_use(cond, binding_index, last_uses)
        self.bring_to_top(cond, is_last)
        self.sm.pop()  # OP_IF consumes the condition

        # Identify parent-scope items still needed after this if-expression.
        protected_refs: set[str] = set()
        for ref, last_idx in last_uses.items():
            if last_idx > binding_index and self.sm.has(ref):
                protected_refs.add(ref)

        # A condition the arms re-read was PICKed just above, so the slot
        # survived OP_IF. Protect it for the same reason the merged-local block
        # below is protected: only ONE arm may hold the read, so letting that
        # arm consume the slot would leave the two arms at different depths over
        # a name the parent still models.
        if cond_read_in_arms and self.sm.has(cond):
            protected_refs.add(cond)

        # The K>=2 merged-local block reads every merged local in BOTH arms, and
        # that read is RECONCILIATION, not a use: it is what makes each arm
        # leave exactly K equally-named result slots for the N>=2 reconcile
        # below to adopt. So the merged locals must be copied, never consumed --
        # regardless of whether the ENCLOSING scope reads them again.
        #
        # ``_append_merged_local_results`` (ANF lowering) states that as its
        # premise: "pass 1 always COPIES ... because a local live after the
        # ``if`` is in ``outer_protected_refs``". Enclosing-scope liveness is
        # the wrong question, and the premise silently failed for every merged
        # local whose last enclosing use IS this ``if`` -- which is EVERY merged
        # local of an ``if`` in a loop body, since the body's last-use map ends
        # at the ``if`` itself.
        #
        # What happened then: pass 1 ROLLED instead of picking, the arm's stack
        # effect stopped being +K, the arms ended at different depths, phase 3
        # padded the shortfall with EMPTY pushes, the N-result layout check saw
        # an unnamed slot where it needed the merged name, and control fell
        # through to the single-slot fallback ``push(binding_name)`` -- ONE
        # stackMap name registered for K physical results, with ``acc``/``wacc``
        # still naming the dead pre-``if`` slots.
        # ``for (i<2) { if (i<5) { acc = acc + step; wacc = wacc + acc; } }``
        # with step = 3 produced wacc = 3 where the source says 9: silently in a
        # stateless contract, and as a permanently unspendable UTXO in a
        # stateful one.
        #
        # Byte-neutral for every program whose merged locals were already live
        # after the ``if``: those names are already protected above, which is
        # precisely why those programs compiled correctly.
        #
        # Now driven by the node's DECLARED results instead of by recognising a
        # trailing ``__merge$`` block, so an arm-written property is protected
        # on the same footing as a rebound local.
        for name in results:
            if self.sm.has(name):
                protected_refs.add(name)

        # F-0032: names an enclosing loop reads again although nothing after this
        # ``if`` in its body does, unless the rest of the body rebinds them.
        live_after = {n for n, last in self.live_at_end.items() if last <= binding_index}
        read_later = protected_refs | live_after
        arm_parent_counts = self.sm.name_counts()

        # Snapshot parent stackMap names before branches run
        pre_if_names = self.sm.named_slots()

        # Lower then-branch
        then_ctx = _LoweringContext(None, self.properties)
        then_ctx.sm = self.sm.clone()
        then_ctx.outer_protected_refs = protected_refs
        # R-010: branch arms lower in a FRESH context, so the contract-level
        # OP_CODESEPARATOR decision has to be carried in explicitly. Without
        # this a checkPreimage inside an if-branch emits a stray per-method
        # separator, which executes AFTER the script-level one and re-narrows
        # scriptCode.
        then_ctx.script_level_code_separator = self.script_level_code_separator
        # N-051: same reason as R-010 above. A fresh _LoweringContext starts
        # with an EMPTY private_methods map, so a method_call inside an arm
        # found no callee, _lower_method_call fell through to _lower_call, and
        # the helper lowered to a bare push — the arm silently computed a value
        # the source never asked for, and the callee body made no difference to
        # the bytes. Private helpers are source-level substitution
        # (spec/semantics.md §6.3), which stack lowering performs; an arm is not
        # a different scope for that.
        then_ctx.private_methods = self.private_methods
        then_ctx._helper_reads_memo = self._helper_reads_memo  # shared: one contract
        then_ctx._gss_consumable = self._gss_consumable  # F-0048
        # F-015 / issue #130: the arm's cloned stack carries the parent's
        # reserved ``__param_<name>`` slot for a param that shadows a mutable
        # property, so the arm must resolve ``load_param`` through the same
        # map. A fresh context starts with it EMPTY, and the arm then read the
        # same-named deserialized PROPERTY slot -- the stale on-chain state --
        # in place of the caller's witness argument.
        then_ctx.renamed_params = self.renamed_params
        # F-081: the same holds for array_literal metadata. An array declared
        # before the ``if`` is visible in the arm, and ``checkMultiSig(sigs,
        # pks)`` there needs its element refs; a fresh context has none and
        # failed with "array_literal metadata missing". Copied, so an arm-local
        # array does not leak out.
        then_ctx.array_elements = {k: list(v) for k, v in self.array_elements.items()}
        then_ctx.array_lengths = dict(self.array_lengths)
        then_ctx.inside_branch = True
        # F-0130: see _drop_rebind_predecessors. An ``if`` that declares
        # results trims its arms down to them, so its arms get the rule. An
        # ``if`` WITHOUT results nested in such an arm gets it too, against its
        # own parent's counts: whatever its arms leave behind flows straight
        # into the enclosing arm's trim, results of the enclosing ``if``
        # included. So does an ``if`` with an else-arm (issue #280): its arms
        # must leave the same slots, and only the arm with the loop holds the
        # extra copy. Every other ``if`` keeps its existing paths.
        declared_arm = (
            (arm_parent_counts, results)
            if (results or else_bindings or self.declared_arm is not None)
            and not terminal_assert
            and not self.in_inlined_helper
            else None
        )
        then_ctx.declared_arm = declared_arm
        then_ctx.in_inlined_helper = self.in_inlined_helper
        then_ctx.slots_read_by_position = self.slots_read_by_position
        then_ctx.helper_outputs = self.helper_outputs
        then_ctx.live_at_end = _last_rebinds(live_after, then_bindings)
        then_ctx.parent_counts = arm_parent_counts
        yield then_ctx._lower_bindings_task(then_bindings, terminal_assert, self.array_elements)

        then_ctx.drain_branch_private_residue(pre_if_names)

        if terminal_assert and then_ctx.sm.depth() > 1:
            excess = then_ctx.sm.depth() - 1
            for _ in range(excess):
                then_ctx.emit_op(StackOp(op="nip"))
                then_ctx.sm.remove_at_depth(1)
        # N-072: under a terminal assert the arm's one remaining slot is its
        # VERDICT, which nothing reads by name. It must not keep the name of the
        # parent local it asserted (`const x = a; if (c) { assert(x); } else
        # { assert(b); }`): phase 1 below would then see "the else-arm consumed
        # `x`, the then-arm did not", DROP the verdict to match, and phase 3 pad
        # the depth back with OP_0 -- an arm that always fails.
        if terminal_assert and then_ctx.sm.depth() >= 1:
            then_ctx.sm.pop()
            then_ctx.sm.push("")

        # Lower else-branch
        else_ctx = _LoweringContext(None, self.properties)
        else_ctx.sm = self.sm.clone()
        else_ctx.outer_protected_refs = protected_refs
        else_ctx.script_level_code_separator = self.script_level_code_separator
        else_ctx.private_methods = self.private_methods  # N-051, see then_ctx above
        else_ctx._helper_reads_memo = self._helper_reads_memo  # shared: one contract
        else_ctx._gss_consumable = self._gss_consumable  # F-0048
        else_ctx.renamed_params = self.renamed_params  # F-015, see then_ctx above
        # F-081, see then_ctx above
        else_ctx.array_elements = {k: list(v) for k, v in self.array_elements.items()}
        else_ctx.array_lengths = dict(self.array_lengths)
        else_ctx.inside_branch = True
        else_ctx.declared_arm = declared_arm  # F-0130, see then_ctx
        else_ctx.in_inlined_helper = self.in_inlined_helper
        else_ctx.slots_read_by_position = self.slots_read_by_position
        else_ctx.helper_outputs = self.helper_outputs
        else_ctx.live_at_end = _last_rebinds(live_after, else_bindings)
        else_ctx.parent_counts = arm_parent_counts
        yield else_ctx._lower_bindings_task(else_bindings, terminal_assert, self.array_elements)

        else_ctx.drain_branch_private_residue(pre_if_names)

        if terminal_assert and else_ctx.sm.depth() > 1:
            excess = else_ctx.sm.depth() - 1
            for _ in range(excess):
                else_ctx.emit_op(StackOp(op="nip"))
                else_ctx.sm.remove_at_depth(1)
        # N-072, see then_ctx above
        if terminal_assert and else_ctx.sm.depth() >= 1:
            else_ctx.sm.pop()
            else_ctx.sm.push("")

        if self.slots_read_by_position and not terminal_assert:
            self._refuse_unequal_span_effects(then_ctx, else_ctx)

        # Balance stack between branches so both end at the same depth.
        # When addOutput is inside an if-then with no else, the then-branch
        # consumes stack items and pushes a serialized output, while the
        # else-branch leaves the stack unchanged. Both must end at the same
        # depth for correct execution after OP_ENDIF.
        #
        # Fix: identify items consumed by the then-branch (present in parent
        # but gone after then). Emit targeted ROLL+DROP in the else-branch
        # to remove those same items, then push empty bytes as placeholder.
        # OP_CAT with empty bytes is identity (no-op for output hashing).
        # Phase 1: collect consumed names from both directions.
        #
        # NEW-018: counted by MULTIPLICITY, not by name-set membership.
        #
        # A parent stack legitimately holds the same name in more than one slot
        # -- a loop rebinding a local leaves one slot per unrolled iteration,
        # all named ``acc``, of which only the shallowest is ever read (the
        # model resolves a name to its shallowest slot). When an arm ROLLs that
        # live slot away, the name is STILL in the arm's name SET because the
        # dead residue slot beneath it carries the same name -- so the
        # set-difference this phase used to compute saw nothing consumed,
        # emitted no matching drop in the sibling, and left the two arms one
        # slot apart.
        #
        # Phase 3 then "fixed" the depth with an anonymous pad. A pad restores
        # the COUNT but not the POSITION: the arm that lost a slot from the
        # middle of the region gets a placeholder next to its result, while the
        # sibling still holds the real value in the original slot. The two arms
        # leave positionally different stacks, the parent adopts one of them,
        # and every slot the other arm holds below the result is off by one::
        #
        #     let acc = p; let wacc = 0n;
        #     for (...) for (...) { acc = acc + p; wacc = wacc + acc; }
        #     let br0 = 0n; const sib0 = p;
        #     if (p === 0n) { br0 = p; }
        #     assert((p >= 0n ? acc >= 0n : false) ? (br0 < sib0) : false);
        #
        # The inner conditional is the CONDITION of the outer one. Its then-arm
        # consumes the live ``acc``; the parent holds ``acc`` twice, so phase 1
        # missed it and the arms came back as ``[t . br0 sib0 ...]`` against
        # ``[t br0 sib0 acc ...]``. With p = 1 the source ACCEPTS and the AST
        # interpreter accepts; the script engines reject the spend with "The top
        # stack element must be truthy after script evaluation" -- an ordinary
        # contract deployed to a permanently unspendable UTXO. It needs no
        # ``&&``: a plain nested ternary reaches it, and ``a && b && c`` is
        # left-associative, so it is also what blocked the short-circuit desugar.
        #
        # Counting occurrences instead makes the sibling drop its matching slot,
        # both arms end at the same depth with the same layout, and no pad is
        # needed at all. Byte-neutral for every parent stack with no duplicated
        # name: for a name held once, "parent has 1, arm has 0" is exactly the
        # old ``n not in post_then_names``, and the drop depths are the same
        # list.
        pre_if_counts = self.sm.name_counts()
        then_counts = then_ctx.sm.name_counts()
        else_counts = else_ctx.sm.name_counts()
        consumed_names: list[str] = []
        else_consumed_names: list[str] = []
        for name, held in pre_if_counts.items():
            # An arm can also hold MORE copies of a name than the parent: two
            # conditionals in a row that rebind it leave a slot each. The sibling
            # then drops every copy beyond the ones the other arm still has, not one
            # per slot the other arm lost. The same number unless the arm has extras.
            in_then = then_counts.get(name, 0)
            in_else = else_counts.get(name, 0)
            if in_then < min(held, in_else):
                consumed_names.extend([name] * (in_else - in_then))
            elif in_else < min(held, in_then):
                else_consumed_names.extend([name] * (in_then - in_else))

        # F-0032: matching the arms drops the SHALLOWEST slot of the name in the
        # sibling, its live value. That is only right for a name nothing reads
        # again. Checked rather than assumed. Emits no opcodes.
        for name in consumed_names + else_consumed_names:
            if name in read_later:
                raise RuntimeError(
                    f"internal codegen error: one arm of the conditional gives up a "
                    f"slot of '{name}', which is read after it, so the other arm would "
                    f"lose the live value and keep an earlier copy. "
                    f"binding='{binding_name}'."
                )

        # Phase 2: perform ALL drops before any placeholder pushes.
        # This prevents double-placeholder when bilateral drops balance each other.
        if consumed_names:
            depths = else_ctx.sm.drop_depths_for(consumed_names)
            for depth in depths:
                if depth == 0:
                    else_ctx.emit_op(StackOp(op="drop"))
                    else_ctx.sm.pop()
                elif depth == 1:
                    else_ctx.emit_op(StackOp(op="nip"))
                    else_ctx.sm.remove_at_depth(1)
                else:
                    else_ctx.emit_op(StackOp(op="push", value=big_int_push(depth)))
                    else_ctx.sm.push("")
                    else_ctx.emit_op(StackOp(op="roll", depth=depth))
                    else_ctx.sm.pop()  # remove depth literal
                    rolled = else_ctx.sm.remove_at_depth(depth)
                    else_ctx.sm.push(rolled)
                    else_ctx.emit_op(StackOp(op="drop"))
                    else_ctx.sm.pop()
        if else_consumed_names:
            depths = then_ctx.sm.drop_depths_for(else_consumed_names)
            for depth in depths:
                if depth == 0:
                    then_ctx.emit_op(StackOp(op="drop"))
                    then_ctx.sm.pop()
                elif depth == 1:
                    then_ctx.emit_op(StackOp(op="nip"))
                    then_ctx.sm.remove_at_depth(1)
                else:
                    then_ctx.emit_op(StackOp(op="push", value=big_int_push(depth)))
                    then_ctx.sm.push("")
                    then_ctx.emit_op(StackOp(op="roll", depth=depth))
                    then_ctx.sm.pop()
                    rolled = then_ctx.sm.remove_at_depth(depth)
                    then_ctx.sm.push(rolled)
                    then_ctx.emit_op(StackOp(op="drop"))
                    then_ctx.sm.pop()

        # Issue #178: both arms now hold the same inherited slots, but not
        # necessarily in the parent's ORDER. Rebinding a local that is dead
        # after the ``if`` consumes its slot and pushes the new value on top
        # (``w = w - 1n`` turns ``[w k]`` into ``[k w]``); a nested ``if``
        # without ``else`` that rebinds a live local leaves the new value on top
        # of its neighbours. Everything below reads the arms by position and the
        # parent goes on modelling its own order, so a read of a moved slot on
        # that path took its neighbour's value.
        #
        # Roll each arm's inherited slots back into the parent's pre-``if``
        # order: the same contract the #149 ``sink_below`` repair keeps for
        # declared results, one layer earlier, so the parent's model of every
        # slot it does not adopt stays "the depth it recorded before the branch"
        # on every path. Emits nothing for an arm already in that order. Before
        # the result trim, which removes the slots just beneath the results and
        # so needs every inherited slot below them.
        inherited_order = then_ctx.parent_order(self.sm)
        else_inherited_order = else_ctx.parent_order(self.sm)
        if inherited_order != else_inherited_order:
            raise RuntimeError(
                "internal codegen error: the conditional's arms inherit different "
                f"parent slots ({inherited_order!r} after the then-arm, "
                f"{else_inherited_order!r} after the else-arm); "
                f"binding={binding_name!r}"
            )
        then_ctx.align_inherited_layout(self.sm, inherited_order)
        else_ctx.align_inherited_layout(self.sm, inherited_order)

        # Branch-merged locals: trim each arm down to exactly its K result slots.
        #
        # ANF lowering ends both arms with an identical K-binding block that
        # rebinds every merged local from a ``__merge$<i>`` temp (see
        # _append_merged_local_results). That block leaves the K live values on
        # top in the same canonical order in both arms — but BENEATH them each
        # arm still holds whatever its own body produced, and those differ per
        # arm, which is exactly what the N>=2 reconcile further down compares.
        # Everything beneath the K results is dead: the block copied each merged
        # local before rebinding it, and a branch-local binding is not visible
        # after the ``if``.
        #
        # Runs AFTER the phase-2 consumption drops, so both arms have given up
        # the same parent slots and share one base depth.
        #
        # NEW-018: counted by MULTIPLICITY, for the same reason phase 1 is.
        # Phase 1 now makes both arms give up the same slot of a name the parent
        # holds twice, so the base depth has to count that slot as given up too
        # -- otherwise ``target_depth`` is one too high, the trim below does
        # nothing, and the layout assertion fires on a well-formed program.
        n_declared = len(results)
        if n_declared >= 1:
            still_held_counts = then_ctx.sm.name_counts()
            consumed_from_parent = sum(
                max(0, held - still_held_counts.get(name, 0))
                for name, held in pre_if_counts.items()
            )
            target_depth = self.sm.depth() - consumed_from_parent + n_declared
            for arm_ctx in (then_ctx, else_ctx):
                while arm_ctx.sm.depth() > target_depth:
                    # X-0032: the trim assumes every slot beneath the results is
                    # dead. A local the arm reassigns only inside a NESTED
                    # conditional is not among `results`, its new value sits
                    # here and an earlier copy stays deeper; dropping it leaves
                    # every later read on the earlier copy. Refuse (emits no
                    # opcodes). Same rule as the TS reference.
                    doomed = arm_ctx.sm.peek_at_depth(n_declared)
                    if (
                        doomed
                        and doomed in read_later
                        and doomed not in results
                        and arm_ctx.sm.count(doomed) > 1
                    ):
                        raise RuntimeError(
                            f"conditional reassigns local '{doomed}' only inside a "
                            f"nested conditional of one arm, so '{doomed}' is not among "
                            f"the values the conditional merges and its new value would "
                            f"be discarded in favour of an earlier copy. Refusing rather "
                            f"than emit a script that checks the wrong value: also "
                            f"assign '{doomed}' directly in that arm, after the nested "
                            f"conditional."
                        )
                    arm_ctx.drop_slot_at_depth(n_declared)

            # The declared contract, checked rather than assumed: after the
            # trim, each arm's top N slots must BE the declared results, in the
            # declared order (``results[0]`` deepest).  ``_append_branch_results``
            # is what makes this true; if it ever stops being true the arms
            # disagree on layout, which is precisely the failure that produced
            # the 2026-08 miscompile family.  Emits no opcodes.
            for label, arm_ctx in (("then", then_ctx), ("else", else_ctx)):
                if arm_ctx.sm.depth() != target_depth:
                    raise RuntimeError(
                        "internal codegen error: branch result layout mismatch "
                        f"— the {label}-arm of the conditional ends at depth "
                        f"{arm_ctx.sm.depth()}, but its {n_declared} declared "
                        f"result(s) require depth {target_depth}; "
                        f"binding={binding_name!r}"
                    )
                for i in range(n_declared):
                    want = results[n_declared - 1 - i]
                    got = arm_ctx.sm.peek_at_depth(i)
                    if got != want:
                        raise RuntimeError(
                            "internal codegen error: branch result layout "
                            f"mismatch — the {label}-arm of the conditional "
                            f"holds {got!r} where the node declares {want!r} "
                            f"(slot {n_declared - 1 - i} of "
                            f"[{', '.join(results)}]); every later operand "
                            "would resolve to the wrong slot; "
                            f"binding={binding_name!r}"
                        )

        # Besides its value, an arm can leave unread locals of a private method
        # called there: the last one is on top when the method returns nothing,
        # and one named like a leftover of an earlier call is not drained. When
        # the arms leave different ones, phase 3 or the depth check after
        # OP_ENDIF refuses, so drop them. The value is the slot named like the
        # arm's last binding. When only one arm has one, the conditional has no
        # value: drop that slot too. A slot of a property is state, which no use
        # list names: leave it to the checks.
        if (
            n_declared == 0 and not terminal_assert and not self.slots_read_by_position
            and then_bindings and else_bindings
        ):
            arm_counts = then_ctx.sm.name_counts()
            base = self.sm.depth() - sum(
                max(0, held - arm_counts.get(name, 0)) for name, held in pre_if_counts.items()
            )
            a, b = (
                [c.sm.peek_at_depth(d) or "" for d in range(c.sm.depth() - base)]
                for c in (then_ctx, else_ctx)
            )
            differ = len(a) != len(b) or (len(a) >= 2 and ("" in a or a != b))
            keep = 1 if a[:1] == [then_bindings[-1].name] and b[:1] == [else_bindings[-1].name] else 0
            if (
                differ and (keep == 1 or binding_name not in last_uses)
                and not any(
                    n and (n in read_later or any(p.name == n for p in self.properties))
                    for n in a[keep:] + b[keep:]
                )
            ):
                for arm_ctx in (then_ctx, else_ctx):
                    while arm_ctx.sm.depth() > base + keep:
                        arm_ctx.drop_slot_at_depth(keep)

        # Phase 3: depth-balance reconciliation after ALL drops.
        #
        # Compensate the FULL depth difference between the branches — NOT just a
        # single item. A conditional write of N state fields leaves N result
        # values on the then-branch, so the (empty) else-branch must preserve N
        # old values. Issue #99 Bug 1: the previous single-shot check only
        # balanced a 1-item difference, leaving N>=2 conditional writes
        # imbalanced by (N-1) and the update branch unspendable.
        while then_ctx.sm.depth() > else_ctx.sm.depth():
            result_depth = then_ctx.sm.depth() - else_ctx.sm.depth() - 1
            then_name = then_ctx.sm.peek_at_depth(result_depth)
            if (not else_bindings and then_name
                    and else_ctx.sm.has(then_name)):
                var_depth = else_ctx.sm.find_depth(then_name)
                if var_depth == 0:
                    else_ctx.emit_op(StackOp(op="dup"))
                else:
                    else_ctx.emit_op(StackOp(op="push", value=big_int_push(var_depth)))
                    else_ctx.sm.push("")
                    else_ctx.emit_op(StackOp(op="pick", depth=var_depth))
                    else_ctx.sm.pop()
                else_ctx.sm.push(then_name)
            else:
                # N-262: padding an EMPTY else arm is the legitimate #99
                # fallback; padding a NON-EMPTY one writes a placeholder the
                # post-ENDIF code reads as a value.  Same sentence as Go's
                # R-161 guard.
                if else_bindings:
                    raise RuntimeError(
                        "internal codegen error: conditional needs "
                        f"{then_ctx.sm.depth() - else_ctx.sm.depth()} placeholder push(es) "
                        "to balance a NON-EMPTY else arm (then depth "
                        f"{then_ctx.sm.depth()} != else depth {else_ctx.sm.depth()}); an "
                        "empty push there becomes a value the post-ENDIF code reads (see "
                        "GitHub issue #99 and the OP_0-in-the-taken-arm shape); "
                        f'binding="{binding_name}"'
                    )
                else_ctx.emit_op(StackOp(op="push", value=PushValue(kind="bytes", bytes_val=b"")))
                else_ctx.sm.push("")
        while else_ctx.sm.depth() > then_ctx.sm.depth():
            if then_bindings:
                raise RuntimeError(
                    "internal codegen error: conditional needs "
                    f"{else_ctx.sm.depth() - then_ctx.sm.depth()} placeholder push(es) "
                    "to balance a NON-EMPTY then arm (else depth "
                    f"{else_ctx.sm.depth()} != then depth {then_ctx.sm.depth()}); "
                    f'binding="{binding_name}"'
                )
            then_ctx.emit_op(StackOp(op="push", value=PushValue(kind="bytes", bytes_val=b"")))
            then_ctx.sm.push("")

        # Layer B — branch-balance invariant (#99 Bug 1 guard). After
        # reconciliation the two arms of an OP_IF/OP_ELSE MUST leave the stack at
        # identical depth; otherwise the post-ENDIF code (generated against a
        # single assumed depth) is only correct for the branch the spender does
        # not take, producing a silently-unspendable script.
        if then_ctx.sm.depth() != else_ctx.sm.depth():
            raise RuntimeError(
                "internal codegen error: conditional emitted stack-imbalanced "
                f"branches (then depth {then_ctx.sm.depth()} != else depth "
                f"{else_ctx.sm.depth()}); would produce an unspendable script "
                f"(see GitHub issue #99); binding={binding_name!r}"
            )

        # Layer D: equal depth is not enough, the arms must agree slot by slot
        # on every name the parent can read after OP_ENDIF. A slot only one arm
        # names is skipped: a phase-3 placeholder, or the ``if``'s own value,
        # which each arm binds under its own temporary. Two different parent
        # names at the same depth mean one path reads its neighbour's value
        # (#178). Emits no opcodes.
        for d in range(then_ctx.sm.depth()):
            tn = then_ctx.sm.peek_at_depth(d)
            en = else_ctx.sm.peek_at_depth(d)
            if tn and en and tn != en and tn in pre_if_names and en in pre_if_names:
                raise RuntimeError(
                    "internal codegen error: conditional arms leave different "
                    f"stack layouts (depth {d} holds {tn!r} after the then-arm and "
                    f"{en!r} after the else-arm), so every later read of either "
                    "slot would take the wrong value on one path (see GitHub "
                    f"issue #178); binding={binding_name!r}"
                )

        # NEW-018 needs the arms' post-branch name MULTISET. Snapshotted here
        # because the arms' op lists are consumed immediately after this point.
        post_branch_counts = then_ctx.sm.name_counts()

        then_ops = then_ctx.ops
        else_ops = else_ctx.ops

        if_op = StackOp(op="if", then=then_ops)
        if else_ops:
            if_op.else_ops = else_ops
        self.emit_op(if_op)

        # Physical slots this method drops AFTER OP_ENDIF, while reconciling the
        # parent stackMap against the arms' results.  Counted because the
        # invariant at the end of lower_if cannot compare the two depths
        # directly: the post-ENDIF reconcile legitimately ROLL/DROPs stale slots
        # out from under the results, so those drops have to be added back
        # before comparing.
        post_endif_drops = 0

        # Reconcile parent stackMap: remove items consumed by the branches.
        #
        # NEW-018: counted by MULTIPLICITY, for the same reason phase 1 is. When
        # the arms consume the live slot of a name the parent holds twice, the
        # parent must give up one slot too -- the set test kept both, so the
        # parent modelled one more slot than the arms physically left and the
        # adopt below saw ``arm_depth == parent_depth`` and pushed nothing.
        for name, held in pre_if_counts.items():
            excess = held - post_branch_counts.get(name, 0)
            while excess > 0 and self.sm.has(name):
                self.sm.remove_at_depth(self.sm.find_depth(name))
                excess -= 1

        # #178: what the parent still models is exactly the slots both arms
        # inherited, and the arms were rolled into the parent's order above.
        # Checked rather than assumed. Emits no opcodes.
        modelled = [n for n in self.sm.slots if n]
        if modelled != inherited_order:
            raise RuntimeError(
                f"internal codegen error: after OP_ENDIF the parent models "
                f"{modelled!r} but both arms leave their inherited slots as "
                f"{inherited_order!r}; binding={binding_name!r}"
            )

        # C27: the N>=2 result reconcile below also applies when the else-branch
        # is PRESENT and BOTH arms wrote the same N mutable fields (e.g. each
        # branch runs `this.a = ...; this.b = ...`). This is the else-present
        # twin of the empty-else fix (#99 Bug 1). Without it, lower_if falls
        # through to `push(binding_name)` further down — registering ONE stackMap
        # name for N physical results — so the state serialization emits against
        # the wrong slot (OP_NUM2BIN on a byte string) and the continuation is
        # unspendable (a funds-safety bug). Only fire when both arms leave the
        # identical top-N property names in the identical order, so a single
        # post-ENDIF reconcile is valid regardless of which branch the spender
        # takes. The single-field same-property case (N==1, "turn flip") is
        # unaffected — it still takes the dedicated path below. An empty slot
        # name ("") is treated as "not a match".
        n_results = then_ctx.sm.depth() - self.sm.depth()
        else_matches_then_n_result_layout = (
            len(else_bindings) > 0
            and n_results >= 2
            and else_ctx.sm.depth() - self.sm.depth() == n_results
            and all(
                then_ctx.sm.peek_at_depth(i) != ""
                and then_ctx.sm.peek_at_depth(i) == else_ctx.sm.peek_at_depth(i)
                for i in range(n_results)
            )
        )

        # X-0032, zero-result route: the fallback below registers the arms'
        # top slot under the `if`'s own name. When that slot is a local an arm
        # reassigned only inside a nested conditional, the parent keeps the
        # earlier copy under the local's name and every later read takes it.
        # Refuse (emits no opcodes). Same rule as the TS reference.
        def refuse_stale_fallback_adopt() -> None:
            for arm_ctx in (then_ctx, else_ctx):
                top = arm_ctx.sm.peek_at_depth(0) if arm_ctx.sm.depth() > 0 else None
                if (
                    top
                    and top != binding_name
                    and top in read_later
                    and self.sm.has(top)
                ):
                    raise RuntimeError(
                        f"conditional reassigns local '{top}' only inside a "
                        f"nested conditional of one arm, so '{top}' is not among "
                        f"the values the conditional merges and its new value would "
                        f"be discarded in favour of an earlier copy. Refusing rather "
                        f"than emit a script that checks the wrong value: also "
                        f"assign '{top}' directly in that arm, after the nested "
                        f"conditional."
                    )

        # The if expression may produce a result value on top.
        if n_declared >= 1:
            # DECLARED RESULTS.  Both arms were normalised by
            # ``_append_branch_results`` and the layout check above proved they
            # hold exactly ``results``, so the parent adopts them BY THE
            # DECLARED ORDER -- no counting of trailing ``__merge$`` bindings,
            # no comparison of arm depths, no inference of which names are still
            # live.  ``results[0]`` is the deepest slot, matching the order pass
            # 2 of the normalisation rebound them in.
            #
            # Then each parent slot the block shadows (the pre-``if`` binding of
            # a merged local, the stale value of a written property) is
            # physically rolled out from under the results, exactly as the
            # pre-existing N>=2 reconcile did -- which is why the four
            # ``__merge$`` goldens keep their bytes.
            for name in results:
                self.sm.push(name)
            # How far below the result block the deepest stale slot sat.
            # Adopting a result puts it ON TOP, but its pre-``if`` binding lived
            # at depth ``d``, i.e. BENEATH the ``d - n_declared`` slots in
            # between.  Removing the stale copy does not reorder those
            # in-between slots, so after the loop the adopted result has crossed
            # them: the layout is rotated even though the NAME SET and the DEPTH
            # are both unchanged.  That is invisible to the reconcile's name-set
            # check and to Layer C's depth check, and it is the whole of issue
            # #149 -- see ``sink_below`` below.
            sink_below = 0
            for i in range(n_declared - 1, -1, -1):
                name = results[i]
                d = n_declared
                while d < self.sm.depth():
                    if self.sm.peek_at_depth(d) == name:
                        self.emit_op(StackOp(op="push", value=big_int_push(d)))
                        self.sm.push("")
                        self.emit_op(StackOp(op="roll", depth=d))
                        self.sm.pop()
                        rolled = self.sm.remove_at_depth(d)
                        self.sm.push(rolled)
                        self.emit_op(StackOp(op="drop"))
                        self.sm.pop()
                        post_endif_drops += 1
                        crossed = d - n_declared
                        if crossed < sink_below:
                            sink_below -= 1
                        else:
                            sink_below = crossed
                        break
                    d += 1

            # Restore the inherited layout: sink the whole result block back
            # under the ``sink_below`` slots it just crossed, so BOTH paths of
            # the enclosing ``if`` leave the same slot order and every
            # post-OP_ENDIF read resolves against the layout it was generated
            # for.  Rolling the deepest item of the ``n_declared + sink_below``
            # window to the top, ``sink_below`` times, lifts those slots back
            # above the results while preserving their own relative order.
            # Applied unconditionally, NOT gated on this ``if``'s own else.  The
            # asymmetry that makes #149 unspendable belongs to the ENCLOSING
            # ``if`` (whose fall-through path keeps the pre-``if`` layout), and
            # ``lower_if`` has no view of its parent here.  Gating on
            # ``not else_bindings`` was measured and is WRONG: the #149 inner
            # ``if`` has a real else, so the gate disables the repair exactly
            # where it is needed.  Restoring the pre-``if`` order unconditionally
            # keeps the parent's own model -- names at the depths it recorded
            # before the branch -- true on every path.
            if sink_below > 0:
                window_size = n_declared + sink_below
                # F-0031: the lift is only sound for slots the results do not shadow.
                # `x = x + 1n` copies `x` when the name is read again later, so the
                # previous value stays behind as a dead slot still NAMED `x`. Lifted
                # above the adopted result `x` it would win every later read. Leave the
                # results on top then: the stack map already describes that layout, and
                # an enclosing arm rolls its inherited slots back into its parent's
                # order itself (#178).
                result_shadowed = any(
                    self.sm.peek_at_depth(d) in results
                    for d in range(n_declared, window_size)
                )
                lifts = 0 if result_shadowed else sink_below
                for _j in range(lifts):
                    self.emit_op(
                        StackOp(op="push", value=big_int_push(window_size - 1))
                    )
                    self.sm.push("")
                    self.emit_op(StackOp(op="roll", depth=window_size - 1))
                    self.sm.pop()
                    lifted = self.sm.remove_at_depth(window_size - 1)
                    self.sm.push(lifted)
        elif (then_ctx.sm.depth() > self.sm.depth()
                and n_results >= 2
                and (not else_bindings or else_matches_then_n_result_layout)):
            # #99 Bug 1: a conditional write of N>=2 state fields leaves N result
            # values on top (new values if taken, preserved old values if
            # skipped). Record the N results in their on-stack order, then
            # physically remove the N stale old property values beneath them.
            result_count = then_ctx.sm.depth() - self.sm.depth()
            for i in range(result_count - 1, -1, -1):
                name = then_ctx.sm.peek_at_depth(i) or binding_name
                self.sm.push(name)
            result_names = [self.sm.peek_at_depth(i) for i in range(result_count)]
            for name in result_names:
                if not name:
                    continue
                d = result_count
                while d < self.sm.depth():
                    if self.sm.peek_at_depth(d) == name:
                        self.emit_op(StackOp(op="push", value=big_int_push(d)))
                        self.sm.push("")
                        self.emit_op(StackOp(op="roll", depth=d))
                        self.sm.pop()
                        rolled = self.sm.remove_at_depth(d)
                        self.sm.push(rolled)
                        self.emit_op(StackOp(op="drop"))
                        self.sm.pop()
                        post_endif_drops += 1
                        break
                    d += 1
        elif then_ctx.sm.depth() > self.sm.depth():
            then_top = then_ctx.sm.peek_at_depth(0)
            else_top = else_ctx.sm.peek_at_depth(0) if else_ctx.sm.depth() > 0 else ""
            is_property = any(p.name == then_top for p in self.properties)
            if (is_property and then_top and then_top == else_top
                    and then_top != binding_name and self.sm.has(then_top)):
                # Both branches did update_prop for the same property
                self.sm.push(then_top)
                for d in range(1, self.sm.depth()):
                    if self.sm.peek_at_depth(d) == then_top:
                        if d == 1:
                            self.emit_op(StackOp(op="nip"))
                            self.sm.remove_at_depth(1)
                        else:
                            self.emit_op(StackOp(op="push", value=big_int_push(d)))
                            self.sm.push("")
                            self.emit_op(StackOp(op="roll", depth=d))
                            self.sm.pop()
                            rolled = self.sm.remove_at_depth(d)
                            self.sm.push(rolled)
                            self.emit_op(StackOp(op="drop"))
                            self.sm.pop()
                        post_endif_drops += 1
                        break
            elif (then_top and not is_property and len(else_bindings) == 0
                    and then_top != binding_name and self.sm.has(then_top)):
                # If-without-else: then-branch reassigned a local variable that
                # was PICKed (outer-protected), leaving a stale copy on the stack.
                # Push the local name and remove the stale entry.
                self.sm.push(then_top)
                for d in range(1, self.sm.depth()):
                    if self.sm.peek_at_depth(d) == then_top:
                        if d == 1:
                            self.emit_op(StackOp(op="nip"))
                            self.sm.remove_at_depth(1)
                        else:
                            self.emit_op(StackOp(op="push", value=big_int_push(d)))
                            self.sm.push("")
                            self.emit_op(StackOp(op="roll", depth=d))
                            self.sm.pop()
                            rolled = self.sm.remove_at_depth(d)
                            self.sm.push(rolled)
                            self.emit_op(StackOp(op="drop"))
                            self.sm.pop()
                        post_endif_drops += 1
                        break
            else:
                refuse_stale_fallback_adopt()
                self.sm.push(binding_name)
        elif else_ctx.sm.depth() > self.sm.depth():
            refuse_stale_fallback_adopt()
            self.sm.push(binding_name)
        else:
            pass  # Void if — don't push phantom

        # Layer C — branch result-depth invariant.
        #
        # The stackMap is the compiler's ONLY model of the stack, so a stackMap
        # that names FEWER slots than the arms physically left is not detectable
        # anywhere downstream: every later operand silently resolves N slots
        # off.  That single failure mode produced the whole 2026-08 branch/loop
        # miscompile family -- wrong-but-accepted state continuations at best,
        # and scripts the interpreter rejects outright (locked funds) at worst.
        #
        # What must hold when lower_if returns: the parent stackMap describes
        # exactly the physical stack.  Both arms ended at arm_depth (the
        # branch-balance guard above proves they agree), OP_ENDIF changes
        # nothing, and the only physical effect after it is the
        # post_endif_drops stale-slot drops the reconcile emitted.  So:
        #
        #     self.sm.depth() + post_endif_drops == arm_depth
        #
        # The naive self.sm.depth() == arm_depth is WRONG -- the reconcile
        # legitimately ROLL/DROPs stale slots out from under the results, which
        # is exactly what post_endif_drops counts.
        #
        # A failure here is always a codegen bug, never a user error.  Emits no
        # opcodes: byte-neutral by construction.  Same genre as the
        # branch-balance guard (#99), added for the same reason.
        arm_depth = then_ctx.sm.depth()
        if self.sm.depth() + post_endif_drops != arm_depth:
            raise RuntimeError(
                "internal codegen error: branch result depth mismatch — the "
                "parent stack model does not describe the physical stack after "
                f"OP_ENDIF (stackMap depth {self.sm.depth()} + "
                f"{post_endif_drops} post-ENDIF drop(s) != arm depth "
                f"{arm_depth}); the arms leave "
                f"{arm_depth - self.sm.depth() - post_endif_drops} more "
                "physical slot(s) than the compiler recorded, so every later "
                "operand would resolve to the wrong slot and the script would "
                f"be wrong or unspendable; binding={binding_name!r}"
            )

        if self.sm.depth() > 0 and self.sm.peek_at_depth(0) == binding_name and (
            then_ctx._leaves_span_output() or else_ctx._leaves_span_output()
        ):
            self.span_outputs.add(binding_name)

        self._track_depth()

        if then_ctx.max_depth > self.max_depth:
            self.max_depth = then_ctx.max_depth
        if else_ctx.max_depth > self.max_depth:
            self.max_depth = else_ctx.max_depth

    # -----------------------------------------------------------------
    # loop
    # -----------------------------------------------------------------

    def _lower_loop_task(self, binding_name: str, count: int,
                         body: list[ANFBinding], iter_var: str,
                         start: Optional[int] = None, step: Optional[int] = None,
                         loop_binding_index: Optional[int] = None,
                         enclosing_last_uses: Optional[dict[str, int]] = None) -> _LowerTask:
        # Iterator start value and step direction (issue #121). Older ANF
        # payloads without start/step describe zero-start counting-up loops.
        start_val = start if start is not None else 0
        step_val = step if step is not None else 1
        # Collect body binding names
        body_binding_names: dict[str, bool] = {b.name: True for b in body}

        # Names (re)defined anywhere inside the loop body, nested branches
        # included. A name the body itself binds is NOT an outer ref --
        # reassigned locals (e.g. `off = off + ...` inside an if) flow through
        # _lower_if's branch-reassignment reconciliation, not through
        # protection here.
        deep_body_binding_names = collect_deep_binding_names(body)

        # Collect ALL outer-scope refs used anywhere in the body -- including
        # refs that only occur inside nested if-branches (collect_refs
        # recurses). The previous top-level-only scan missed nested references:
        # a const defined before the loop and referenced only inside an
        # if-branch was consumed by the first iteration, making iteration 2
        # fail with "Value 'X' not found on stack".
        outer_refs: set[str] = set()
        for b in body:
            for ref in collect_refs(b.value):
                if ref != iter_var and ref not in deep_body_binding_names:
                    outer_refs.add(ref)
        # An inlined helper's caller-scope reads are outer refs of the body
        # too (see _extend_last_uses_for_helpers): the next iteration reads them.
        helper_uses: dict[str, int] = {}
        self._extend_last_uses_for_helpers(body, helper_uses)
        for ref in helper_uses:
            if ref != iter_var and ref not in deep_body_binding_names:
                outer_refs.add(ref)

        # A local the body REBINDS and then READS AGAIN in the same iteration
        # is carried across iterations through the rebound slot, so it must
        # survive the body exactly like an outer ref. deep_body_binding_names
        # above excludes it precisely because the body binds it -- which is
        # what made the updated value consumable. See
        # collect_loop_carried_rebinds.
        for ref in collect_loop_carried_rebinds(body):
            if ref != iter_var:
                outer_refs.add(ref)

        # F-0032: the body's rebound locals whose value is still read once a lap
        # ends, by the next lap (``live_mid``) or after the last one
        # (``live_final``). What the enclosing scope reads is asked precisely: a
        # read that comes after a rebinding there does not see this loop's value.
        flow = _name_flow(body)
        enclosing = self.current_body
        after = _name_flow(enclosing[(loop_binding_index if loop_binding_index is not None else -1) + 1:])
        live_mid: set[str] = set()
        live_final: set[str] = set()
        for n in deep_body_binding_names:
            if n == iter_var:
                continue
            read_after_loop = n in after.read_first or (
                n not in after.always_bound
                and (
                    n in self.live_at_end
                    or (enclosing_last_uses or {}).get(n, -1) >= len(enclosing)
                )
            )
            if read_after_loop:
                live_final.add(n)
            if read_after_loop or n in flow.read_first:
                live_mid.add(n)
        end_of_mid_lap = _last_rebinds(live_mid, body)
        end_of_final_lap = _last_rebinds(live_final, body)
        reaching = _last_reads_reaching_end(body)
        # A name ``collect_loop_carried_rebinds`` already protects keeps the slot
        # each rebinding shadows, as it always did. For the others the superseded
        # slot is dropped at the rebinding, so that a later ``if`` cannot pick a
        # stale copy. An arm goes on holding the name as often as its parent
        # does: the reconcile in ``_lower_if_task`` counts same-named slots.
        drop_superseded = {
            n: max(1, self.parent_counts.get(n, 0))
            for n in reaching
            if n not in outer_refs
            and (n in live_final or (count > 1 and n in live_mid))
        }

        # F-081: an outer array_literal binding is metadata only -- its
        # ELEMENTS are the stack slots. Protecting the array name protects
        # nothing, so the first iteration consumed the elements and the second
        # failed with "value 't0' not found on stack". Protect the elements
        # themselves.
        outer_arrays = {k: list(v) for k, v in self.array_elements.items()}
        for ref in list(outer_refs):
            outer_refs.update(outer_arrays.get(ref, []))

        # Temporarily extend localBindings with body binding names
        prev_local_bindings = self.local_bindings
        new_local_bindings = dict(prev_local_bindings)
        new_local_bindings.update(body_binding_names)
        self.local_bindings = new_local_bindings

        for i in range(count):
            # Push the iteration variable value (in case the loop body uses it).
            # Iteration ``i`` binds ``start + i*step`` (issue #121); zero-start
            # counting-up loops (start=0, step=1) reduce to ``i``, preserving
            # the historical byte-for-byte lowering.
            # F-0165: slots already carrying the iterator's name belong to an
            # enclosing scope (an inlined helper's loop named like a caller local).
            shadowed = self.sm.count(iter_var)
            self.emit_op(StackOp(op="push", value=big_int_push(start_val + i * step_val)))
            self.sm.push(iter_var)

            last_uses = compute_last_uses(body, outer_arrays)
            self._extend_last_uses_for_helpers(body, last_uses)

            # Prevent outer-scope refs from being consumed by setting their
            # last-use beyond any body binding index:
            #  - in non-final iterations: always (the next iteration re-reads
            #    them);
            #  - in the FINAL iteration: when the enclosing scope still
            #    references them AFTER the loop. Previously the final iteration
            #    consumed every outer ref at its last body use, so a method
            #    param (or const) referenced after the loop was gone from the
            #    stack and was silently lowered to an OP_0/empty push --
            #    compilation succeeded, the env-based interpreter passed, but
            #    the emitted Script failed at runtime (silent interpreter <->
            #    Script divergence).
            is_final_iteration = i == count - 1
            for ref_name in outer_refs:
                used_after_loop = (
                    enclosing_last_uses is not None
                    and loop_binding_index is not None
                    and enclosing_last_uses.get(ref_name, -1) > loop_binding_index
                )
                if (not is_final_iteration) or used_after_loop:
                    last_uses[ref_name] = len(body)
            live = live_final if is_final_iteration else live_mid
            for n in reaching & live:
                last_uses[n] = len(body)
            prev_live_at_end = self.live_at_end
            self.live_at_end = end_of_final_lap if is_final_iteration else end_of_mid_lap

            # F-259: each body binding's ops carry that binding's own location
            # (a binding without one keeps the loop's). The iteration-variable
            # push above and the cleanup below stay on the loop's location.
            loop_loc = self.current_source_loc
            for j, binding in enumerate(body):
                if binding.source_loc is not None:
                    self.current_source_loc = binding.source_loc
                self.current_body = body
                yield self._lower_binding_task(binding, j, last_uses)
                self._refuse_unread_result(binding, last_uses)
                self._drop_rebind_predecessors(binding.name)  # F-0130
                if binding.name in drop_superseded:  # F-0032
                    self._drop_superseded_slots(binding.name, drop_superseded[binding.name])
                self.current_source_loc = loop_loc
            self.live_at_end = prev_live_at_end

            # Clean up the iteration variable if it was not consumed
            #
            # R-186 / R-292: it is not always on TOP when that happens. A body
            # whose last binding LEAVES a value -- the accumulator
            # `sum = sum + x`, which rebinds `sum` in place and ends holding it
            # -- buries the iteration variable one slot down. Dropping only at
            # depth 0 left one slot behind per iteration, until the leak alone
            # crossed MAX_STACK_DEPTH and the compiler refused a contract with a
            # working set of three. Removing it wherever it sits is the same
            # operation drain_branch_private_residue performs, spelled the same
            # way.
            #
            # F-0165: inside an inlined helper, only when the body left the
            # iterator's OWN slot. A name lookup alone also finds an enclosing
            # slot of the same name -- the caller's local -- and dropped it
            # once the body had consumed the iterator. The iterator is pushed
            # above every such slot and every lookup of the name resolves to it
            # while it lives, so when the count exceeds `shadowed` the
            # shallowest match is the iterator. With no collision `shadowed` is
            # 0: the old condition. Outside a helper the name test is kept as
            # it was: the frontend alpha-renames a same-method collision
            # (N-046), so only hand-built --ir reaches one, and its pinned
            # bytes (F-0092) stay put.
            if self.in_inlined_helper:
                own_slot_left = self.sm.count(iter_var) > shadowed
            else:
                own_slot_left = self.sm.has(iter_var)
            if own_slot_left:
                depth = self.sm.find_depth(iter_var)
                if depth == 0:
                    self.emit_op(StackOp(op="drop"))
                    self.sm.pop()
                elif depth == 1:
                    self.emit_op(StackOp(op="nip"))
                    self.sm.remove_at_depth(1)
                else:
                    self.emit_op(StackOp(op="push", value=big_int_push(depth)))
                    self.sm.push("")
                    self.emit_op(StackOp(op="roll", depth=depth))
                    self.sm.pop()
                    rolled = self.sm.remove_at_depth(depth)
                    self.sm.push(rolled)
                    self.emit_op(StackOp(op="drop"))
                    self.sm.pop()

        # Restore localBindings
        self.local_bindings = prev_local_bindings

        # NOTE: loops are statements, not expressions -- they don't produce a
        # physical stack value.  Do NOT push a dummy stackMap entry.
        _ = binding_name
        self._track_depth()

    # -----------------------------------------------------------------
    # assert
    # -----------------------------------------------------------------

    def _lower_assert(self, value_ref: str, binding_index: int,
                      last_uses: dict[str, int], terminal: bool) -> None:
        is_last = self._is_last_use(value_ref, binding_index, last_uses)
        self.bring_to_top(value_ref, is_last)
        if terminal:
            # Terminal assert: leave value on stack for Bitcoin Script's
            # final truthiness check.
            pass
        else:
            self.sm.pop()
            self.emit_op(StackOp(op="opcode", code="OP_VERIFY"))
        self._track_depth()

    # -----------------------------------------------------------------
    # update_prop
    # -----------------------------------------------------------------

    def _lower_update_prop(self, prop_name: str, value_ref: str,
                           binding_index: int, last_uses: dict[str, int]) -> None:
        is_last = self._is_last_use(value_ref, binding_index, last_uses)
        self.bring_to_top(value_ref, is_last)
        self.sm.pop()
        self.sm.push(prop_name)

        # When NOT inside an if-branch, remove the old property entry from
        # the stack. After liftBranchUpdateProps transforms conditional
        # property updates into flat if-expressions + top-level update_prop,
        # the old value is dead and must be removed to keep stack depth correct.
        # Inside branches, the old value is kept for lower_if's same-property
        # detection to handle correctly.
        if not self.inside_branch:
            for d in range(1, self.sm.depth()):
                if self.sm.peek_at_depth(d) == prop_name:
                    if d == 1:
                        self.emit_op(StackOp(op="nip"))
                        self.sm.remove_at_depth(1)
                    else:
                        self.emit_op(StackOp(op="push", value=big_int_push(d)))
                        self.sm.push("")
                        self.emit_op(StackOp(op="roll", depth=d))
                        self.sm.pop()
                        rolled = self.sm.remove_at_depth(d)
                        self.sm.push(rolled)
                        self.emit_op(StackOp(op="drop"))
                        self.sm.pop()
                    break

        self._track_depth()

    # -----------------------------------------------------------------
    # get_state_script
    # -----------------------------------------------------------------

    def _lower_get_state_script(self, binding_name: str, value=None) -> None:
        state_props = [p for p in self.properties if not p.readonly]

        if not state_props:
            self.emit_op(StackOp(op="push", value=PushValue(kind="bytes", bytes_val=b"")))
            self.sm.push(binding_name)
            return

        # F-0048: a slot is consumed only when nothing after this call reads
        # the property. That always holds for the auto-injected continuation
        # (the last reader), so its bytes are unchanged; a user call followed
        # by a read copies, or every later read fell back to the deploy-time
        # placeholder and the continuation to a literal 0.
        consumable = self._gss_consumable.get(id(value), frozenset()) if value is not None else frozenset()
        first = True
        for prop in state_props:
            if self.sm.has(prop.name):
                self.bring_to_top(prop.name, prop.name in consumable)
            elif prop.initial_value is not None:
                self._push_property_value(prop.initial_value, prop.name)
                self.sm.push("")
            else:
                self.emit_op(StackOp(op="push", value=big_int_push(0)))
                self.sm.push("")

            # N-045: a fixed-width byte value must have its declared width.
            self._emit_fixed_width_check(prop.type)

            # Convert numeric/boolean values to fixed-width bytes via OP_NUM2BIN.
            # The width MUST come from ``numeric_state_type_width`` -- the same
            # table the reader splits on -- or this continuation cannot be
            # re-read.
            numeric_width = numeric_state_type_width(prop.type)
            if numeric_width:
                self.emit_op(StackOp(op="push", value=big_int_push(numeric_width)))
                self.sm.push("")
                self.emit_op(StackOp(op="opcode", code="OP_NUM2BIN"))
                self.sm.pop()  # pop the width
            elif is_variable_length_state_type(prop.type):
                # Prepend push-data length prefix (matching SDK format).
                # MUST classify exactly what ``_lower_deserialize_state``
                # decodes, or the continuation this method builds cannot be
                # read by the next spend: the reader would take the value's own
                # first byte (a DER 0x30, say) as a push length.
                self.emit_push_data_encode()

            if not first:
                self.sm.pop()
                self.sm.pop()
                self.emit_op(StackOp(op="opcode", code="OP_CAT"))
                self.sm.push("")
            first = False

        self.sm.pop()
        self.sm.push(binding_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # compute_state_output_hash
    # -----------------------------------------------------------------

    def _lower_compute_state_output_hash(self, binding_name: str, args: list[str],
                                         binding_index: int, last_uses: dict[str, int]) -> None:
        """Uses _codePart implicit parameter for the code portion and extracts
        the amount from the preimage's scriptCode field."""
        preimage_ref = args[0]
        state_bytes_ref = args[1]

        # Bring stateBytes to stack first.
        state_consume = self._operand_consume(
            state_bytes_ref, [preimage_ref, state_bytes_ref], binding_index, last_uses)
        self.bring_to_top(state_bytes_ref, state_consume)

        # Extract amount from preimage for the continuation output.
        pre_consume = self._operand_consume(
            preimage_ref, [preimage_ref, state_bytes_ref], binding_index, last_uses)
        self.bring_to_top(preimage_ref, pre_consume)

        # Extract amount: last 52 bytes, take 8 bytes at offset 0.
        self.emit_op(StackOp(op="opcode", code="OP_SIZE"))
        self.sm.push("")
        self.emit_op(StackOp(op="push", value=big_int_push(52)))  # 8 (amount) + 44 (tail)
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_SUB"))
        self.sm.pop()
        self.sm.pop()
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))  # [prefix, amountAndTail]
        self.sm.pop()
        self.sm.pop()
        self.sm.push("")  # prefix
        self.sm.push("")  # amountAndTail
        self.emit_op(StackOp(op="nip"))  # drop prefix
        self.sm.pop()
        self.sm.pop()
        self.sm.push("")
        self.emit_op(StackOp(op="push", value=big_int_push(8)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))  # [amount(8), tail(44)]
        self.sm.pop()
        self.sm.pop()
        self.sm.push("")  # amount
        self.sm.push("")  # tail
        self.emit_op(StackOp(op="drop"))  # drop tail
        self.sm.pop()
        # --- Stack: [..., stateBytes, amount(8LE)] ---

        # Save amount to altstack
        self.emit_op(StackOp(op="opcode", code="OP_TOALTSTACK"))
        self.sm.pop()

        # Bring _codePart to top (PICK -- never consume, reused across outputs)
        self.bring_to_top("_codePart", False)
        # --- Stack: [..., stateBytes, codePart] ---

        # Append OP_RETURN + stateBytes. F-0052: the separator only when
        # there is a state section (as _lower_add_output, R-010).
        if self._has_state_section():
            self.emit_op(StackOp(op="push", value=PushValue(kind="bytes", bytes_val=bytes([0x6A]))))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_CAT"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
        # --- Stack: [..., stateBytes, codePart(+OP_RETURN when stateful)] ---

        self.emit_op(StackOp(op="swap"))
        self.sm.swap()
        self.emit_op(StackOp(op="opcode", code="OP_CAT"))
        self.sm.pop()
        self.sm.pop()
        self.sm.push("")
        # --- Stack: [..., codePart+OP_RETURN+stateBytes] ---

        # Compute varint prefix for script length
        self.emit_op(StackOp(op="opcode", code="OP_SIZE"))
        self.sm.push("")
        self.emit_varint_encoding()

        # Prepend varint to script
        self.emit_op(StackOp(op="swap"))
        self.sm.swap()
        self.sm.pop()
        self.sm.pop()
        self.emit_op(StackOp(op="opcode", code="OP_CAT"))
        self.sm.push("")
        # --- Stack: [..., varint+script] ---

        # Prepend amount from altstack
        self.emit_op(StackOp(op="opcode", code="OP_FROMALTSTACK"))
        self.sm.push("")
        self.emit_op(StackOp(op="swap"))
        self.sm.swap()
        self.emit_op(StackOp(op="opcode", code="OP_CAT"))
        self.sm.pop()
        self.sm.pop()
        self.sm.push("")
        # --- Stack: [..., amount+varint+script] ---

        # Hash with SHA256d
        self.emit_op(StackOp(op="opcode", code="OP_HASH256"))

        self.sm.pop()
        self.sm.push(binding_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # compute_state_output (raw bytes, no hash)
    # -----------------------------------------------------------------

    def _lower_compute_state_output(self, binding_name: str, args: list[str],
                                     binding_index: int, last_uses: dict[str, int]) -> None:
        """computeStateOutput(preimage, stateBytes, newAmount) -- builds the
        continuation output using _newAmount instead of sourceSatoshis.
        Uses _codePart implicit parameter instead of extracting from preimage."""
        preimage_ref = args[0]
        state_bytes_ref = args[1]
        new_amount_ref = args[2]

        cso_operands = [preimage_ref, state_bytes_ref, new_amount_ref]

        # Consume preimage ref (no longer needed -- we use _codePart and _newAmount).
        pre_consume = self._operand_consume(preimage_ref, cso_operands, binding_index, last_uses)
        self.bring_to_top(preimage_ref, pre_consume)
        self.emit_op(StackOp(op="drop"))
        self.sm.pop()

        # Step 1: Convert _newAmount to 8-byte LE and save to altstack.
        amount_consume = self._operand_consume(new_amount_ref, cso_operands, binding_index, last_uses)
        self.bring_to_top(new_amount_ref, amount_consume)
        self.emit_op(StackOp(op="push", value=big_int_push(8)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_NUM2BIN"))
        self.sm.pop()
        self.sm.pop()
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_TOALTSTACK"))
        self.sm.pop()

        # Step 2: Bring stateBytes to stack.
        state_consume = self._operand_consume(state_bytes_ref, cso_operands, binding_index, last_uses)
        self.bring_to_top(state_bytes_ref, state_consume)

        # Step 3: Bring _codePart to top (PICK -- never consume, reused across outputs)
        self.bring_to_top("_codePart", False)
        # --- Stack: [..., stateBytes, codePart] ---

        # Step 4: Append OP_RETURN + stateBytes. F-0052: the separator only when
        # there is a state section (as _lower_add_output, R-010).
        if self._has_state_section():
            self.emit_op(StackOp(op="push", value=PushValue(kind="bytes", bytes_val=bytes([0x6A]))))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_CAT"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
        # --- Stack: [..., stateBytes, codePart(+OP_RETURN when stateful)] ---

        self.emit_op(StackOp(op="swap"))
        self.sm.swap()
        self.emit_op(StackOp(op="opcode", code="OP_CAT"))
        self.sm.pop()
        self.sm.pop()
        self.sm.push("")
        # --- Stack: [..., codePart+OP_RETURN+stateBytes] ---

        # Step 5: Compute varint prefix for script length
        self.emit_op(StackOp(op="opcode", code="OP_SIZE"))
        self.sm.push("")
        self.emit_varint_encoding()

        # Prepend varint to script
        self.emit_op(StackOp(op="swap"))
        self.sm.swap()
        self.sm.pop()
        self.sm.pop()
        self.emit_op(StackOp(op="opcode", code="OP_CAT"))
        self.sm.push("")
        # --- Stack: [..., varint+script] ---

        # Step 6: Prepend _newAmount (8-byte LE) from altstack.
        self.emit_op(StackOp(op="opcode", code="OP_FROMALTSTACK"))
        self.sm.push("")
        self.emit_op(StackOp(op="swap"))
        self.sm.swap()
        self.emit_op(StackOp(op="opcode", code="OP_CAT"))
        self.sm.pop()
        self.sm.pop()
        self.sm.push("")
        # --- Stack: [..., amount(8LE)+varint+script] --- (NO hash)

        self.sm.pop()
        self.sm.push(binding_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # build_change_output
    # -----------------------------------------------------------------

    def _lower_build_change_output(self, binding_name: str, args: list[str],
                                    binding_index: int, last_uses: dict[str, int]) -> None:
        """Build a P2PKH output serialization: amount(8LE) + 0x19 + 76a914 <pkh:20bytes> 88ac."""
        pkh_ref = args[0]
        amount_ref = args[1]

        # Step 1: Build the P2PKH locking script with length prefix.
        # Push prefix: varint(25) + OP_DUP + OP_HASH160 + OP_PUSHBYTES_20 = 0x1976a914
        self.emit_op(StackOp(op="push", value=PushValue(kind="bytes", bytes_val=bytes([0x19, 0x76, 0xa9, 0x14]))))
        self.sm.push("")

        # Push the 20-byte PKH
        self.bring_to_top(
            pkh_ref,
            self._operand_consume(pkh_ref, [pkh_ref, amount_ref], binding_index, last_uses))
        # CAT: prefix || pkh
        self.emit_op(StackOp(op="opcode", code="OP_CAT"))
        self.sm.pop()
        self.sm.pop()
        self.sm.push("")

        # Push suffix: OP_EQUALVERIFY + OP_CHECKSIG = 0x88ac
        self.emit_op(StackOp(op="push", value=PushValue(kind="bytes", bytes_val=bytes([0x88, 0xac]))))
        self.sm.push("")
        # CAT: (prefix || pkh) || suffix
        self.emit_op(StackOp(op="opcode", code="OP_CAT"))
        self.sm.pop()
        self.sm.pop()
        self.sm.push("")
        # --- Stack: [..., 0x1976a914{pkh}88ac] ---

        # Step 2: Prepend amount as 8-byte LE.
        self.bring_to_top(
            amount_ref,
            self._operand_consume(amount_ref, [pkh_ref, amount_ref], binding_index, last_uses))
        self.emit_op(StackOp(op="push", value=big_int_push(8)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_NUM2BIN"))
        self.sm.pop()  # pop width
        # Stack: [..., script, amount(8LE)]
        self.emit_op(StackOp(op="swap"))
        self.sm.swap()
        # Stack: [..., amount(8LE), script]
        self.emit_op(StackOp(op="opcode", code="OP_CAT"))
        self.sm.pop()
        self.sm.pop()
        self.sm.push("")
        # --- Stack: [..., amount(8LE)+0x1976a914{pkh}88ac] ---

        self.sm.pop()
        self.sm.push(binding_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # deserialize_state
    # -----------------------------------------------------------------

    def _lower_deserialize_state(self, preimage_ref: str,
                                 binding_index: int, last_uses: dict[str, int]) -> None:
        state_props: list[ANFProperty] = []
        prop_sizes: list[int] = []
        has_variable_length = False
        for p in self.properties:
            if p.readonly:
                continue
            state_props.append(p)
            if p.type == "bigint":
                sz = 8
            # RabinSig / RabinPubKey are bigint aliases -- same 8-byte layout.
            elif p.type in ("RabinSig", "RabinPubKey"):
                sz = 8
            elif p.type == "boolean":
                sz = 1
            elif p.type == "PubKey":
                sz = 33
            elif p.type == "Addr":
                sz = 20
            # Ripemd160 is 20 bytes (same underlying size as Addr).
            elif p.type == "Ripemd160":
                sz = 20
            elif p.type == "Sha256":
                sz = 32
            elif p.type == "Point":
                sz = 64
            # P-256 point: x[32] || y[32] = 64 bytes (same shape as Point).
            elif p.type == "P256Point":
                sz = 64
            # P-384 point: x[48] || y[48] = 96 bytes.
            elif p.type == "P384Point":
                sz = 96
            # ByteString-typed variable-length fields -- treated the same as
            # ByteString (push-data prefixed in state).
            elif p.type in ("ByteString", "Sig", "SigHashPreimage"):
                sz = -1
                has_variable_length = True
            else:
                raise RuntimeError(f"deserialize_state: unsupported type: {p.type}")
            prop_sizes.append(sz)

        if not state_props:
            return

        is_last = self._is_last_use(preimage_ref, binding_index, last_uses)
        self.bring_to_top(preimage_ref, is_last)

        # 1. Skip first 104 bytes (header), drop prefix
        self.emit_op(StackOp(op="push", value=big_int_push(104)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
        self.sm.pop(); self.sm.pop()
        self.sm.push(""); self.sm.push("")
        self.emit_op(StackOp(op="nip"))
        self.sm.pop(); self.sm.pop()
        self.sm.push("")

        # 2. Drop tail 44 bytes
        self.emit_op(StackOp(op="opcode", code="OP_SIZE"))
        self.sm.push("")
        self.emit_op(StackOp(op="push", value=big_int_push(44)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_SUB"))
        self.sm.pop(); self.sm.pop()
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
        self.sm.pop(); self.sm.pop()
        self.sm.push(""); self.sm.push("")
        self.emit_op(StackOp(op="drop"))
        self.sm.pop()

        # 3. Drop amount (last 8 bytes)
        self.emit_op(StackOp(op="opcode", code="OP_SIZE"))
        self.sm.push("")
        self.emit_op(StackOp(op="push", value=big_int_push(8)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_SUB"))
        self.sm.pop(); self.sm.pop()
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
        self.sm.pop(); self.sm.pop()
        self.sm.push(""); self.sm.push("")
        self.emit_op(StackOp(op="drop"))
        self.sm.pop()

        if not has_variable_length:
            state_len = sum(prop_sizes)

            # 4. Extract last stateLen bytes
            self.emit_op(StackOp(op="opcode", code="OP_SIZE"))
            self.sm.push("")
            self.emit_op(StackOp(op="push", value=big_int_push(state_len)))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SUB"))
            self.sm.pop(); self.sm.pop()
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
            self.sm.pop(); self.sm.pop()
            self.sm.push(""); self.sm.push("")
            self.emit_op(StackOp(op="nip"))
            self.sm.pop(); self.sm.pop()
            self.sm.push("")

            # 5. Split fixed-size fields
            self._split_fixed_state_fields(state_props, prop_sizes)
        elif not self.sm.has("_codePart"):
            # Variable-length state but _codePart not available (terminal method).
            self.emit_op(StackOp(op="drop"))
            self.sm.pop()
        else:
            # Variable-length path: strip varint, use _codePart to find state.
            #
            # BIP-143 scriptCode is prefixed by a Bitcoin varint:
            #   length < 0xfd:        1 byte (length itself)
            #   length <= 0xffff:     0xfd + 2 bytes LE                (3 bytes)
            #   length <= 0xffffffff: 0xfe + 4 bytes LE                (5 bytes)
            #   otherwise:            0xff + 8 bytes LE                (9 bytes)
            #
            # We must support all four shapes, otherwise scripts whose scriptCode
            # exceeds 65,535 bytes (e.g. embedded BN254 verifiers) silently
            # strip too few varint bytes and corrupt the subsequent
            # state-extraction OP_SPLITs (this is the bug fixed here — see
            # `integration/go/contracts/RollupBug.runar.go`).
            self._emit_strip_script_code_varint()

            # Compute skip = SIZE(_codePart) - codeSepIdx
            self.bring_to_top("_codePart", False)
            self.emit_op(StackOp(op="opcode", code="OP_SIZE"))
            self.sm.push("")
            self.emit_op(StackOp(op="nip"))
            self.sm.pop(); self.sm.pop()
            self.sm.push("")
            self.emit_op(StackOp(op="push_codesep_index"))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SUB"))
            self.sm.pop(); self.sm.pop()
            self.sm.push("")

            # Split scriptCode at skip to get state
            self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
            self.sm.pop(); self.sm.pop()
            self.sm.push(""); self.sm.push("")
            self.emit_op(StackOp(op="nip"))
            self.sm.pop(); self.sm.pop()
            self.sm.push("")

            # Parse variable-length state fields
            self._parse_variable_length_state_fields(state_props, prop_sizes)

        self._track_depth()

    def _split_fixed_state_fields(self, state_props: list[ANFProperty], prop_sizes: list[int]) -> None:
        if len(state_props) == 1:
            prop = state_props[0]
            if is_numeric_state_type(prop.type):
                self.emit_op(StackOp(op="opcode", code="OP_BIN2NUM"))
            self.sm.pop()
            self.sm.push(prop.name)
        else:
            for i, prop in enumerate(state_props):
                sz = prop_sizes[i]
                if i < len(state_props) - 1:
                    self.emit_op(StackOp(op="push", value=big_int_push(sz)))
                    self.sm.push("")
                    self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
                    self.sm.pop(); self.sm.pop()
                    self.sm.push(""); self.sm.push("")
                    self.emit_op(StackOp(op="swap"))
                    self.sm.swap()
                    if is_numeric_state_type(prop.type):
                        self.emit_op(StackOp(op="opcode", code="OP_BIN2NUM"))
                    self.emit_op(StackOp(op="swap"))
                    self.sm.swap()
                    self.sm.pop(); self.sm.pop()
                    self.sm.push(prop.name)
                    self.sm.push("")
                else:
                    if is_numeric_state_type(prop.type):
                        self.emit_op(StackOp(op="opcode", code="OP_BIN2NUM"))
                    self.sm.pop()
                    self.sm.push(prop.name)

    def _parse_variable_length_state_fields(self, state_props: list[ANFProperty], prop_sizes: list[int]) -> None:
        if len(state_props) == 1:
            prop = state_props[0]
            if is_variable_length_state_type(prop.type):
                # Single variable-length byte-string: decode push-data prefix;
                # the remainder must be empty (N-044).
                self.emit_push_data_decode()  # [..., data, remaining]
                self.emit_assert_state_consumed()  # [..., data]
            elif is_numeric_state_type(prop.type):
                self.emit_op(StackOp(op="opcode", code="OP_BIN2NUM"))
            self.sm.pop()
            self.sm.push(prop.name)
        else:
            for i, prop in enumerate(state_props):
                if i < len(state_props) - 1:
                    if is_variable_length_state_type(prop.type):
                        # Variable-length field: decode push-data prefix,
                        # extract data.
                        self.emit_push_data_decode()  # [..., data, rest]
                        self.sm.pop(); self.sm.pop()
                        self.sm.push(prop.name)
                        self.sm.push("")  # rest on top
                    else:
                        sz = prop_sizes[i]
                        self.emit_op(StackOp(op="push", value=big_int_push(sz)))
                        self.sm.push("")
                        self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
                        self.sm.pop(); self.sm.pop()
                        self.sm.push(""); self.sm.push("")
                        self.emit_op(StackOp(op="swap")); self.sm.swap()
                        if is_numeric_state_type(prop.type):
                            self.emit_op(StackOp(op="opcode", code="OP_BIN2NUM"))
                        self.emit_op(StackOp(op="swap")); self.sm.swap()
                        self.sm.pop(); self.sm.pop()
                        self.sm.push(prop.name)
                        self.sm.push("")
                else:
                    # Last field: it must consume the state section exactly
                    # (N-044).
                    if is_variable_length_state_type(prop.type):
                        self.emit_push_data_decode()  # [..., data, remaining]
                        self.emit_assert_state_consumed()  # [..., data]
                    else:
                        self.emit_op(StackOp(op="push", value=big_int_push(prop_sizes[i])))
                        self.sm.push("")
                        self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
                        self.sm.pop(); self.sm.pop()
                        self.sm.push(""); self.sm.push("")
                        self.emit_assert_state_consumed()  # [..., field]
                        if is_numeric_state_type(prop.type):
                            self.emit_op(StackOp(op="opcode", code="OP_BIN2NUM"))
                    self.sm.pop()
                    self.sm.push(prop.name)

    # -----------------------------------------------------------------
    # add_output
    # -----------------------------------------------------------------

    def _lower_add_output(self, binding_name: str, satoshis: str,
                          state_values: list[str], _preimage: str,
                          binding_index: int,
                          last_uses: dict[str, int]) -> None:
        # Build a full BIP-143 output serialization:
        #   amount(8LE) + varint(scriptLen) + codePart + OP_RETURN + stateBytes
        # Uses _codePart implicit parameter (passed by SDK) instead of extracting
        # codePart from the preimage. This is simpler and works with OP_CODESEPARATOR.
        state_props = [p for p in self.properties if not p.readonly]
        output_operands = [satoshis, *state_values]

        # Step 1: Bring _codePart to top (PICK -- never consume, reused across outputs)
        self.bring_to_top("_codePart", False)
        # --- Stack: [..., codePart] ---

        # Step 2: Append OP_RETURN byte (0x6a) -- but ONLY when there is a state
        # section for it to separate. R-010: with zero mutable properties the
        # SDK's get_locking_script emits the bare code and stops, so a separator
        # here would make the continuation output one byte longer than the
        # script the SDK deploys.
        if state_props:
            self.emit_op(StackOp(op="push", value=PushValue(kind="bytes", bytes_val=bytes([0x6A]))))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_CAT"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
        # --- Stack: [..., codePart(+OP_RETURN when stateful)] ---

        # Step 3: Serialize each state value and concatenate.
        for i in range(min(len(state_values), len(state_props))):
            value_ref = state_values[i]
            prop = state_props[i]

            consume = self._operand_consume(value_ref, output_operands, binding_index, last_uses)
            self.bring_to_top(value_ref, consume)

            # N-045: a fixed-width byte value must have its declared width.
            self._emit_fixed_width_check(prop.type)

            # Convert numeric/boolean values to fixed-width bytes. Same table as
            # the reader -- see ``numeric_state_type_width``.
            numeric_width = numeric_state_type_width(prop.type)
            if numeric_width:
                self.emit_op(StackOp(op="push", value=big_int_push(numeric_width)))
                self.sm.push("")
                self.emit_op(StackOp(op="opcode", code="OP_NUM2BIN"))
                self.sm.pop()
            elif is_variable_length_state_type(prop.type):
                # Prepend push-data length prefix (matching SDK format).
                # MUST classify exactly what ``_lower_deserialize_state`` decodes.
                self.emit_push_data_encode()
            # Fixed-width byte types are used as-is

            # Concatenate with accumulator
            self.sm.pop()
            self.sm.pop()
            self.emit_op(StackOp(op="opcode", code="OP_CAT"))
            self.sm.push("")

        # --- Stack: [..., codePart+OP_RETURN+stateBytes] ---

        # Step 4: Compute varint prefix for the full script length.
        self.emit_op(StackOp(op="opcode", code="OP_SIZE"))  # [script, len]
        self.sm.push("")
        self.emit_varint_encoding()
        # --- Stack: [..., script, varint] ---

        # Step 5: Prepend varint to script: SWAP CAT
        self.emit_op(StackOp(op="swap"))
        self.sm.swap()
        self.sm.pop()
        self.sm.pop()
        self.emit_op(StackOp(op="opcode", code="OP_CAT"))
        self.sm.push("")
        # --- Stack: [..., varint+script] ---

        # Step 6: Prepend satoshis as 8-byte LE.
        satoshis_consume = self._operand_consume(satoshis, output_operands, binding_index, last_uses)
        self.bring_to_top(satoshis, satoshis_consume)
        self.emit_op(StackOp(op="push", value=big_int_push(8)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_NUM2BIN"))
        self.sm.pop()  # pop the width
        # Stack: [..., varint+script, satoshis(8LE)]
        self.emit_op(StackOp(op="swap"))
        self.sm.swap()
        self.sm.pop()
        self.sm.pop()
        self.emit_op(StackOp(op="opcode", code="OP_CAT"))  # satoshis || varint+script
        self.sm.push("")
        # --- Stack: [..., amount(8LE)+varint+scriptPubKey] ---

        # Rename top to binding name
        self.sm.pop()
        self.sm.push(binding_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # add_raw_output
    # -----------------------------------------------------------------

    def _lower_add_raw_output(self, binding_name: str, satoshis: str,
                               script_bytes: str, binding_index: int,
                               last_uses: dict[str, int]) -> None:
        """Build a raw output serialization:
          amount(8LE) + varint(scriptLen) + scriptBytes
        The scriptBytes are used as-is (no codePart/state insertion).
        """
        # Step 1: Bring scriptBytes to top
        script_consume = self._operand_consume(
            script_bytes, [satoshis, script_bytes], binding_index, last_uses)
        self.bring_to_top(script_bytes, script_consume)

        # Step 2: Compute varint prefix for script length
        self.emit_op(StackOp(op="opcode", code="OP_SIZE"))
        self.sm.push("")
        self.emit_varint_encoding()
        # --- Stack: [..., script, varint] ---

        # Step 3: Prepend varint to script: SWAP CAT
        self.emit_op(StackOp(op="swap"))
        self.sm.swap()
        self.sm.pop()
        self.sm.pop()
        self.emit_op(StackOp(op="opcode", code="OP_CAT"))
        self.sm.push("")

        # Step 4: Prepend satoshis as 8-byte LE
        sat_consume = self._operand_consume(
            satoshis, [satoshis, script_bytes], binding_index, last_uses)
        self.bring_to_top(satoshis, sat_consume)
        self.emit_op(StackOp(op="push", value=big_int_push(8)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_NUM2BIN"))
        self.sm.pop()  # pop width
        # Stack: [..., varint+script, satoshis(8LE)]
        self.emit_op(StackOp(op="swap"))
        self.sm.swap()
        self.sm.pop()
        self.sm.pop()
        self.emit_op(StackOp(op="opcode", code="OP_CAT"))  # satoshis || varint+script
        self.sm.push("")

        # Rename top to binding name
        self.sm.pop()
        self.sm.push(binding_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # array_literal
    # -----------------------------------------------------------------

    def _forget_arrays(self, name: str, binds_array: bool) -> None:
        """``name`` is bound again, here or in an arm of a conditional that just
        ended: an array holding it as an element now names the wrong value, and
        an array called ``name`` is gone unless this binding replaces it
        (``binds_array``). Pass 4 never leaves such an array to be read; if one
        is, the read is refused."""
        gone = [array for array, elems in self.array_elements.items()
                if name in elems or (array == name and not binds_array)]
        for array in gone:
            del self.array_elements[array]
            self.array_lengths.pop(array, None)

    def _lower_array_literal(self, binding_name: str, elements: list[str],
                              binding_index: int, last_uses: dict[str, int]) -> None:
        """Metadata-only. Array literals in Rúnar today only feed into
        checkMultiSig. Pre-laying the elements onto the runtime stack here
        would desync the stack-map from the runtime stack (the map can only
        model one slot per binding, but an array binding spans N runtime
        slots). _lower_check_multi_sig pulls each element to TOS at the use site.
        """
        del binding_index, last_uses
        self.array_lengths[binding_name] = len(elements)
        self.array_elements[binding_name] = list(elements)

    # -----------------------------------------------------------------
    # raw_script
    # -----------------------------------------------------------------

    def _lower_raw_script(self, binding_name: str, bytes_hex: str | None,
                          in_arity: int | None, out_arity: int | None) -> None:
        """Lower a raw_script ANF node to a single opaque raw_bytes StackOp.

        The bytes pass through verbatim -- the emit pass writes them as-is,
        and the peephole optimizer must not bridge across them. Stack-tracker
        bookkeeping consumes in_arity items and pushes out_arity items named
        after the binding so downstream PICK/ROLL/DROP refer to the correct
        logical slot.
        """
        in_arity = in_arity or 0
        out_arity = out_arity or 0
        if self.sm.depth() < in_arity:
            raise ValueError(
                f"raw_script binding '{binding_name}' requires {in_arity} "
                f"stack items but only {self.sm.depth()} are present"
            )
        try:
            raw = bytes.fromhex(bytes_hex or "")
        except ValueError as exc:
            raise ValueError(
                f"raw_script binding '{binding_name}' has invalid hex bytes: {exc}"
            ) from exc
        self.emit_op(StackOp(
            op="raw_bytes",
            raw_bytes=raw,
            in_arity=in_arity,
            out_arity=out_arity,
        ))
        for _ in range(in_arity):
            self._note_span_pop(self.sm.pop())
        for i in range(out_arity):
            slot_name = binding_name
            if out_arity != 1:
                slot_name = f"{binding_name}#{i}"
            self.sm.push(slot_name)
            self.span_outputs.add(slot_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # checkMultiSig
    # -----------------------------------------------------------------

    def _lower_check_multi_sig(self, binding_name: str, args: list[str],
                                binding_index: int, last_uses: dict[str, int]) -> None:
        """Lower checkMultiSig([sig1..sigN], [pk1..pkM]).

        OP_CHECKMULTISIG expects the stack (bottom -> top):
          <dummy=OP_0> <sig1> ... <sigN> <N> <pk1> ... <pkM> <M>

        args[0] and args[1] are bindings produced by array_literal. Those
        bindings are NOT physical stack slots -- their element refs live on
        the stack-map as individual named bindings. We pull each element to
        TOS via bring_to_top. compute_last_uses propagates each element's
        last-use through the array indirection to THIS binding.
        """
        sigs_ref = args[0]
        pks_ref = args[1]
        sig_elems = self.array_elements.get(sigs_ref)
        pk_elems = self.array_elements.get(pks_ref)
        if sig_elems is None or pk_elems is None:
            raise RuntimeError(
                f"checkMultiSig: array_literal metadata missing (sigs={sigs_ref!r}, pks={pks_ref!r})"
            )

        # Degenerate thresholds are rejected here, not defended against with
        # extra opcodes -- emitting a runtime guard would move bytes for every
        # existing valid contract. Checking in the lowerer (rather than the
        # typechecker) also covers the --ir input path, which never runs a
        # typecheck.
        if len(sig_elems) == 0:
            raise RuntimeError(
                "checkMultiSig requires at least one signature: the signature array is "
                "empty, which lowers to a 0-of-N check that OP_CHECKMULTISIG accepts "
                "unconditionally (anyone-can-spend)"
            )
        if len(pk_elems) == 0:
            raise RuntimeError(
                "checkMultiSig requires at least one public key: the public key array is empty"
            )
        if len(sig_elems) > len(pk_elems):
            raise RuntimeError(
                f"checkMultiSig signature count ({len(sig_elems)}) cannot exceed public "
                f"key count ({len(pk_elems)}): the resulting script is unspendable"
            )

        # Dummy OP_0 (historical CHECKMULTISIG off-by-one).
        self.emit_op(StackOp(op="push", value=big_int_push(0)))
        self.sm.push("")

        # A ref repeated across the combined element list (e.g. the same
        # pubkey twice) must be copied at every position -- see _operand_consume.
        msig_operands = [*sig_elems, *pk_elems]

        # Bring each sig element to TOS in declaration order.
        for sig in sig_elems:
            consume = self._operand_consume(sig, msig_operands, binding_index, last_uses)
            self.bring_to_top(sig, consume)

        # Push nSigs.
        self.emit_op(StackOp(op="push", value=big_int_push(len(sig_elems))))
        self.sm.push("")

        # Bring each pubkey element to TOS in declaration order.
        for pk in pk_elems:
            consume = self._operand_consume(pk, msig_operands, binding_index, last_uses)
            self.bring_to_top(pk, consume)

        # Push nPKs.
        self.emit_op(StackOp(op="push", value=big_int_push(len(pk_elems))))
        self.sm.push("")

        # OP_CHECKMULTISIG consumes: dummy + N sigs + nSigs + M pks + nPKs.
        consumed = 1 + len(sig_elems) + 1 + len(pk_elems) + 1
        for _ in range(consumed):
            self.sm.pop()

        self.emit_op(StackOp(op="opcode", code="OP_CHECKMULTISIG"))
        self.sm.push(binding_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # check_preimage (OP_PUSH_TX)
    # -----------------------------------------------------------------

    def _emit_unsigned_bin2num(self) -> None:
        """Convert the 4-byte little-endian field on top of the stack to an
        UNSIGNED script number.

        nVersion, nSequence, nLockTime and the trailing sighash type are
        unsigned 32-bit wire fields, but a Bitcoin script number is
        sign-magnitude: the high bit of the LAST byte is the sign. A bare
        OP_BIN2NUM therefore reads ``feffffff`` (0xfffffffe, the SDK's
        non-final default) as -2147483646 and ``ffffffff`` (the finality
        sentinel) as -2147483647, which makes ``extractSequence(p) <
        0xffffffff`` true for the exact value it exists to exclude
        (W1 / FinalCountdown). Appending a zero byte first makes the value a
        five-byte non-negative number, so the whole 0..2**32-1 range reads as
        itself. Same trick _emit_strip_script_code_varint already uses for
        0xfd/0xfe/0xff.
        """
        self.emit_op(StackOp(op="push", value=PushValue(kind="bytes", bytes_val=bytes([0]))))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_CAT"))
        self.sm.pop(); self.sm.pop()
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_BIN2NUM"))

    def _emit_strip_script_code_varint(self) -> None:
        """Strip the BIP-143 scriptCode varint length prefix.

        ``[..., varint || scriptCode]`` -> ``[..., scriptCode]``

        All four varint shapes must be handled; stripping only the 1- and
        3-byte forms corrupts extraction for scripts whose scriptCode exceeds
        65,535 bytes (e.g. embedded BN254 verifiers) and surfaces as
        ``Invalid OP_SPLIT range`` on regtest.
        """
        self.emit_op(StackOp(op="push", value=big_int_push(1)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
        self.sm.pop(); self.sm.pop()
        self.sm.push("")  # firstByte
        self.sm.push("")  # rest
        self.emit_op(StackOp(op="swap"))
        self.sm.swap()
        # Zero-pad firstByte before BIN2NUM so 0xfd/0xfe/0xff aren't read
        # as negative script numbers.
        self.emit_op(StackOp(op="push", value=PushValue(kind="bytes", bytes_val=bytes([0]))))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_CAT"))
        self.sm.pop(); self.sm.pop()
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_BIN2NUM"))
        # Stack: [..., rest, fb_num]

        # emit_drop_more_varint_bytes drops `n` additional varint bytes
        # from the top-of-stack `rest`. [..., rest] -> [..., rest_minus_n].
        def emit_drop_more_varint_bytes(n: int) -> None:
            self.emit_op(StackOp(op="push", value=big_int_push(n)))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
            self.sm.pop(); self.sm.pop()
            self.sm.push(""); self.sm.push("")
            self.emit_op(StackOp(op="nip"))
            self.sm.pop(); self.sm.pop()
            self.sm.push("")

        # IF fb_num < 253: 1-byte varint, drop fb_num.
        self.emit_op(StackOp(op="dup"))
        self.sm.dup()
        self.emit_op(StackOp(op="push", value=big_int_push(253)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_LESSTHAN"))
        self.sm.pop(); self.sm.pop()
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_IF"))
        self.sm.pop()
        sm_at_1_byte_if = self.sm.clone()
        # THEN: 1-byte varint.
        self.emit_op(StackOp(op="drop"))
        self.sm.pop()
        self.emit_op(StackOp(op="opcode", code="OP_ELSE"))
        self.sm = sm_at_1_byte_if.clone()
        # ELSE: fb_num >= 253. Check 0xfe (5-byte varint) next.
        self.emit_op(StackOp(op="dup"))
        self.sm.dup()
        self.emit_op(StackOp(op="push", value=big_int_push(254)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_NUMEQUAL"))
        self.sm.pop(); self.sm.pop()
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_IF"))
        self.sm.pop()
        sm_at_fe_if = self.sm.clone()
        # THEN: 5-byte varint (0xfe + 4 bytes LE).
        self.emit_op(StackOp(op="drop"))
        self.sm.pop()
        emit_drop_more_varint_bytes(4)
        self.emit_op(StackOp(op="opcode", code="OP_ELSE"))
        self.sm = sm_at_fe_if.clone()
        # ELSE: fb_num != 254. Check 0xff (9-byte varint) next.
        self.emit_op(StackOp(op="dup"))
        self.sm.dup()
        self.emit_op(StackOp(op="push", value=big_int_push(255)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_NUMEQUAL"))
        self.sm.pop(); self.sm.pop()
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_IF"))
        self.sm.pop()
        sm_at_ff_if = self.sm.clone()
        # THEN: 9-byte varint (0xff + 8 bytes LE).
        self.emit_op(StackOp(op="drop"))
        self.sm.pop()
        emit_drop_more_varint_bytes(8)
        self.emit_op(StackOp(op="opcode", code="OP_ELSE"))
        self.sm = sm_at_ff_if.clone()
        # ELSE: fb_num must be 253 (0xfd) — 3-byte varint.
        self.emit_op(StackOp(op="drop"))
        self.sm.pop()
        emit_drop_more_varint_bytes(2)
        self.emit_op(StackOp(op="opcode", code="OP_ENDIF"))
        self.emit_op(StackOp(op="opcode", code="OP_ENDIF"))
        self.emit_op(StackOp(op="opcode", code="OP_ENDIF"))

    def _has_state_section(self) -> bool:
        """Whether the deployed locking script carries a trailing
        ``OP_RETURN || state`` section at all (R-010).

        NOT the same question as "is the state section empty". A
        ``StatefulSmartContract`` with zero mutable properties compiles to an
        artifact with no state fields, and the SDK's ``get_locking_script``
        appends neither the separator nor any payload -- the deployed script IS
        the code part. ``_fixed_state_section_length`` answers 0 for that shape,
        which reads as "a fixed section of length zero" and made clause 8a pin
        ``SIZE(rest) == 1`` for a remainder that is always empty, locking the
        contract's funds.
        """
        return any(not prop.readonly for prop in self.properties)

    def _fixed_state_section_length(self) -> int | None:
        """Byte length of the serialized state section (excluding the OP_RETURN
        separator) when every mutable property is fixed-size, else ``None``.

        Mirrors the size table in ``_lower_deserialize_state``; a ByteString
        property makes the section variable-length and its exact length
        un-pinnable at compile time.

        Only meaningful when ``_has_state_section()`` is true: with no mutable
        properties the sum is vacuously 0, which means "no section", not "an
        empty section".
        """
        sizes = {
            "bigint": 8, "RabinSig": 8, "RabinPubKey": 8,
            "boolean": 1, "PubKey": 33, "Addr": 20, "Ripemd160": 20,
            "Sha256": 32, "Point": 64, "P256Point": 64, "P384Point": 96,
        }
        total = 0
        for prop in self.properties:
            if prop.readonly:
                continue
            size = sizes.get(prop.type)
            if size is None:
                return None
            total += size
        return total

    def _emit_code_part_authentication(self) -> None:
        """Bind the spender-supplied ``_codePart`` witness to the executing script.

        R-010 / CL-BUG-091. ``_codePart`` is the locking script minus the
        trailing ``OP_RETURN || state`` section. It is pushed by the spender and
        OP_CAT'd verbatim as the script prefix of every reconstructed
        state-continuation output, so an unauthenticated ``_codePart`` is a
        complete break: the spender picks the script the contract's own funds
        move to.

        With the OP_CODESEPARATOR hoisted to offset 1 of the locking script, the
        BIP-143 scriptCode carried in the (already tx-bound) preimage is

            scriptCode = lockingScript[2:] = codePart[2:] || 0x6a || state

        so the whole of ``_codePart`` is recoverable from it::

            codePart == 0x61ab || scriptCode[0 : SIZE(codePart) - 2]

        plus a pin on the split point, without which a spender could claim a
        SHORTER code part whose bytes are a genuine prefix — in the degenerate
        case just the two prologue bytes, which turns the continuation output
        into a bare OP_RETURN that anyone can spend.

        Consumes nothing: ``[..., preimage]`` in, ``[..., preimage]`` out,
        aborting the script via OP_EQUALVERIFY when the witness does not match.
        """
        # 1. Work on a copy — the caller still needs the preimage.
        self.emit_op(StackOp(op="dup"))
        self.sm.dup()

        # 2. Drop the fixed 104-byte BIP-143 header.
        self.emit_op(StackOp(op="push", value=big_int_push(104)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
        self.sm.pop(); self.sm.pop()
        self.sm.push(""); self.sm.push("")
        self.emit_op(StackOp(op="nip"))
        self.sm.pop(); self.sm.pop()
        self.sm.push("")

        # 3. Drop the fixed 52-byte tail (amount 8 + nSequence 4 +
        #    hashOutputs 32 + nLocktime 4 + sighashType 4).
        self.emit_op(StackOp(op="opcode", code="OP_SIZE"))
        self.sm.push("")
        self.emit_op(StackOp(op="push", value=big_int_push(52)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_SUB"))
        self.sm.pop(); self.sm.pop()
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
        self.sm.pop(); self.sm.pop()
        self.sm.push(""); self.sm.push("")
        self.emit_op(StackOp(op="drop"))
        self.sm.pop()

        # 4. Strip the length varint. Stack: [..., preimage, scriptCode]
        self._emit_strip_script_code_varint()

        # 5. Copy the witness code part up.
        self.bring_to_top("_codePart", False)
        self.sm.rename_at_depth(0, "")

        # 6. n = SIZE(codePart) - 2 (the two prologue bytes scriptCode omits).
        self.emit_op(StackOp(op="opcode", code="OP_SIZE"))
        self.sm.push("")

        # 6a. R-095 -- pin SIZE(codePart) itself on the VARIABLE-length-state
        #     path.
        #
        #     Clause 8a below pins the split point through the REMAINDER's
        #     length, which only works while the state section is a
        #     compile-time constant. With a ByteString state field it is not,
        #     8a is skipped, and the only surviving constraint on where the code
        #     part ENDS is 8b's ``rest[0] == 0x6a`` -- which a genuine PREFIX of
        #     the executing script satisfies at any offset whose byte happens to
        #     be 0x6a. The state's length is unknown at compile time; the CODE's
        #     is not, so pin that instead. See the TypeScript tier for the full
        #     argument.
        #
        #     Stack effect is NET ZERO: the pin consumes nothing and leaves
        #     SIZE(codePart) where it found it, so the stack map is untouched.
        if self._has_state_section() and self._fixed_state_section_length() is None:
            # delta / exact are refined by _pin_code_part_length once every
            # method has been lowered; the defaults are the safe ones:
            # exact=False makes the length a deploy-time slot (N-051) that the
            # SDK fills with the real deployed code-part length.
            self.emit_op(StackOp(
                op="verify_code_part_len",
                code_part_len_delta=0,
                code_part_len_exact=False,
            ))

        self.emit_op(StackOp(op="push", value=big_int_push(2)))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_SUB"))
        self.sm.pop(); self.sm.pop()
        self.sm.push("")

        # 7. Reorder to [..., codePart, scriptCode, n].
        self.emit_op(StackOp(op="rot"))
        rotated = self.sm.remove_at_depth(2)
        self.sm.push(rotated)
        self.emit_op(StackOp(op="swap"))
        self.sm.swap()

        # 8. Split scriptCode at n into the claimed code tail and the rest.
        self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
        self.sm.pop(); self.sm.pop()
        self.sm.push(""); self.sm.push("")

        # 8a. Pin the split point. R-010: with no mutable properties there is
        #     no state section and no separator -- the deployed script is
        #     exactly the code part, so the remainder must be EMPTY.
        has_state = self._has_state_section()
        fixed_state_len = self._fixed_state_section_length() if has_state else 0
        if fixed_state_len is not None:
            rest_len = 1 + fixed_state_len if has_state else 0
            self.emit_op(StackOp(op="opcode", code="OP_SIZE"))
            self.sm.push("")
            self.emit_op(StackOp(op="push", value=big_int_push(rest_len)))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_NUMEQUALVERIFY"))
            self.sm.pop(); self.sm.pop()
        # 8b. When a state section exists, the byte immediately after the code
        #     part must be the OP_RETURN separator. With no state section
        #     clause 8a has already pinned the remainder to zero bytes, which
        #     is strictly stronger than any byte test.
        if has_state:
            self.emit_op(StackOp(op="push", value=big_int_push(1)))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
            self.sm.pop(); self.sm.pop()
            self.sm.push(""); self.sm.push("")
            self.emit_op(StackOp(op="drop"))
            self.sm.pop()
            self.emit_op(StackOp(op="push", value=PushValue(kind="bytes", bytes_val=bytes([0x6a]))))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_EQUALVERIFY"))
            self.sm.pop(); self.sm.pop()
        else:
            # Clause 8a consumed the remainder's SIZE but not the remainder;
            # with 8b skipped it is dead and must still be dropped so the stack
            # shape matches the state-bearing path.
            self.emit_op(StackOp(op="drop"))
            self.sm.pop()

        # 9. Prepend the two prologue bytes (OP_NOP, OP_CODESEPARATOR).
        self.emit_op(StackOp(op="push", value=PushValue(kind="bytes", bytes_val=bytes([0x61, 0xab]))))
        self.sm.push("")
        self.emit_op(StackOp(op="swap"))
        self.sm.swap()
        self.emit_op(StackOp(op="opcode", code="OP_CAT"))
        self.sm.pop(); self.sm.pop()
        self.sm.push("")

        # 10. Byte-for-byte or the script dies here.
        self.emit_op(StackOp(op="opcode", code="OP_EQUALVERIFY"))
        self.sm.pop(); self.sm.pop()

    def _lower_check_preimage(self, binding_name: str, preimage: str,
                              sighash_flag: int | None,
                              binding_index: int, last_uses: dict[str, int],
                              binding_variant: str | None = None) -> None:
        # OP_PUSH_TX: verify the pushed BIP-143 sighash preimage is bound to the
        # current spending transaction. The signature is DERIVED FROM THE PREIMAGE
        # ON CHAIN (Optimal OP_PUSH_TX): s = (hash256(preimage) + r)*k^-1 mod n,
        # with fixed nonce k and privkey d=1 (pubkey = G). OP_CHECKSIG(sig, G)
        # then passes iff hash256(preimage) equals the node's real tx sighash —
        # closing BUG-100. The unlocking script pushes ONLY <preimage> (no
        # witness signature). See _emit_check_preimage_binding for the
        # construction.

        # R-010 / CL-BUG-091: OP_CODESEPARATOR placement. The separator used to
        # sit at each method's entry, so the BIP-143 scriptCode covered only the
        # code AFTER it — leaving the dispatch preamble and every preceding
        # method body invisible to the running script, and those are exactly the
        # bytes the spender-supplied `_codePart` claims to reproduce. When any
        # method of this contract carries `_codePart`, the separator is emitted
        # ONCE at offset 1 of the locking script instead.
        if not self.script_level_code_separator:
            # No `_codePart` anywhere in this contract, so nothing needs
            # authenticating: keep the pre-R-010 layout — a separator right
            # here, at the method's entry, which keeps scriptCode (and the
            # preimage) small.
            self.emit_op(StackOp(op="opcode", code="OP_CODESEPARATOR"))

        # Step 1: Bring preimage to top (non-consuming; kept for field extractors)
        is_last = self._is_last_use(preimage, binding_index, last_uses)
        self.bring_to_top(preimage, is_last)

        # Step 2: Derive + verify the signature on-chain (single opaque raw_bytes
        # blob). For the default ALL|FORKID (sighash_flag None) the blob is
        # byte-identical to the pinned cross-tier constant; issue #123 lets a
        # method declare a different mode, which only changes the appended
        # sighash flag byte. Net stack effect is zero.
        self._emit_check_preimage_binding(sighash_flag, binding_variant)

        # R-010: the preimage is now proven to be THIS transaction's preimage,
        # so its scriptCode field is authentic. Pin the spender-supplied
        # `_codePart` to it before any continuation output is built from it.
        if self.sm.has("_codePart"):
            self._emit_code_part_authentication()

        # Preimage remains on top.  Rename for field extractors.
        self.sm.pop()
        self.sm.push(binding_name)
        self._track_depth()

    def _emit_check_preimage_binding(self, sighash_flag: int | None = None,
                                     binding_variant: str | None = None) -> None:
        """Emit the on-chain preimage binding as one opaque raw_bytes op.

        Net stack effect is 0 (preimage in -> preimage out), declared as
        in_arity=1 / out_arity=1 so the static analyzer keeps the depth
        consistent. The bytes are the canonical BUG-100 construction, identical
        across all seven tiers and guarded by the cross-tier conformance suite.

        Issue #123: a non-default @sighash mode changes ONLY the single appended
        sighash flag byte in the derived DER signature (``push(flag) OP_CAT``,
        encoded ``01<flag>7e`` in the blob). This substitution is byte-exact
        equivalent to regenerating the blob with a different flag (the TS
        reference's ``emitCheckPreimageBinding(emit, sighashFlag)`` differs only
        in that push), so the default (None) blob is unchanged (zero golden
        churn) and every other mode swaps exactly that one byte.
        """
        # Ports #170: only the exact value "all" selects the compact blob.
        base_hex = _CHECK_PREIMAGE_BINDING_ALL_HEX if binding_variant == "all" else _CHECK_PREIMAGE_BINDING_HEX
        blob_hex = base_hex
        if sighash_flag is not None and sighash_flag != _SIGHASH_ALL_FORKID:
            blob_hex = _binding_hex_with_sighash_flag(sighash_flag, base_hex)
        self.emit_op(StackOp(
            op="raw_bytes",
            raw_bytes=bytes.fromhex(blob_hex),
            in_arity=1,
            out_arity=1,
        ))

    # -----------------------------------------------------------------
    # Preimage field extractors
    # -----------------------------------------------------------------

    def _lower_extractor(self, binding_name: str, func_name: str,
                         args: list[str], binding_index: int,
                         last_uses: dict[str, int]) -> None:
        if not args:
            raise RuntimeError(f"{func_name} requires 1 argument")

        arg = args[0]
        is_last = self._is_last_use(arg, binding_index, last_uses)
        self.bring_to_top(arg, is_last)
        self.sm.pop()  # consume the preimage from stack map

        if func_name == "extractVersion":
            self.emit_op(StackOp(op="push", value=big_int_push(4)))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
            self.sm.pop()
            self.sm.push("")
            self.sm.push("")
            self.emit_op(StackOp(op="drop"))
            self.sm.pop()
            self._emit_unsigned_bin2num()  # UNSIGNED 32-bit wire field (W1)

        elif func_name == "extractHashPrevouts":
            self.emit_op(StackOp(op="push", value=big_int_push(4)))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
            self.sm.pop()
            self.sm.push("")
            self.sm.push("")
            self.emit_op(StackOp(op="nip"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
            self.emit_op(StackOp(op="push", value=big_int_push(32)))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
            self.sm.pop()  # pop position (32)
            self.sm.pop()  # pop data being split
            self.sm.push("")
            self.sm.push("")
            self.emit_op(StackOp(op="drop"))
            self.sm.pop()

        elif func_name == "extractHashSequence":
            self.emit_op(StackOp(op="push", value=big_int_push(36)))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
            self.sm.pop()
            self.sm.push("")
            self.sm.push("")
            self.emit_op(StackOp(op="nip"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
            self.emit_op(StackOp(op="push", value=big_int_push(32)))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
            self.sm.pop()  # pop position (32)
            self.sm.pop()  # pop data being split
            self.sm.push("")
            self.sm.push("")
            self.emit_op(StackOp(op="drop"))
            self.sm.pop()

        elif func_name == "extractOutpoint":
            self.emit_op(StackOp(op="push", value=big_int_push(68)))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
            self.sm.pop()
            self.sm.push("")
            self.sm.push("")
            self.emit_op(StackOp(op="nip"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
            self.emit_op(StackOp(op="push", value=big_int_push(36)))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
            self.sm.pop()  # pop position (36)
            self.sm.pop()  # pop data being split
            self.sm.push("")
            self.sm.push("")
            self.emit_op(StackOp(op="drop"))
            self.sm.pop()

        elif func_name == "extractSigHashType":
            # End-relative: last 4 bytes
            self.emit_op(StackOp(op="opcode", code="OP_SIZE"))
            self.sm.push("")
            self.sm.push("")
            self.emit_op(StackOp(op="push", value=big_int_push(4)))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SUB"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
            self.sm.push("")
            self.emit_op(StackOp(op="nip"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
            self._emit_unsigned_bin2num()  # UNSIGNED 32-bit wire field (W1)

        elif func_name == "extractLocktime":
            self.emit_op(StackOp(op="opcode", code="OP_SIZE"))
            self.sm.push("")
            self.sm.push("")
            self.emit_op(StackOp(op="push", value=big_int_push(8)))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SUB"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
            self.sm.push("")
            self.emit_op(StackOp(op="nip"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
            self.emit_op(StackOp(op="push", value=big_int_push(4)))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
            self.sm.pop()  # pop position (4)
            self.sm.pop()  # pop value being split
            self.sm.push("")
            self.sm.push("")
            self.emit_op(StackOp(op="drop"))
            self.sm.pop()
            self._emit_unsigned_bin2num()  # UNSIGNED 32-bit wire field (W1)

        elif func_name in ("extractOutputHash", "extractOutputs"):
            self.emit_op(StackOp(op="opcode", code="OP_SIZE"))
            self.sm.push("")
            self.sm.push("")
            self.emit_op(StackOp(op="push", value=big_int_push(40)))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SUB"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
            self.sm.push("")
            self.emit_op(StackOp(op="nip"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
            self.emit_op(StackOp(op="push", value=big_int_push(32)))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
            self.sm.push("")
            self.emit_op(StackOp(op="drop"))
            self.sm.pop()

        elif func_name == "extractAmount":
            self.emit_op(StackOp(op="opcode", code="OP_SIZE"))
            self.sm.push("")
            self.sm.push("")
            self.emit_op(StackOp(op="push", value=big_int_push(52)))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SUB"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
            self.sm.push("")
            self.emit_op(StackOp(op="nip"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
            self.emit_op(StackOp(op="push", value=big_int_push(8)))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
            self.sm.pop()  # pop position (8)
            self.sm.pop()  # pop value being split
            self.sm.push("")
            self.sm.push("")
            self.emit_op(StackOp(op="drop"))
            self.sm.pop()
            self.emit_op(StackOp(op="opcode", code="OP_BIN2NUM"))

        elif func_name == "extractSequence":
            self.emit_op(StackOp(op="opcode", code="OP_SIZE"))
            self.sm.push("")
            self.sm.push("")
            self.emit_op(StackOp(op="push", value=big_int_push(44)))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SUB"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
            self.sm.push("")
            self.emit_op(StackOp(op="nip"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
            self.emit_op(StackOp(op="push", value=big_int_push(4)))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
            self.sm.push("")
            self.emit_op(StackOp(op="drop"))
            self.sm.pop()
            self._emit_unsigned_bin2num()  # UNSIGNED 32-bit wire field (W1)

        elif func_name == "extractScriptCode":
            self.emit_op(StackOp(op="push", value=big_int_push(104)))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
            self.sm.pop()
            self.sm.push("")
            self.sm.push("")
            self.emit_op(StackOp(op="nip"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SIZE"))
            self.sm.push("")
            self.emit_op(StackOp(op="push", value=big_int_push(52)))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SUB"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
            self.sm.push("")
            self.emit_op(StackOp(op="drop"))
            self.sm.pop()

        elif func_name == "extractInputIndex":
            self.emit_op(StackOp(op="push", value=big_int_push(100)))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
            self.sm.pop()
            self.sm.push("")
            self.sm.push("")
            self.emit_op(StackOp(op="nip"))
            self.sm.pop()
            self.sm.pop()
            self.sm.push("")
            self.emit_op(StackOp(op="push", value=big_int_push(4)))
            self.sm.push("")
            self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
            self.sm.pop()  # pop position (4)
            self.sm.pop()  # pop value being split
            self.sm.push("")
            self.sm.push("")
            self.emit_op(StackOp(op="drop"))
            self.sm.pop()
            self.emit_op(StackOp(op="opcode", code="OP_BIN2NUM"))

        else:
            raise RuntimeError(f"unknown extractor: {func_name}")

        # Rename top of stack to the binding name
        self.sm.pop()
        self.sm.push(binding_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # reverseBytes
    # -----------------------------------------------------------------

    def _lower_reverse_bytes(self, binding_name: str, args: list[str],
                             binding_index: int, last_uses: dict[str, int]) -> None:
        if not args:
            raise RuntimeError("reverseBytes requires 1 argument")

        arg = args[0]
        is_last = self._is_last_use(arg, binding_index, last_uses)
        self.bring_to_top(arg, is_last)
        self.sm.pop()

        # Push empty result (OP_0), swap so data is on top
        self.emit_op(StackOp(op="push", value=big_int_push(0)))
        self.emit_op(StackOp(op="swap"))

        # 520 iterations (max BSV element size)
        for _ in range(520):
            self.emit_op(StackOp(op="opcode", code="OP_DUP"))
            self.emit_op(StackOp(op="opcode", code="OP_SIZE"))
            self.emit_op(StackOp(op="nip"))
            self.emit_op(StackOp(
                op="if",
                then=[
                    StackOp(op="push", value=big_int_push(1)),
                    StackOp(op="opcode", code="OP_SPLIT"),
                    StackOp(op="swap"),
                    StackOp(op="rot"),
                    StackOp(op="opcode", code="OP_CAT"),
                    StackOp(op="swap"),
                ],
            ))

        # Stack: [reversed_result, remainder]. D12 BM-F3: the remainder is
        # empty only when the input fit in the 520 unrolled iterations. It used
        # to be dropped unchecked, so a longer input "reversed" to the reverse
        # of its first 520 bytes and the rest was silently discarded. Fail
        # closed instead: the script aborts unless the remainder is empty
        # (OP_0 OP_EQUALVERIFY consumes it).
        self.emit_op(StackOp(op="push", value=big_int_push(0)))
        self.emit_op(StackOp(op="opcode", code="OP_EQUALVERIFY"))

        self.sm.push(binding_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # __array_access (byte-level indexing)
    # -----------------------------------------------------------------

    def _lower_array_access(self, binding_name: str, args: list[str],
                            binding_index: int, last_uses: dict[str, int]) -> None:
        if len(args) < 2:
            raise RuntimeError("__array_access requires 2 arguments (object, index)")

        obj, index = args[0], args[1]

        obj_consume = self._operand_consume(obj, args, binding_index, last_uses)
        self.bring_to_top(obj, obj_consume)

        index_consume = self._operand_consume(index, args, binding_index, last_uses)
        self.bring_to_top(index, index_consume)

        # OP_SPLIT at index
        self.sm.pop()
        self.sm.pop()
        self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
        self.sm.push("")  # left part
        self.sm.push("")  # right part

        # OP_NIP: discard left
        self.emit_op(StackOp(op="nip"))
        self.sm.pop()
        right_part = self.sm.pop()
        self.sm.push(right_part)

        # Push 1 for the next split
        self.emit_op(StackOp(op="push", value=big_int_push(1)))
        self.sm.push("")

        # OP_SPLIT
        self.sm.pop()
        self.sm.pop()
        self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
        self.sm.push("")  # first byte
        self.sm.push("")  # rest

        # OP_DROP rest
        self.emit_op(StackOp(op="drop"))
        self.sm.pop()
        self.sm.pop()
        self.sm.push("")

        # <00> OP_CAT OP_BIN2NUM: read the byte UNSIGNED, 0..255 (F-0166).
        # A bare OP_BIN2NUM reads it sign-magnitude (0x80 = -0, 0x81..0xff =
        # -1..-127) while the interpreter and the source read 0..255, so
        # `assert(data[0n] < 100n)` accepted 0xff on chain.
        self._emit_unsigned_bin2num()
        self.sm.pop()

        self.sm.push(binding_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # substr
    # -----------------------------------------------------------------

    def _lower_substr(self, binding_name: str, args: list[str],
                      binding_index: int, last_uses: dict[str, int]) -> None:
        if len(args) < 3:
            raise RuntimeError("substr requires 3 arguments")

        data, start, length = args[0], args[1], args[2]

        data_consume = self._operand_consume(data, args, binding_index, last_uses)
        self.bring_to_top(data, data_consume)

        start_consume = self._operand_consume(start, args, binding_index, last_uses)
        self.bring_to_top(start, start_consume)

        # Split at start position
        self.sm.pop()
        self.sm.pop()
        self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
        self.sm.push("")  # left (discard)
        self.sm.push("")  # right (keep)

        # NIP
        self.emit_op(StackOp(op="nip"))
        self.sm.pop()
        right_part = self.sm.pop()
        self.sm.push(right_part)

        # Push length
        len_consume = self._operand_consume(length, args, binding_index, last_uses)
        self.bring_to_top(length, len_consume)

        # Split at length
        self.sm.pop()
        self.sm.pop()
        self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
        self.sm.push("")  # result (keep)
        self.sm.push("")  # remainder (discard)

        # DROP remainder
        self.emit_op(StackOp(op="drop"))
        self.sm.pop()
        self.sm.pop()

        self.sm.push(binding_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # verifyRabinSig
    # -----------------------------------------------------------------

    def _lower_verify_rabin_sig(self, binding_name: str, args: list[str],
                                binding_index: int, last_uses: dict[str, int]) -> None:
        """Lower verifyRabinSig(msg, sig, padding, pubKey).

        The 10-opcode emission delegates to ``codegen.rabin``.
        Stack input (bottom->top): msg sig padding pubKey -> Stack output: bool
        """
        if len(args) < 4:
            raise RuntimeError("verifyRabinSig requires 4 arguments")

        # Bring all 4 args to the top in argument order: msg sig padding pubKey
        for arg in args:
            self.bring_to_top(arg, self._operand_consume(arg, args, binding_index, last_uses))

        # Pop all 4 args
        for _ in range(4):
            self.sm.pop()

        from runar_compiler.codegen.rabin import emit_verify_rabin_sig
        emit_verify_rabin_sig(lambda op: self.emit_op(op))

        self.sm.push(binding_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # sign
    # -----------------------------------------------------------------

    def _lower_sign(self, binding_name: str, args: list[str],
                    binding_index: int, last_uses: dict[str, int]) -> None:
        if not args:
            raise RuntimeError("sign requires 1 argument")
        x = args[0]

        x_is_last = self._is_last_use(x, binding_index, last_uses)
        self.bring_to_top(x, x_is_last)
        self.sm.pop()

        self.emit_op(StackOp(op="opcode", code="OP_DUP"))
        self.emit_op(StackOp(
            op="if",
            then=[
                StackOp(op="opcode", code="OP_DUP"),
                StackOp(op="opcode", code="OP_ABS"),
                StackOp(op="swap"),
                StackOp(op="opcode", code="OP_DIV"),
            ],
        ))

        self.sm.push(binding_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # right
    # -----------------------------------------------------------------

    def _lower_right(self, binding_name: str, args: list[str],
                     binding_index: int, last_uses: dict[str, int]) -> None:
        if len(args) < 2:
            raise RuntimeError("right requires 2 arguments")
        data, length = args[0], args[1]

        data_consume = self._operand_consume(data, args, binding_index, last_uses)
        self.bring_to_top(data, data_consume)

        length_consume = self._operand_consume(length, args, binding_index, last_uses)
        self.bring_to_top(length, length_consume)

        self.sm.pop()
        self.sm.pop()

        self.emit_op(StackOp(op="swap"))
        self.emit_op(StackOp(op="opcode", code="OP_SIZE"))
        self.emit_op(StackOp(op="rot"))
        self.emit_op(StackOp(op="opcode", code="OP_SUB"))
        self.emit_op(StackOp(op="opcode", code="OP_SPLIT"))
        self.emit_op(StackOp(op="nip"))

        self.sm.push(binding_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # Math builtins
    # -----------------------------------------------------------------

    def _lower_safe_div_mod(self, binding_name: str, func_name: str,
                            args: list[str], binding_index: int,
                            last_uses: dict[str, int]) -> None:
        if len(args) < 2:
            raise RuntimeError(f"{func_name} requires 2 arguments")
        a, b = args[0], args[1]

        a_consume = self._operand_consume(a, args, binding_index, last_uses)
        self.bring_to_top(a, a_consume)

        b_consume = self._operand_consume(b, args, binding_index, last_uses)
        self.bring_to_top(b, b_consume)

        # DUP b, check non-zero, then divide/mod
        self.emit_op(StackOp(op="opcode", code="OP_DUP"))
        self.sm.push("")
        self.emit_op(StackOp(op="opcode", code="OP_0NOTEQUAL"))
        self.emit_op(StackOp(op="opcode", code="OP_VERIFY"))
        self.sm.pop()

        self.sm.pop()
        self.sm.pop()
        opcode = "OP_DIV" if func_name == "safediv" else "OP_MOD"
        self.emit_op(StackOp(op="opcode", code=opcode))

        self.sm.push(binding_name)
        self._track_depth()

    def _lower_clamp(self, binding_name: str, args: list[str],
                     binding_index: int, last_uses: dict[str, int]) -> None:
        if len(args) < 3:
            raise RuntimeError("clamp requires 3 arguments")
        val, lo, hi = args[0], args[1], args[2]

        val_consume = self._operand_consume(val, args, binding_index, last_uses)
        self.bring_to_top(val, val_consume)

        lo_consume = self._operand_consume(lo, args, binding_index, last_uses)
        self.bring_to_top(lo, lo_consume)

        self.sm.pop()
        self.sm.pop()
        self.emit_op(StackOp(op="opcode", code="OP_MAX"))
        self.sm.push("")

        hi_consume = self._operand_consume(hi, args, binding_index, last_uses)
        self.bring_to_top(hi, hi_consume)

        self.sm.pop()
        self.sm.pop()
        self.emit_op(StackOp(op="opcode", code="OP_MIN"))

        self.sm.push(binding_name)
        self._track_depth()

    def _lower_pow(self, binding_name: str, args: list[str],
                   binding_index: int, last_uses: dict[str, int]) -> None:
        if len(args) < 2:
            raise RuntimeError("pow requires 2 arguments")
        base, exp = args[0], args[1]

        base_consume = self._operand_consume(base, args, binding_index, last_uses)
        self.bring_to_top(base, base_consume)

        exp_consume = self._operand_consume(exp, args, binding_index, last_uses)
        self.bring_to_top(exp, exp_consume)

        self.sm.pop()
        self.sm.pop()

        # THE DOMAIN IS ENFORCED, NOT DOCUMENTED (R-169, the `pow` half).
        # The 32 rounds below compute base^min(exp, 32). Before this guard an
        # exponent outside 0..32 returned that CLAMPED value with no error,
        # while frontend/constant_fold.py computed the true power for
        # exp <= 256 — so for 33 <= exp <= 256 the fold-ON and fold-OFF scripts
        # accepted mutually exclusive inputs. A negative exponent was a third
        # disagreement: script returned 1, interpreter threw, folder declined.
        # Six bytes per callsite refuse the whole outside.
        self.emit_op(StackOp(op="opcode", code="OP_DUP"))          # base exp exp
        self.emit_op(StackOp(op="push", value=big_int_push(0)))    # base exp exp 0
        self.emit_op(StackOp(op="push",
                             value=big_int_push(POW_EXPONENT_LIMIT + 1)))  # ... 33
        self.emit_op(StackOp(op="opcode", code="OP_WITHIN"))       # base exp (0<=exp<33)
        self.emit_op(StackOp(op="opcode", code="OP_VERIFY"))       # base exp

        self.emit_op(StackOp(op="swap"))                          # exp base
        self.emit_op(StackOp(op="push", value=big_int_push(1)))   # exp base 1(acc)

        for i in range(POW_EXPONENT_LIMIT):
            self.emit_op(StackOp(op="push", value=big_int_push(2)))
            self.emit_op(StackOp(op="opcode", code="OP_PICK"))
            self.emit_op(StackOp(op="push", value=big_int_push(i)))
            self.emit_op(StackOp(op="opcode", code="OP_GREATERTHAN"))
            self.emit_op(StackOp(
                op="if",
                then=[
                    StackOp(op="over"),
                    StackOp(op="opcode", code="OP_MUL"),
                ],
            ))
        # Stack: exp base result
        self.emit_op(StackOp(op="nip"))  # exp result
        self.emit_op(StackOp(op="nip"))  # result

        self.sm.push(binding_name)
        self._track_depth()

    def _lower_mul_div(self, binding_name: str, args: list[str],
                       binding_index: int, last_uses: dict[str, int]) -> None:
        if len(args) < 3:
            raise RuntimeError("mulDiv requires 3 arguments")
        a, b, c = args[0], args[1], args[2]

        a_consume = self._operand_consume(a, args, binding_index, last_uses)
        self.bring_to_top(a, a_consume)
        b_consume = self._operand_consume(b, args, binding_index, last_uses)
        self.bring_to_top(b, b_consume)

        self.sm.pop()
        self.sm.pop()
        self.emit_op(StackOp(op="opcode", code="OP_MUL"))
        self.sm.push("")

        c_consume = self._operand_consume(c, args, binding_index, last_uses)
        self.bring_to_top(c, c_consume)

        self.sm.pop()
        self.sm.pop()
        self.emit_op(StackOp(op="opcode", code="OP_DIV"))

        self.sm.push(binding_name)
        self._track_depth()

    def _lower_percent_of(self, binding_name: str, args: list[str],
                          binding_index: int, last_uses: dict[str, int]) -> None:
        if len(args) < 2:
            raise RuntimeError("percentOf requires 2 arguments")
        amount, bps = args[0], args[1]

        amount_consume = self._operand_consume(amount, args, binding_index, last_uses)
        self.bring_to_top(amount, amount_consume)
        bps_consume = self._operand_consume(bps, args, binding_index, last_uses)
        self.bring_to_top(bps, bps_consume)

        self.sm.pop()
        self.sm.pop()
        self.emit_op(StackOp(op="opcode", code="OP_MUL"))
        self.sm.push("")

        self.emit_op(StackOp(op="push", value=big_int_push(10000)))
        self.sm.push("")

        self.sm.pop()
        self.sm.pop()
        self.emit_op(StackOp(op="opcode", code="OP_DIV"))

        self.sm.push(binding_name)
        self._track_depth()

    def _lower_sqrt(self, binding_name: str, args: list[str],
                    binding_index: int, last_uses: dict[str, int]) -> None:
        """sqrt(n) — integer square root via Newton's method, 256 rounds.

        Algorithm, identical to the constant folder and the reference interpreter so
        that all three agree at every input (R-169):

            guess = n
            repeat 256 times:
              next  = (guess + n / guess) / 2
              guess = min(guess, next)        # the convergence break

        OP_MIN IS the break. Bitcoin Script has no loops, so the rounds are unrolled
        and unconditional; what stops them changing the answer is that the Newton
        sequence seeded at guess = n is strictly DECREASING while guess > isqrt(n)
        and non-decreasing once guess == isqrt(n). Clamping each round to the running
        minimum makes isqrt(n) a fixed point and every post-convergence round a
        no-op. Without the clamp the iteration reaches isqrt(n) and then OSCILLATES
        between it and isqrt(n)+1, so a fixed round count returns whichever side the
        parity lands on — sqrt(8) = 3, sqrt(63) = 8.

        256 matches the folder's bound, because seeded at guess = n the iterate only
        halves per round until it nears sqrt(n): a correct answer needs ~log2(n)/2
        rounds (20 for 32-bit, 37 for 64-bit, 135 for 256-bit). The previous 16 was
        short by an unbounded margin, not a tuning margin — sqrt(10^12) came out as
        15280627.

        DOMAIN: exact for every 0 <= n < 2^497, and both ends are ENFORCED, because
        outside them the iteration returns a wrong number rather than failing:

            OP_DUP <0> OP_GREATERTHANOREQUAL OP_VERIFY    ; n >= 0
            OP_SIZE <63> OP_LESSTHAN OP_VERIFY            ; n fits in 62 bytes

        A minimally-encoded script number of at most 62 bytes is at most 2^495 - 1,
        so the enforced domain is 0 <= n < 2^495. The upper guard is not theoretical:
        a 500-byte n ran to completion on the real ScriptVM and returned a wrong root
        with no error. A negative n is a fixed point of the min-clamped recurrence
        and would come back as n itself, so it is refused too — the folder declines
        and the interpreter throws on the same bound, leaving all three in agreement.
        """
        if not args:
            raise RuntimeError("sqrt requires 1 argument")
        n = args[0]

        n_is_last = self._is_last_use(n, binding_index, last_uses)
        self.bring_to_top(n, n_is_last)
        self.sm.pop()

        # Domain guards; both leave n on the stack.
        self.emit_op(StackOp(op="opcode", code="OP_DUP"))
        self.emit_op(StackOp(op="push", value=big_int_push(0)))
        self.emit_op(StackOp(op="opcode", code="OP_GREATERTHANOREQUAL"))
        self.emit_op(StackOp(op="opcode", code="OP_VERIFY"))
        self.emit_op(StackOp(op="opcode", code="OP_SIZE"))
        self.emit_op(StackOp(op="push", value=big_int_push(63)))
        self.emit_op(StackOp(op="opcode", code="OP_LESSTHAN"))
        self.emit_op(StackOp(op="opcode", code="OP_VERIFY"))

        self.emit_op(StackOp(op="opcode", code="OP_DUP"))

        # Build Newton iteration ops for the then-branch
        newton_ops: list[StackOp] = []
        newton_ops.append(StackOp(op="opcode", code="OP_DUP"))  # n guess(=n)

        SQRT_ITERATIONS = 256
        for _ in range(SQRT_ITERATIONS):
            newton_ops.append(StackOp(op="over"))
            newton_ops.append(StackOp(op="over"))
            newton_ops.append(StackOp(op="opcode", code="OP_DIV"))
            newton_ops.append(StackOp(op="over"))
            newton_ops.append(StackOp(op="opcode", code="OP_ADD"))
            newton_ops.append(StackOp(op="push", value=big_int_push(2)))
            newton_ops.append(StackOp(op="opcode", code="OP_DIV"))
            newton_ops.append(StackOp(op="opcode", code="OP_MIN"))

        newton_ops.append(StackOp(op="nip"))  # result (drop n)

        self.emit_op(StackOp(op="if", then=newton_ops))

        self.sm.push(binding_name)
        self._track_depth()

    def _lower_gcd(self, binding_name: str, args: list[str],
                   binding_index: int, last_uses: dict[str, int]) -> None:
        if len(args) < 2:
            raise RuntimeError("gcd requires 2 arguments")
        a, b = args[0], args[1]

        a_consume = self._operand_consume(a, args, binding_index, last_uses)
        self.bring_to_top(a, a_consume)
        b_consume = self._operand_consume(b, args, binding_index, last_uses)
        self.bring_to_top(b, b_consume)

        self.sm.pop()
        self.sm.pop()

        # Stack: a b -> |a| |b|
        self.emit_op(StackOp(op="opcode", code="OP_ABS"))
        self.emit_op(StackOp(op="swap"))
        self.emit_op(StackOp(op="opcode", code="OP_ABS"))
        self.emit_op(StackOp(op="swap"))

        GCD_ITERATIONS = 256
        for _ in range(GCD_ITERATIONS):
            self.emit_op(StackOp(op="opcode", code="OP_DUP"))
            self.emit_op(StackOp(op="opcode", code="OP_0NOTEQUAL"))
            self.emit_op(StackOp(
                op="if",
                then=[
                    StackOp(op="opcode", code="OP_TUCK"),
                    StackOp(op="opcode", code="OP_MOD"),
                ],
            ))

        # Stack: a b. b != 0 means 256 rounds were not enough, and a is a
        # partial remainder, not the gcd: abort (F-0049).
        self.emit_op(StackOp(op="opcode", code="OP_NOT"))
        self.emit_op(StackOp(op="opcode", code="OP_VERIFY"))

        self.sm.push(binding_name)
        self._track_depth()

    def _lower_divmod(self, binding_name: str, args: list[str],
                      binding_index: int, last_uses: dict[str, int]) -> None:
        if len(args) < 2:
            raise RuntimeError("divmod requires 2 arguments")
        a, b = args[0], args[1]

        a_consume = self._operand_consume(a, args, binding_index, last_uses)
        self.bring_to_top(a, a_consume)
        b_consume = self._operand_consume(b, args, binding_index, last_uses)
        self.bring_to_top(b, b_consume)

        self.sm.pop()
        self.sm.pop()

        self.emit_op(StackOp(op="opcode", code="OP_2DUP"))
        self.emit_op(StackOp(op="opcode", code="OP_DIV"))
        self.emit_op(StackOp(op="opcode", code="OP_ROT"))
        self.emit_op(StackOp(op="opcode", code="OP_ROT"))
        self.emit_op(StackOp(op="opcode", code="OP_MOD"))
        self.emit_op(StackOp(op="drop"))

        self.sm.push(binding_name)
        self._track_depth()

    def _lower_log2(self, binding_name: str, args: list[str],
                    binding_index: int, last_uses: dict[str, int]) -> None:
        """log2(n): exact floor(log2(n)) for every n > 0; n <= 0 aborts (N-103,
        user decision R86). No iteration cap: the bit length is read off the
        minimal Script-number encoding.

          OP_BIN2NUM                              n        (minimal re-encoding)
          OP_DUP OP_0 OP_GREATERTHAN OP_VERIFY    n        (n <= 0 aborts)
          OP_SIZE OP_1SUB OP_TUCK                 s-1 n s-1
          OP_SPLIT OP_NIP OP_BIN2NUM              s-1 t    (t = top byte, 0..127)
          OP_SWAP OP_8 OP_MUL OP_1SUB             t b      (b = 8(s-1) - 1)
          7 x [OP_OVER <c> OP_GREATERTHANOREQUAL OP_ADD], c = 1,2,4,..,64
          OP_NIP                                  b + #{c : t >= c}

        t = 0 only as the sign-padding byte, where n's bit length is exactly
        8(s-1). Mirrors 05-stack-lower.ts#lowerLog2.
        """
        if not args:
            raise RuntimeError("log2 requires 1 argument")
        n = args[0]

        n_is_last = self._is_last_use(n, binding_index, last_uses)
        self.bring_to_top(n, n_is_last)
        self.sm.pop()

        def op(code: str) -> None:
            self.emit_op(StackOp(op="opcode", code=code))

        op("OP_BIN2NUM")
        op("OP_DUP")
        self.emit_op(StackOp(op="push", value=big_int_push(0)))
        op("OP_GREATERTHAN")
        op("OP_VERIFY")
        op("OP_SIZE")
        op("OP_1SUB")
        op("OP_TUCK")
        op("OP_SPLIT")
        op("OP_NIP")
        op("OP_BIN2NUM")
        op("OP_SWAP")
        self.emit_op(StackOp(op="push", value=big_int_push(8)))
        op("OP_MUL")
        op("OP_1SUB")
        for c in (1, 2, 4, 8, 16, 32, 64):
            op("OP_OVER")
            self.emit_op(StackOp(op="push", value=big_int_push(c)))
            op("OP_GREATERTHANOREQUAL")
            op("OP_ADD")
        op("OP_NIP")

        self.sm.push(binding_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # WOTS+ signature verification
    # -----------------------------------------------------------------

    def _lower_verify_wots(self, binding_name: str, args: list[str],
                           binding_index: int, last_uses: dict[str, int]) -> None:
        """Brings all 3 args to the top, pops them, delegates to
        wots.emit_verify_wots, and pushes the boolean result."""
        if len(args) < 3:
            raise RuntimeError("verifyWOTS requires 3 arguments: msg, sig, pubkey")

        # Bring args to top
        for arg in args:
            self.bring_to_top(arg, self._operand_consume(arg, args, binding_index, last_uses))
        for _ in range(3):
            self.sm.pop()

        # Delegate to the WOTS+ codegen module
        from runar_compiler.codegen.wots import emit_verify_wots
        emit_verify_wots(lambda op: self.emit_op(op))

        self.sm.push(binding_name)
        self._track_depth()

    def _lower_verify_wots_plus(self, binding_name: str, args: list[str],
                                binding_index: int, last_uses: dict[str, int]) -> None:
        """RFC 8391 WOTS+ with the XMSS L-tree (wots_plus.py); same operand
        handling as _lower_verify_wots."""
        if len(args) < 3:
            raise RuntimeError("verifyWOTSPlus requires 3 arguments: msg, sig, pubkey")
        for arg in args:
            self.bring_to_top(arg, self._operand_consume(arg, args, binding_index, last_uses))
        for _ in range(3):
            self.sm.pop()

        from runar_compiler.codegen.wots_plus import emit_verify_wots_plus
        emit_verify_wots_plus(lambda op: self.emit_op(op))

        self.sm.push(binding_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # SLH-DSA (FIPS 205)
    # -----------------------------------------------------------------

    def _lower_verify_slh_dsa(self, binding_name: str, param_key: str,
                              args: list[str], binding_index: int,
                              last_uses: dict[str, int]) -> None:
        if len(args) < 3:
            raise RuntimeError("verifySLHDSA requires 3 arguments: msg, sig, pubkey")

        for arg in args:
            self.bring_to_top(arg, self._operand_consume(arg, args, binding_index, last_uses))
        for _ in range(3):
            self.sm.pop()

        # Delegate to the SLH-DSA codegen module.
        #
        # The try covers the IMPORT ONLY (R-299). It used to cover the call as
        # well, so an ImportError raised from inside the codegen module — a
        # missing transitive dependency, a typo'd import in that module — was
        # reported as "module not available. Please implement
        # runar_compiler.codegen.slh_dsa", sending the author to write a module
        # that is right there, with the real cause discarded. The `from exc`
        # keeps the cause attached for the case the message IS about.
        # The EC handler below has always been written this way.
        try:
            from runar_compiler.codegen.slh_dsa import emit_verify_slh_dsa
        except ImportError as exc:
            raise RuntimeError(
                "SLH-DSA codegen module not available. "
                "Please implement runar_compiler.codegen.slh_dsa."
            ) from exc
        emit_verify_slh_dsa(lambda op: self.emit_op(op), param_key)

        self.sm.push(binding_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # SHA-256 compression
    # -----------------------------------------------------------------

    def _lower_sha256_compress(self, binding_name: str, args: list[str],
                                binding_index: int, last_uses: dict[str, int]) -> None:
        if len(args) < 2:
            raise RuntimeError("sha256Compress requires 2 arguments: state, block")
        for arg in args:
            self.bring_to_top(arg, self._operand_consume(arg, args, binding_index, last_uses))
        for _ in range(2):
            self.sm.pop()

        from runar_compiler.codegen.sha256 import emit_sha256_compress
        emit_sha256_compress(lambda op: self.emit_op(op))

        self.sm.push(binding_name)
        self._track_depth()

    def _lower_sha256_finalize(self, binding_name: str, args: list[str],
                                binding_index: int, last_uses: dict[str, int]) -> None:
        if len(args) < 3:
            raise RuntimeError("sha256Finalize requires 3 arguments: state, remaining, msgBitLen")
        for arg in args:
            self.bring_to_top(arg, self._operand_consume(arg, args, binding_index, last_uses))
        for _ in range(3):
            self.sm.pop()

        from runar_compiler.codegen.sha256 import emit_sha256_finalize
        emit_sha256_finalize(lambda op: self.emit_op(op))

        self.sm.push(binding_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # BLAKE3 compression
    # -----------------------------------------------------------------

    def _lower_blake3_compress(self, binding_name: str, args: list[str],
                                binding_index: int, last_uses: dict[str, int]) -> None:
        if len(args) < 2:
            raise RuntimeError("blake3Compress requires 2 arguments: chainingValue, block")
        for arg in args:
            self.bring_to_top(arg, self._operand_consume(arg, args, binding_index, last_uses))
        for _ in range(2):
            self.sm.pop()

        from runar_compiler.codegen.blake3 import emit_blake3_compress
        emit_blake3_compress(lambda op: self.emit_op(op))

        self.sm.push(binding_name)
        self._track_depth()

    def _lower_blake3_hash(self, binding_name: str, args: list[str],
                            binding_index: int, last_uses: dict[str, int]) -> None:
        if len(args) < 1:
            raise RuntimeError("blake3Hash requires 1 argument: message")
        for arg in args:
            self.bring_to_top(arg, self._operand_consume(arg, args, binding_index, last_uses))
        for _ in range(1):
            self.sm.pop()

        from runar_compiler.codegen.blake3 import emit_blake3_hash
        emit_blake3_hash(lambda op: self.emit_op(op))

        self.sm.push(binding_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # EC builtins
    # -----------------------------------------------------------------

    def _lower_ec_builtin(self, binding_name: str, func_name: str,
                          args: list[str], binding_index: int,
                          last_uses: dict[str, int]) -> None:
        # Bring args to top in order
        for arg in args:
            consume = self._operand_consume(arg, args, binding_index, last_uses)
            self.bring_to_top(arg, consume)
        for _ in args:
            self.sm.pop()

        # Delegate to the EC codegen module
        try:
            from runar_compiler.codegen import ec as ec_mod
        except ImportError:
            raise RuntimeError(
                "EC codegen module not available. "
                "Please implement runar_compiler.codegen.ec."
            )

        emit_fn = lambda op: self.emit_op(op)

        dispatch = {
            "ecAdd": ec_mod.emit_ec_add,
            "ecMul": ec_mod.emit_ec_mul,
            "ecMulGen": ec_mod.emit_ec_mul_gen,
            "ecNegate": ec_mod.emit_ec_negate,
            "ecOnCurve": ec_mod.emit_ec_on_curve,
            "ecModReduce": ec_mod.emit_ec_mod_reduce,
            "ecEncodeCompressed": ec_mod.emit_ec_encode_compressed,
            "ecMakePoint": ec_mod.emit_ec_make_point,
            "ecPointX": ec_mod.emit_ec_point_x,
            "ecPointY": ec_mod.emit_ec_point_y,
        }

        fn = dispatch.get(func_name)
        if fn is None:
            raise RuntimeError(f"unknown EC builtin: {func_name}")
        fn(emit_fn)

        self.sm.push(binding_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # NIST EC builtins (P-256 and P-384)
    # -----------------------------------------------------------------

    def _lower_nist_ec_builtin(self, binding_name: str, func_name: str,
                               args: list[str], binding_index: int,
                               last_uses: dict[str, int]) -> None:
        for arg in args:
            consume = self._operand_consume(arg, args, binding_index, last_uses)
            self.bring_to_top(arg, consume)
        for _ in args:
            self.sm.pop()

        from runar_compiler.codegen import p256_p384 as nist_mod

        dispatch = {
            "p256Add":              nist_mod.emit_p256_add,
            "p256Mul":              nist_mod.emit_p256_mul,
            "p256MulGen":           nist_mod.emit_p256_mul_gen,
            "p256Negate":           nist_mod.emit_p256_negate,
            "p256OnCurve":          nist_mod.emit_p256_on_curve,
            "p256EncodeCompressed": nist_mod.emit_p256_encode_compressed,
            "p384Add":              nist_mod.emit_p384_add,
            "p384Mul":              nist_mod.emit_p384_mul,
            "p384MulGen":           nist_mod.emit_p384_mul_gen,
            "p384Negate":           nist_mod.emit_p384_negate,
            "p384OnCurve":          nist_mod.emit_p384_on_curve,
            "p384EncodeCompressed": nist_mod.emit_p384_encode_compressed,
        }

        fn = dispatch.get(func_name)
        if fn is None:
            raise RuntimeError(f"unknown NIST EC builtin: {func_name}")
        fn(lambda op: self.emit_op(op))

        self.sm.push(binding_name)
        self._track_depth()

    def _lower_verify_ecdsa(self, binding_name: str, func_name: str,
                            args: list[str], binding_index: int,
                            last_uses: dict[str, int]) -> None:
        for arg in args:
            consume = self._operand_consume(arg, args, binding_index, last_uses)
            self.bring_to_top(arg, consume)
        for _ in args:
            self.sm.pop()

        from runar_compiler.codegen import p256_p384 as nist_mod

        emit_fn = lambda op: self.emit_op(op)
        if func_name == "verifyECDSA_P256":
            nist_mod.emit_verify_ecdsa_p256(emit_fn)
        else:
            nist_mod.emit_verify_ecdsa_p384(emit_fn)

        self.sm.push(binding_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # Baby Bear field arithmetic builtins
    # -----------------------------------------------------------------

    def _lower_bb_builtin(self, binding_name: str, func_name: str,
                          args: list[str], binding_index: int,
                          last_uses: dict[str, int]) -> None:
        # Bring args to top in order
        for arg in args:
            consume = self._operand_consume(arg, args, binding_index, last_uses)
            self.bring_to_top(arg, consume)
        for _ in args:
            self.sm.pop()

        # Delegate to the Baby Bear codegen module
        from runar_compiler.codegen.babybear import dispatch_bb_builtin
        emit_fn = lambda op: self.emit_op(op)
        dispatch_bb_builtin(func_name, emit_fn)

        self.sm.push(binding_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # KoalaBear field arithmetic builtins
    # -----------------------------------------------------------------

    def _lower_kb_builtin(self, binding_name: str, func_name: str,
                          args: list[str], binding_index: int,
                          last_uses: dict[str, int]) -> None:
        # Bring args to top in order
        for arg in args:
            consume = self._operand_consume(arg, args, binding_index, last_uses)
            self.bring_to_top(arg, consume)
        for _ in args:
            self.sm.pop()

        # Delegate to the KoalaBear codegen module
        from runar_compiler.codegen.koalabear import dispatch_kb_builtin
        emit_fn = lambda op: self.emit_op(op)
        dispatch_kb_builtin(func_name, emit_fn)

        self.sm.push(binding_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # BN254 field and G1 builtins
    # -----------------------------------------------------------------

    def _lower_bn254_builtin(self, binding_name: str, func_name: str,
                             args: list[str], binding_index: int,
                             last_uses: dict[str, int]) -> None:
        # Bring args to top in order
        for arg in args:
            consume = self._operand_consume(arg, args, binding_index, last_uses)
            self.bring_to_top(arg, consume)
        for _ in args:
            self.sm.pop()

        # Delegate to the BN254 codegen module
        from runar_compiler.codegen.bn254 import dispatch_bn254_builtin
        emit_fn = lambda op: self.emit_op(op)
        dispatch_bn254_builtin(func_name, emit_fn)

        self.sm.push(binding_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # Poseidon2 KoalaBear Merkle proof verification
    # -----------------------------------------------------------------

    def _lower_merkle_root_poseidon2_kb(self, binding_name: str, args: list[str],
                                         binding_index: int,
                                         last_uses: dict[str, int]) -> None:
        # args: [leaf_0..leaf_7, sib0_0..sib0_7, ..., sib(D-1)_0..sib(D-1)_7, index, depth]
        # depth must be a compile-time constant (last argument)
        n_args = len(args)
        if n_args < 10:
            raise RuntimeError(
                f"merkleRootPoseidon2KB requires at least 10 arguments, got {n_args}"
            )

        # Extract depth constant from ANF binding (last arg)
        depth_arg = args[n_args - 1]
        depth = self._literal_int_at(depth_arg, binding_index)
        if depth is None:
            raise RuntimeError(
                f"merkleRootPoseidon2KB: depth (last argument) must be a compile-time "
                f"constant integer literal. Got a runtime value for '{depth_arg}'."
            )
        # The bound is 32, not 64 (F-260, mirrors Go R-172): emit_poseidon2_merkle_root
        # refuses anything above 32, so a gate at 64 let 33..64 through to die in
        # the emitter under its internal name.
        if depth < 1 or depth > 32:
            raise RuntimeError(
                f"merkleRootPoseidon2KB: depth must be between 1 and 32, got {depth}"
            )

        # Validate argument count: 8 leaf + depth*8 proof + 1 index + 1 depth
        expected_args = 8 + depth * 8 + 1 + 1
        if n_args != expected_args:
            raise RuntimeError(
                f"merkleRootPoseidon2KB: expected {expected_args} arguments "
                f"(8 leaf + {depth}*8 proof + index + depth), got {n_args}"
            )

        # Remove depth from the real stack FIRST (compile-time constant, not runtime).
        # A depth binding that is read again stays.
        if self.sm.has(depth_arg) and self._operand_consume(depth_arg, args, binding_index, last_uses):
            self.bring_to_top(depth_arg, True)
            self.emit_op(StackOp(op="drop"))
            self.sm.pop()

        # Bring all runtime args (leaf*8 + proof*depth*8 + index) to stack top in order
        from runar_compiler.codegen.poseidon2_merkle import (
            emit_poseidon2_kb_canonical_limb_gate,
            emit_poseidon2_merkle_root,
            emit_poseidon2_root_pack,
        )
        runtime_arg_count = n_args - 1  # all except depth
        for i in range(runtime_arg_count):
            arg = args[i]
            consume = self._operand_consume(arg, args, binding_index, last_uses)
            self.bring_to_top(arg, consume)
            # F-0046: every leaf/sibling limb must be canonical (0 <= x < p);
            # the index (last runtime arg) has its own R-120 gate. Mirrors Go.
            if i < runtime_arg_count - 1:
                emit_poseidon2_kb_canonical_limb_gate(lambda op: self.emit_op(op))
        # Pop all runtime args -- the codegen consumes them and produces 8 results
        for _ in range(runtime_arg_count):
            self.sm.pop()

        emit_fn = lambda op: self.emit_op(op)
        emit_poseidon2_merkle_root(emit_fn, depth)

        # The codegen leaves 8 elements on the stack (root_0..root_7, root_7 on
        # top) but the type system models the result as one bigint. F-092: this
        # used to be reconciled with seven OP_NIPs, discarding root_0..root_6.
        # Pack all eight limbs base-2^32 instead, matching Go's
        # EmitPoseidon2RootPack byte for byte (Go-only-parity policy).
        emit_poseidon2_root_pack(emit_fn)
        self.sm.push(binding_name)
        self._track_depth()

    # -----------------------------------------------------------------
    # Merkle proof verification builtins
    # -----------------------------------------------------------------

    def _literal_int_at(self, ref: str, binding_index: int) -> int | None:
        """The integer literal ``ref`` holds at ``binding_index`` of the body
        being lowered, or None (F-0404).

        The last binding of the name before that index must be that literal, and
        nothing nested in between may bind the name. A name bound only outside
        the body (a parameter, an enclosing scope, the caller of an inlined
        helper) has no literal here.
        """
        for b in reversed(self.current_body[:binding_index]):
            if b.name == ref:
                return b.value.const_int if b.value.kind == "load_const" else None
            if _binds_nested(b.value, ref):
                return None
        return None

    def _lower_merkle_root(self, binding_name: str, func_name: str,
                           args: list[str], binding_index: int,
                           last_uses: dict[str, int]) -> None:
        # args: [leaf, proof, index, depth]
        # depth must be a compile-time constant
        if len(args) != 4:
            raise RuntimeError(
                f"{func_name} requires exactly 4 arguments (leaf, proof, index, depth)"
            )

        # Extract depth constant from ANF binding
        depth_arg = args[3]
        depth = self._literal_int_at(depth_arg, binding_index)
        if depth is None:
            raise RuntimeError(
                f"{func_name}: depth (4th argument) must be a compile-time constant "
                f"integer literal. Got a runtime value for '{depth_arg}'."
            )
        if depth < 1 or depth > 64:
            raise RuntimeError(
                f"{func_name}: depth must be between 1 and 64, got {depth}"
            )

        # Remove depth from the real stack FIRST (compile-time constant, not runtime).
        # A depth binding that is read again stays.
        if self.sm.has(depth_arg) and self._operand_consume(depth_arg, args, binding_index, last_uses):
            self.bring_to_top(depth_arg, True)
            self.emit_op(StackOp(op="drop"))
            self.sm.pop()

        # Bring leaf, proof, index to stack top for the codegen
        for i in range(3):
            arg = args[i]
            consume = self._operand_consume(arg, args, binding_index, last_uses)
            self.bring_to_top(arg, consume)
        # Pop the 3 args -- the codegen consumes them and produces 1 result
        for _ in range(3):
            self.sm.pop()

        from runar_compiler.codegen.merkle import (
            emit_merkle_root_sha256,
            emit_merkle_root_hash256,
        )
        emit_fn = lambda op: self.emit_op(op)

        if func_name == "merkleRootSha256":
            emit_merkle_root_sha256(emit_fn, depth)
        else:
            emit_merkle_root_hash256(emit_fn, depth)

        self.sm.push(binding_name)
        self._track_depth()


# ---------------------------------------------------------------------------
# EC builtin names
# ---------------------------------------------------------------------------

_EC_BUILTIN_NAMES = frozenset({
    "ecAdd", "ecMul", "ecMulGen",
    "ecNegate", "ecOnCurve", "ecModReduce",
    "ecEncodeCompressed", "ecMakePoint",
    "ecPointX", "ecPointY",
})


def _is_ec_builtin(name: str) -> bool:
    return name in _EC_BUILTIN_NAMES


# ---------------------------------------------------------------------------
# NIST EC builtin names (P-256 and P-384)
# ---------------------------------------------------------------------------

_NIST_EC_BUILTIN_NAMES = frozenset({
    "p256Add", "p256Mul", "p256MulGen",
    "p256Negate", "p256OnCurve", "p256EncodeCompressed",
    "p384Add", "p384Mul", "p384MulGen",
    "p384Negate", "p384OnCurve", "p384EncodeCompressed",
})


def _is_nist_ec_builtin(name: str) -> bool:
    return name in _NIST_EC_BUILTIN_NAMES


# ---------------------------------------------------------------------------
# Baby Bear builtin names
# ---------------------------------------------------------------------------

_BB_BUILTIN_NAMES = frozenset({
    "bbFieldAdd", "bbFieldSub", "bbFieldMul", "bbFieldInv",
    "bbExt4Mul0", "bbExt4Mul1", "bbExt4Mul2", "bbExt4Mul3",
    "bbExt4Inv0", "bbExt4Inv1", "bbExt4Inv2", "bbExt4Inv3",
})


def _is_bb_builtin(name: str) -> bool:
    return name in _BB_BUILTIN_NAMES


# ---------------------------------------------------------------------------
# KoalaBear builtin names
# ---------------------------------------------------------------------------

_KB_BUILTIN_NAMES = frozenset({
    "kbFieldAdd", "kbFieldSub", "kbFieldMul", "kbFieldInv",
    "kbExt4Mul0", "kbExt4Mul1", "kbExt4Mul2", "kbExt4Mul3",
    "kbExt4Inv0", "kbExt4Inv1", "kbExt4Inv2", "kbExt4Inv3",
})


def _is_kb_builtin(name: str) -> bool:
    return name in _KB_BUILTIN_NAMES


# ---------------------------------------------------------------------------
# BN254 builtin names
# ---------------------------------------------------------------------------

_BN254_BUILTIN_NAMES = frozenset({
    "bn254FieldAdd", "bn254FieldSub", "bn254FieldMul",
    "bn254FieldInv", "bn254FieldNeg",
    "bn254G1Add", "bn254G1ScalarMul",
    "bn254G1Negate", "bn254G1OnCurve",
})


def _is_bn254_builtin(name: str) -> bool:
    return name in _BN254_BUILTIN_NAMES


# ---------------------------------------------------------------------------
# Merkle builtin names
# ---------------------------------------------------------------------------

_MERKLE_BUILTIN_NAMES = frozenset({
    "merkleRootSha256", "merkleRootHash256",
})


def _is_merkle_builtin(name: str) -> bool:
    return name in _MERKLE_BUILTIN_NAMES


# ---------------------------------------------------------------------------
# methodUsesCheckPreimage
# ---------------------------------------------------------------------------

def _method_uses_check_preimage(
    bindings: list[ANFBinding],
    private_methods: dict | None = None,
    seen: set[str] | None = None,
) -> bool:
    """Recursively check whether `bindings` (and any private methods
    they call, transitively) contain a check_preimage. 2026-04-30
    audit finding F7: previous implementation was a shallow scan that
    missed manual checkPreimage calls inside if/loop bodies and
    private helpers, causing stack lowering to fail with
    `Value '_opPushTxSig' not found on stack`."""
    return _some_reachable_binding(
        bindings, private_methods, seen, lambda b: b.value.kind == "check_preimage",
    )


def _some_reachable_binding(
    bindings: list[ANFBinding],
    private_methods: dict | None,
    seen: set[str] | None,
    pred,
) -> bool:
    """True when ``pred`` holds for some binding reachable from ``bindings``
    through if arms, loop bodies and (when ``private_methods`` is given) the
    bodies of called private methods not in ``seen``.

    N-264: an explicit work list, not recursion -- a chain of D helpers each
    calling the next under K nested ifs is D*K levels deep through those
    edges. The answer is plain reachability, exactly what the recursive walk
    (which pruned a method only when it was already on the current call
    path) computed."""
    visited = set(seen) if seen is not None else set()
    work: list[list[ANFBinding]] = [bindings]
    while work:
        for b in work.pop():
            if pred(b):
                return True
            if b.value.kind == "if":
                work.append(getattr(b.value, "else_", None) or [])
                work.append(getattr(b.value, "then", None) or [])
            elif b.value.kind == "loop":
                work.append(getattr(b.value, "body", None) or [])
            elif b.value.kind == "method_call" and private_methods is not None:
                target = private_methods.get(b.value.method)
                if target is not None and target.name not in visited:
                    visited.add(target.name)
                    work.append(target.body)
    return False


# N-055: the one diagnostic all seven tiers give an --ir program whose
# method_call reaches a private method holding an output intrinsic. The source
# frontend inlines such helpers before ANF, so the intrinsic always sits in the
# public method; --ir has no delegation support.
_IR_OUTPUT_DELEGATION_ERROR = (
    "output intrinsics must be called from the public method or an inlined helper; "
    "--ir method_call delegation is not supported"
)


def _contains_output_intrinsic(bindings: list[ANFBinding]) -> bool:
    """True if bindings, at any if / loop depth, hold an output intrinsic."""
    for b in bindings:
        kind = b.value.kind
        if kind in ("add_output", "add_raw_output", "add_data_output"):
            return True
        if kind == "if":
            if (_contains_output_intrinsic(getattr(b.value, "then", None) or [])
                    or _contains_output_intrinsic(getattr(b.value, "else_", None) or [])):
                return True
        if kind == "loop":
            if _contains_output_intrinsic(getattr(b.value, "body", None) or []):
                return True
    return False


def _method_uses_code_part(bindings: list[ANFBinding]) -> bool:
    """Check whether a method has add_output, add_raw_output, add_data_output,
    or computeStateOutput/computeStateOutputHash calls (recursively). Only
    methods that construct continuation outputs need the _codePart implicit
    parameter."""
    for b in bindings:
        if b.value.kind in ("add_output", "add_raw_output", "add_data_output"):
            return True
        # Single-output stateful continuation uses computeStateOutput/computeStateOutputHash
        if b.value.kind == "call" and getattr(b.value, "func", None) in ("computeStateOutput", "computeStateOutputHash"):
            return True
        # Recurse into if-else branches and loops
        if b.value.kind == "if":
            then_bindings = getattr(b.value, "then", None) or []
            else_bindings = getattr(b.value, "else_", None) or []
            if _method_uses_code_part(then_bindings) or _method_uses_code_part(else_bindings):
                return True
        if b.value.kind == "loop":
            body_bindings = getattr(b.value, "body", None) or []
            if _method_uses_code_part(body_bindings):
                return True
    return False


def _method_reads_var_len_state(
    bindings: list[ANFBinding],
    var_len_props: set[str],
    private_methods: dict | None = None,
    seen: set[str] | None = None,
) -> bool:
    """Whether a method READS (via load_prop) any property in ``var_len_props``.

    Issue #100: such a terminal method needs _codePart for the preimage-relative
    state offset. The caller decides which properties qualify -- see
    ``_compute_uses_code_part``, which passes EVERY mutable property once the
    contract carries variable-length state (R-074), and the empty set otherwise
    so that contracts with only fixed-size state, and methods that read only
    readonly fields baked into the locking script, keep their original terminal
    codegen.

    Deep-review finding C18: private methods are INLINED into the caller's
    stack context, so a read that happens inside a private helper is a read by
    the public caller. Recurse through private method_call targets (cycle-
    guarded via `seen`) exactly like the sibling _method_uses_check_preimage --
    otherwise _codePart is never pushed and the load_prop falls through to the
    deploy-time constructor placeholder instead of the live on-chain state."""
    return _some_reachable_binding(
        bindings, private_methods, seen,
        lambda b: (b.value.kind == "load_prop" and getattr(b.value, "name", None) in var_len_props)
        # F-0048: getStateScript() reads every mutable property.
        or (bool(var_len_props) and _is_get_state_script(b.value)),
    )


def _is_get_state_script(v) -> bool:
    """True for a ``this.getStateScript()`` binding, in either ANF spelling."""
    return v.kind == "get_state_script" or (v.kind == "method_call" and getattr(v, "method", None) == "getStateScript")


def _state_reads_in(bindings, properties, private_methods) -> set[str]:
    """F-0048: the mutable properties ``bindings`` read, at any if / loop depth
    and through private helpers: a load_prop reads its property, a
    getStateScript() reads every mutable property."""
    mutable = [p.name for p in properties if not p.readonly]
    reads: set[str] = set()

    def visit(b) -> bool:
        if _is_get_state_script(b.value):
            reads.update(mutable)
        elif b.value.kind == "load_prop" and getattr(b.value, "name", None) in mutable:
            reads.add(b.value.name)
        return False

    _some_reachable_binding(bindings, private_methods, None, visit)
    return reads


def _record_consumable_state_props(bindings, read_after, properties, private_methods, out) -> None:
    """F-0048: which mutable-property slots each getStateScript() may CONSUME.

    Recorded only for a call in the method body or an if arm of it (any depth):
    there "later" is well defined, and a property no later binding reads
    (``read_after`` carries what the enclosing scopes read after the arm) is
    consumed exactly as before. A call in a loop body runs again on the next
    iteration and a call in a private helper can be inlined at several sites,
    so those are not recorded and copy every slot; the leftover slots are
    removed by the method's final cleanup."""
    mutable = [p.name for p in properties if not p.readonly]
    after = set(read_after)
    for b in reversed(bindings):
        v = b.value
        if _is_get_state_script(v):
            out[id(v)] = frozenset(n for n in mutable if n not in after)
        elif v.kind == "if":
            _record_consumable_state_props(getattr(v, "then", None) or [], after, properties, private_methods, out)
            _record_consumable_state_props(getattr(v, "else_", None) or [], after, properties, private_methods, out)
        after |= _state_reads_in([b], properties, private_methods)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def lower_to_stack(program: ANFProgram) -> list[StackMethod]:
    """Convert an ANF program to a list of StackMethods.

    Private methods are inlined at call sites rather than compiled separately.
    The constructor is skipped since it's not emitted to Bitcoin Script.

    Catches any internal errors (stack underflow, unknown operators, type
    mismatches, etc.) and converts them to RuntimeError with a descriptive
    message instead of letting raw exceptions propagate.
    """
    from runar_compiler.ir.unknown_anf_kind_error import UnknownANFKindError
    try:
        return _lower_to_stack_inner(program)
    except RuntimeError:
        # RuntimeError messages are already descriptive (e.g. "stack underflow",
        # "unknown binary operator: ...", "value 'x' not found on stack").
        # Re-raise as-is so callers get a clear error.
        raise
    except UnknownANFKindError:
        # Typed exhaustiveness guard -- preserve the kind / location so the
        # regression test (and any caller) can pattern-match on it.
        raise
    except Exception as e:
        raise RuntimeError(f"stack lowering: {e}") from e


def _refuse_returned_arrays(program: ANFProgram, private_methods: dict[str, ANFMethod]) -> None:
    """Refuse a method that uses the array a private method returned.

    An array has no stack slot: only the body that builds it knows the names of its
    elements. Such a call used to reach checkMultiSig when a temporary of the caller
    happened to have the name of an array in the helper, which could be another array
    than the returned one: the wrong keys could sign. A call whose result is ignored
    is legal.
    """
    # The private methods whose last binding is an array. Repeated until it stops
    # growing, for a method that returns the result of another one.
    returning: set[str] = set()
    size = -1
    while size != len(returning):
        size = len(returning)
        for name, m in private_methods.items():
            if name not in returning and _ends_in_array(m.body, returning):
                returning.add(name)
    if not returning:
        return

    # N-264: explicit work lists, here and in _ends_in_array, not recursion.
    # The dict is binding -> the private method whose array it is.
    work: list[tuple[str, list[ANFBinding], dict[str, str]]] = [
        (m.name, m.body, {}) for m in reversed(program.methods) if m.is_public and m.name != "constructor"
    ]
    seen: set[str] = set()
    while work:
        method, body, results = work.pop()
        for b in body:
            value = b.value
            if results:
                for ref in collect_refs(value):
                    if ref in results:
                        raise RuntimeError(
                            f"method '{method}' uses the array that private method '{results[ref]}' returns, but the "
                            "elements of a returned array are not known at compile time: build the array in the "
                            "method that uses it"
                        )
            results.pop(b.name, None)
            if value.kind == "if":
                work.append((method, value.then, dict(results)))
                work.append((method, value.else_, dict(results)))
                helper = _helper_array_at_end(value, returning)
                if helper is not None:
                    results[b.name] = helper
            elif value.kind == "loop":
                work.append((method, value.body, dict(results)))
            elif value.kind == "method_call":
                if value.method in returning:
                    results[b.name] = value.method
                if value.method in private_methods and value.method not in seen:
                    seen.add(value.method)
                    work.append((value.method, private_methods[value.method].body, {}))


def _helper_array_at_end(value: ANFValue, returning: set[str]) -> str | None:
    """The private method whose array is the value of an arm of ``value``, as in ``c ? this.mk() : [a, b]``."""
    work = [value]
    while work:
        value = work.pop()
        if value.kind == "method_call" and value.method in returning:
            return value.method
        if value.kind == "if":
            work.extend(arm[-1].value for arm in (value.else_, value.then) if arm)
    return None


def _ends_in_array(body: list[ANFBinding], returning: set[str]) -> bool:
    """Whether the last binding of ``body`` can be an array; ``returning`` are the methods that return one."""
    # (body, i, up): binding ``i`` of ``body``, which is an arm of the binding at ``up``.
    work: list[tuple] = [(body, len(body) - 1, None)]
    seen: set[int] = set()
    while work:
        at = work.pop()
        stmts, i, _ = at
        if i < 0 or id(stmts[i]) in seen:
            continue
        seen.add(id(stmts[i]))
        value = stmts[i].value
        if value.kind == "array_literal" or (value.kind == "method_call" and value.method in returning):
            return True
        if value.kind == "if":
            work.append((value.then, len(value.then) - 1, at))
            work.append((value.else_, len(value.else_) - 1, at))
            continue
        target = _ref_target(value)
        scope = at if target is not None else None
        while scope is not None:
            stmts, i, up = scope
            j = next((j for j in range(i - 1, -1, -1) if stmts[j].name == target), None)
            if j is not None:
                work.append((stmts, j, up))
                break
            scope = up
    return False


def _lower_to_stack_inner(program: ANFProgram) -> list[StackMethod]:
    """Inner implementation of lower_to_stack (unwrapped)."""
    # Build map of private methods for inlining
    private_methods: dict[str, ANFMethod] = {}
    for m in program.methods:
        if not m.is_public and m.name != "constructor":
            private_methods[m.name] = m
    _refuse_returned_arrays(program, private_methods)

    methods: list[StackMethod] = []

    # R-010 / CL-BUG-091: OP_CODESEPARATOR placement is a CONTRACT-level
    # decision, taken before any method is lowered.
    #
    #   * If any method authenticates a `_codePart` witness, the contract gets a
    #     single separator at offset 1 of the locking script (emitted by `emit`)
    #     and NO per-method ones, so scriptCode spans the whole script and every
    #     byte of `_codePart` is recoverable from it.
    #   * Otherwise nothing needs authenticating, and each checkPreimage keeps
    #     its own separator at the method's entry — the pre-R-010 layout, which
    #     keeps the preimage small and, for a stateless contract, keeps a user
    #     checkSig on the near side of the separator where the SDK's signing
    #     path expects it.
    #
    # The two schemes are never mixed: a per-method separator emitted after the
    # script-level one would win and re-narrow scriptCode.
    script_level_code_separator = any(
        (m.name == "constructor" or m.is_public)
        and _compute_uses_code_part(m, program.properties, private_methods)
        for m in program.methods
    )

    for method in program.methods:
        # Skip constructor and private methods
        if method.name == "constructor" or (not method.is_public and method.name != "constructor"):
            continue
        sm = _lower_method_with_private_methods(
            method, program.properties, private_methods, script_level_code_separator,
        )
        methods.append(sm)

    _pin_code_part_length(methods, program.properties)

    return methods


#: Baked value width, in bytes, of every fixed-size constructor-arg type.
#: Mirrors the ``raw``-encoded entries of the shared ``STATE_FIELD_WIDTHS``
#: table.
_CONSTRUCTOR_SLOT_VALUE_BYTES = {
    "PubKey": 33,
    "Sha256": 32,
    "Addr": 20,
    "Ripemd160": 20,
    "Point": 64,
    "P256Point": 64,
    "P384Point": 96,
}


def _push_header_len(value_bytes: int) -> int:
    """Byte length of the push header ``encodePushData`` puts in front of an
    N-byte payload: the length byte itself up to 75, then OP_PUSHDATA1 / 2 / 4.
    """
    if value_bytes <= 75:
        return 1
    if value_bytes <= 0xFF:
        return 2
    if value_bytes <= 0xFFFF:
        return 3
    return 5


def _constructor_slot_growth(typ: str) -> tuple[int, bool]:
    """Deploy-time byte GROWTH of the single OP_0 placeholder a constructor slot
    of this type occupies in the template, and whether that growth is known at
    compile time at all.

    Mirrors the SDK's ``encodeArg``: a fixed-size data type bakes as
    ``<push header><N value bytes>`` over a 1-byte placeholder, so it grows the
    script by ``_push_header_len(N) + N - 1``.

    The header is NOT always one byte, and this function used to assume it was.
    ``P384Point`` is 96 bytes -- past the 75-byte direct-push ceiling -- so the
    SDK bakes it through OP_PUSHDATA1 as ``4c 60 || <96>`` and it grows the
    script by 97, not 96. Under-counting by one emits an ``exact`` pin one byte
    short, and every honest spend of such a contract fails OP_VERIFY with the
    funds already locked. Deriving the header from the width keeps the next type
    above 75 bytes from repeating that silently.

    A boolean bakes as one OP_TRUE/OP_0 opcode byte, the same width as the
    placeholder, so it grows the script by nothing. ``bigint``
    (minimally-encoded Script number) and ``ByteString`` (arbitrary-length data
    push) depend on the VALUE, which the compiler never sees.
    """
    if typ == "boolean":
        return 0, True
    value_bytes = _CONSTRUCTOR_SLOT_VALUE_BYTES.get(typ)
    if value_bytes is None:
        return 0, False
    return _push_header_len(value_bytes) + value_bytes - 1, True


def _pin_code_part_length(
    methods: list[StackMethod], properties: list[ANFProperty]
) -> None:
    """R-095 -- resolve ``code_part_len_delta`` / ``code_part_len_exact`` on
    every ``verify_code_part_len`` op.

    A constructor slot exists only where a property is actually LOADED, and a
    method is lowered before the methods after it, so no single method knows the
    contract's full placeholder set. This runs once the whole program is lowered
    and counts the placeholders that were really emitted -- over-counting would
    inflate the pin and make every honest spend unspendable. Methods that
    ``emit`` never writes (the constructor) must not be counted; this tier
    already drops the constructor before lowering, and the guard below keeps the
    filter explicit and identical to the TS / Go tiers.
    """
    pins: list[StackOp] = []
    placeholders: list[int] = []

    # N-264: pre-order over nested if arms on an explicit stack -- inlined
    # private methods nest D*K if-ops here, too deep to recurse on.
    def walk(root: list[StackOp]) -> None:
        stack = [iter(root)]
        while stack:
            op = next(stack[-1], None)
            if op is None:
                stack.pop()
                continue
            if op.op == "if":
                stack.append(iter(op.else_ops))
                stack.append(iter(op.then))
            elif op.op == "placeholder":
                placeholders.append(op.param_index)
            elif op.op == "verify_code_part_len":
                pins.append(op)

    for m in methods:
        if m.name == "constructor":
            continue
        walk(m.ops)
    if not pins:
        return

    # Matches the paramIndex space _lower_load_prop assigns.
    ctor_props = [p for p in properties if p.initial_value is None]

    delta = 0
    exact = True
    for param_index in placeholders:
        typ = ""
        if 0 <= param_index < len(ctor_props):
            typ = ctor_props[param_index].type
        growth, known = _constructor_slot_growth(typ)
        if not known:
            # No compile-time width: the emitter records the length field as a
            # deploy-time codePartLenSlots entry (N-051) and the SDK patches it.
            exact = False
        else:
            delta += growth

    for pin in pins:
        pin.code_part_len_delta = delta
        pin.code_part_len_exact = exact


def _compute_uses_code_part(
    method: ANFMethod,
    properties: list[ANFProperty],
    private_methods: dict[str, ANFMethod],
) -> bool:
    """Whether a method's unlocking script carries the ``_codePart`` implicit
    parameter: it verifies a preimage AND either builds a continuation output or
    reads variable-length state (issue #100).

    Hoisted out of ``_lower_method_with_private_methods`` because R-010 needs the
    answer for EVERY method before lowering ANY of them — OP_CODESEPARATOR
    placement is a contract-level decision (see ``_lower_to_stack_inner``).
    """
    if not _method_uses_check_preimage(method.body, private_methods):
        return False
    # This predicate MUST agree with the branch ``_lower_deserialize_state``
    # actually takes, and that branch keys off a CONTRACT-level fact:
    # ``has_variable_length`` -- does ANY mutable property carry a push-data
    # length prefix. When one does, the state section can only be located via
    # the ``_codePart``-relative offset, so the WHOLE deserialization is gated
    # on ``_codePart``; without it the pass takes its ``OP_DROP`` shortcut,
    # pushes NO mutable property, and every ``load_prop`` falls through to the
    # DEPLOY-TIME constructor placeholder instead of the live on-chain value.
    #
    # Two narrower versions of this question have already been wrong here:
    #   R-015 (CL-BUG-138) asked the wrong TYPE question -- "is it literally
    #   ByteString" rather than what ``is_variable_length_state_type`` says.
    #   R-074 asked the wrong SCOPE question -- "does this method read a
    #   var-length property", when reading the fixed-size SIBLING of one is
    #   just as gated. A terminal read of a `bigint` next to a `ByteString`
    #   authorised against the deploy-time value forever.
    # So ask the deserializer's own question: if the contract has var-length
    # state, EVERY mutable-property read needs ``_codePart``.
    mutable_props = [p for p in properties if not p.readonly]
    reads_need_code_part = (
        {p.name for p in mutable_props}
        if any(is_variable_length_state_type(p.type) for p in mutable_props)
        else set()
    )
    return (
        _method_uses_code_part(method.body)
        or _method_reads_var_len_state(method.body, reads_need_code_part, private_methods)
    )


def _lower_method_with_private_methods(
    method: ANFMethod,
    properties: list[ANFProperty],
    private_methods: dict[str, ANFMethod],
    script_level_code_separator: bool = False,
) -> StackMethod:
    param_names = [p.name for p in method.params]

    # If the method uses checkPreimage, the unlocking script pushes implicit
    # params before all declared parameters (OP_PUSH_TX pattern).
    # _codePart: full code script (locking script minus state) as ByteString.
    # (BUG-100 fix: the OP_PUSH_TX signature is now derived on-chain from the
    # preimage — see _lower_check_preimage — so NO _opPushTxSig witness item is
    # pushed. The unlocking script provides only the preimage.)
    # _codePart is needed for continuation builders (add_output/add_raw_output)
    # OR when the method reads a mutable variable-length state field — the
    # deserialization needs it for the preimage-relative offset (issue #100).
    # (The var-length property set itself lives in ``_compute_uses_code_part``,
    # which R-010 hoisted out of this function; the copy that used to sit here
    # was dead and, being a second hand-maintained copy of the type list, was
    # the R-015 divergence waiting to happen again.)
    uses_code_part = _compute_uses_code_part(method, properties, private_methods)
    if uses_code_part:
        param_names = ["_codePart"] + param_names

    ctx = _LoweringContext(param_names, properties)
    ctx.slots_read_by_position = _pops_slots(method, private_methods)
    ctx.private_methods = private_methods
    # R-010: when the emitter places the script-level separator,
    # _lower_check_preimage must NOT emit a per-method one — a later separator
    # would win and re-narrow scriptCode, undoing the `_codePart` authentication.
    ctx.script_level_code_separator = script_level_code_separator

    # W3 / BoolBamboozle: a public method's ``boolean`` parameters arrive from
    # the unlocking script as arbitrary bytes. Pin each of them to the ABI
    # domain {empty, 0x01} before a single body opcode runs — see
    # ``emit_boolean_param_gate``. Constructor args are baked into the locking
    # script by the assembler, never pushed by a spender, so only public methods
    # need the gate.
    #
    # #180 / #213: likewise pin each fixed-width parameter to its declared
    # width (see ``emit_fixed_width_param_gate`` / ``_param_needs_width_gate``).
    # One loop, in declaration order, so every tier and the Lean model agree on
    # the order.
    if method.is_public:
        for p in method.params:
            if p.type == "boolean":
                ctx.emit_boolean_param_gate(p.name)
            elif _param_needs_width_gate(p.name, p.type, method, private_methods):
                ctx.emit_fixed_width_param_gate(p.name, p.type)

    # Pass terminalAssert=true for public methods
    # F-0048: only a method holding a recordable call pays for the walk
    # (helpers are not searched: a call there is never recorded).
    if _some_reachable_binding(method.body, None, None, lambda b: _is_get_state_script(b.value)):
        _record_consumable_state_props(method.body, set(), properties, private_methods, ctx._gss_consumable)
    ctx.lower_bindings(method.body, method.is_public)

    # Clean up excess stack items below the top-of-stack boolean (CLEANSTACK).
    # Excess items can come from deserialize_state (stateful methods reading
    # mutable fields) or from readonly-field-binding patterns in all-readonly
    # terminal methods. The depth>1 guard keeps this a no-op for already-clean
    # methods.
    if method.is_public and ctx.sm.depth() > 1:
        excess = ctx.sm.depth() - 1
        for _ in range(excess):
            ctx.emit_op(StackOp(op="nip"))
            ctx.sm.remove_at_depth(1)

    if ctx.max_depth > MAX_STACK_DEPTH:
        raise RuntimeError(
            f"method '{method.name}' exceeds maximum stack depth of {MAX_STACK_DEPTH} "
            f"(actual: {ctx.max_depth}). Simplify the contract logic"
        )

    return StackMethod(
        name=method.name,
        ops=ctx.ops,
        max_stack_depth=ctx.max_depth,
        uses_code_part=uses_code_part,
        needs_code_separator=script_level_code_separator,
    )


# R-291: a dead `_lower_method` used to live here, running to the end of the
# file — a second, uncalled copy of the per-method lowering entry point, with no
# reference anywhere in the package. The live entry is
# `_lower_method_with_private_methods` above.
#
# It had already drifted, which is the reason this matters rather than being
# tidiness: the dead copy built `StackMethod(name, ops, max_stack_depth)` while
# the live one also passes `uses_code_part` and `needs_code_separator`. Anyone
# who fixed the wrong copy would have seen every test pass.
