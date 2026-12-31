"""ANF IR type definitions for the Runar compiler.

This module defines the A-Normal Form intermediate representation types.
Direct port of ``compilers/go/ir/types.go``.

Python ``int`` replaces Go ``*big.Int`` since Python integers have arbitrary
precision natively.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any


# ---------------------------------------------------------------------------
# Canonical IR-JSON encoding of integers
# ---------------------------------------------------------------------------

#: ``Number.MAX_SAFE_INTEGER`` (2**53 - 1).
JS_MAX_SAFE_INTEGER = (1 << 53) - 1


def bigint_json_value(val: int) -> Any:
    """Canonical IR-JSON encoding of an integer.

    Returns the bare integer when a JSON *number* carries it losslessly, else
    the canonical JS BigInt spelling: the decimal digits with a trailing
    ``n``, as a JSON string. The suffix is also the discriminator that keeps a
    decimal-encoded BigInt distinguishable from a hex-encoded ByteString
    literal (which never carries it), so ``"3030"`` stays a 2-byte bytestring.

    The boundary is ``Number.MAX_SAFE_INTEGER``, **not** int64: a bare JSON
    number is read as an IEEE-754 double by every JS consumer (and by Go's
    ``encoding/json`` when the target is ``interface{}``), so
    ``9007199254740993`` — comfortably inside int64 — round-trips as
    ``9007199254740992``.

    Mirrors ``compilers/go/ir/types.go::BigIntToRawJSON`` and
    ``compilers/rust/src/frontend/anf_lower.rs::bigint_to_json``.
    """
    if -JS_MAX_SAFE_INTEGER <= val <= JS_MAX_SAFE_INTEGER:
        return val
    return f"{val}n"


def initial_value_to_json(val: Any) -> Any:
    """The form of a property's initial value that goes into JSON (F-0290).

    An integer as ``bigint_json_value`` encodes it, a list element by element,
    anything else unchanged.
    """
    if isinstance(val, list):
        return [initial_value_to_json(v) for v in val]
    if isinstance(val, int) and not isinstance(val, bool):
        return bigint_json_value(val)
    return val


# ---------------------------------------------------------------------------
# Source location
# ---------------------------------------------------------------------------

@dataclass
class SourceLocation:
    """A position in a source file (for debug source maps)."""

    file: str = ""
    line: int = 0
    column: int = 0


# ---------------------------------------------------------------------------
# Program structure
# ---------------------------------------------------------------------------

@dataclass
class ANFProgram:
    """Top-level IR container."""

    contract_name: str = ""
    properties: list[ANFProperty] = field(default_factory=list)
    methods: list[ANFMethod] = field(default_factory=list)
    # Base class the source contract extends. F-038: wire data
    # (``parentClass`` in anf-ir.schema.json), emitted by --emit-ir and read
    # by --ir, so the round trip keeps it. The artifact assembler copies it to
    # the top-level artifact field so SDKs can gate the issue-#42/#44 terminal
    # sighash subscript trim on the parent class (a StatefulSmartContract with
    # zero mutable fields still needs the trim even though state_fields is
    # empty). "" only for IR loaded without it.
    parent_class: str = ""


@dataclass
class ANFProperty:
    """A contract-level property (constructor parameter)."""

    name: str = ""
    type: str = ""
    readonly: bool = False
    initial_value: Any = None  # string | number | bool | list (nested for arrays)
    # Flat list of {base, index, length} dicts, outermost first.
    # Populated for synthetic scalar leaves minted by ``expand_fixed_arrays``.
    synthetic_array_chain: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class ANFMethod:
    """A single contract method."""

    name: str = ""
    params: list[ANFParam] = field(default_factory=list)
    body: list[ANFBinding] = field(default_factory=list)
    is_public: bool = False
    # Issue #123: BIP-143 sighash type declared via @sighash on the source
    # method (e.g. 0x43 for SINGLE|FORKID). ``None`` = default ALL|FORKID.
    # Carried onto the ABI method descriptor so the SDK builds the matching
    # preimage. F-065 / F-088: wire data (``sigHashType``, omitted for the
    # default), so an --emit-ir -> --ir round trip keeps it.
    sighash_type: int | None = None


@dataclass
class ANFParam:
    """A method parameter."""

    name: str = ""
    type: str = ""


# ---------------------------------------------------------------------------
# Bindings -- the core of the ANF representation
# ---------------------------------------------------------------------------

@dataclass
class ANFBinding:
    """A single let-binding: ``let <name> = <value>``.

    Names follow the pattern t0, t1, ... and are scoped per method.
    """

    name: str = ""
    value: ANFValue = field(default_factory=lambda: ANFValue())
    source_loc: SourceLocation | None = None


# ---------------------------------------------------------------------------
# ANF value types (discriminated on kind)
# ---------------------------------------------------------------------------

@dataclass
class ANFValue:
    """Flat struct with a ``kind`` discriminator.

    Only the fields relevant to the specific kind are populated.  This mirrors
    the Go approach: a single struct rather than an interface hierarchy, which
    keeps JSON round-tripping straightforward.
    """

    kind: str = ""

    # -- load_param, load_prop, update_prop --------------------------------
    name: str | None = None

    # -- load_const: raw JSON value (kept for lossless round-trip) ---------
    raw_value: Any = None  # the raw JSON value before decoding

    # -- Decoded constant value (populated by decode_constants) ------------
    const_string: str | None = None
    const_big_int: int | None = None  # Python int is arbitrary-precision
    const_bool: bool | None = None
    const_int: int | None = None  # small integers from JSON numbers

    # -- bin_op ------------------------------------------------------------
    op: str | None = None
    left: str | None = None
    right: str | None = None
    result_type: str | None = None  # operand type hint: "bytes" for byte-typed equality

    # -- unary_op ----------------------------------------------------------
    operand: str | None = None

    # -- call --------------------------------------------------------------
    func: str | None = None
    args: list[str] | None = None

    # -- method_call -------------------------------------------------------
    object: str | None = None
    method: str | None = None

    # -- if ----------------------------------------------------------------
    cond: str | None = None
    then: list[ANFBinding] | None = None
    else_: list[ANFBinding] | None = None
    #: Ordered named result slots both arms leave (``results[0]`` deepest).
    #: Entries name a branch-merged local or an arm-written contract property;
    #: stack lowering tells the two apart from the contract's property list, so
    #: the wire format stays a plain array of strings. ``None`` (not ``[]``)
    #: when the ``if`` carries at most one result -- see the TypeScript
    #: reference in ``packages/runar-compiler/src/ir/anf-ir.ts`` for the full
    #: contract.
    results: list[str] | None = None

    # -- loop --------------------------------------------------------------
    count: int | None = None
    iter_var: str | None = None
    body: list[ANFBinding] | None = None
    # Iterator start value and step direction (issue #121). The loop is
    # unrolled ``count`` times; on iteration ``i`` (0-based) the iterator
    # variable holds ``start + i * step``. Zero-start counting-up loops carry
    # ``start = 0`` and ``step = 1``, reproducing the historical
    # ``i = 0..count-1`` lowering byte-for-byte. Countdown loops carry
    # ``step = -1``.
    start: int | None = None
    step: int | None = None

    # -- assert, update_prop (value ref), check_preimage -------------------
    value_ref: str | None = None

    # -- assert (auto-injected stateful-continuation marker) ---------------
    # ``True`` only on the compiler-emitted
    # ``hash256(continuationOutputs) === extractOutputHash(txPreimage)``
    # assert in 04-anf-lower. Off-chain SDK interpreters skip this assert
    # without resorting to structural / taint heuristics that misfire on
    # developer-written covenant asserts whose IR shape is identical.
    is_auto_injected_state_check: bool = False

    # -- check_preimage, deserialize_state ---------------------------------
    preimage: str | None = None
    # -- check_preimage: issue #123 BIP-143 sighash flag the on-chain
    #    OP_PUSH_TX binding appends to the derived signature. ``None`` = default
    #    ALL|FORKID (0x41), byte-identical to the pinned cross-tier binding
    #    blob. Only set for a method that declares a non-default @sighash mode.
    sighash_flag: int | None = None
    # -- check_preimage (ports #170): the Any-S binding construction from the
    #    method's ``@bindingVariant`` directive. ``None`` = default lowS;
    #    ``"all"`` selects the compact non-low-S blob (nVersion > 1 only).
    binding_variant: str | None = None

    # -- add_output --------------------------------------------------------
    satoshis: str | None = None
    state_values: list[str] | None = None

    # -- add_raw_output, add_data_output -----------------------------------
    script_bytes: str | None = None

    # -- array_literal -----------------------------------------------------
    elements: list[str] | None = None

    # -- raw_script: opaque opcode-byte span with declared stack arity -----
    bytes: str | None = None
    in_arity: int | None = None
    out_arity: int | None = None

    # -- load_prop -----------------------------------------------------------
    # Issue #109 (``@embedAlways``): when True, dead-binding DCE must NOT remove
    # this binding even though nothing references it. Set only on the
    # ``load_prop`` that ANF lowering injects for an ``@embedAlways`` readonly
    # field. In-memory only -- ``_serialize_anf_program`` never writes it, so the
    # cross-tier ANF IR JSON stays byte-identical (matches the Zig reference in
    # ``compilers/zig/src/ir/types.zig``).
    preserve: bool = False


# ---------------------------------------------------------------------------
# Constant decoding
# ---------------------------------------------------------------------------

def decode_constants(program: ANFProgram) -> None:
    """Walk *program* and decode ``raw_value`` fields in ``load_const``
    bindings into their typed Python representations, and extract the value
    reference string for ``assert`` / ``update_prop`` kinds.

    Raises ``ValueError`` on decode failures.
    """
    for method in program.methods:
        _decode_bindings(method.body, method.name)


def _decode_bindings(bindings: list[ANFBinding], method_name: str) -> None:
    for binding in bindings:
        _decode_value(binding.value, method_name, binding.name)


def _decode_value(v: ANFValue, method_name: str, binding_name: str) -> None:
    match v.kind:
        case "load_const":
            _decode_const_value(v, method_name, binding_name)

        case "assert" | "update_prop":
            # The "value" field is a string reference
            if v.raw_value is not None:
                if not isinstance(v.raw_value, str):
                    raise ValueError(
                        f"method {method_name}: binding {binding_name}: "
                        f"{v.kind} value must be a string, got {type(v.raw_value).__name__}"
                    )
                v.value_ref = v.raw_value

        case "if":
            if v.then:
                _decode_bindings(v.then, method_name)
            if v.else_:
                _decode_bindings(v.else_, method_name)

        case "loop":
            if v.body:
                _decode_bindings(v.body, method_name)

        case "add_output":
            # satoshis and state_values decoded directly; nothing extra needed.
            pass


def _is_decimal_bigint_literal(s: str) -> bool:
    """True if ``s`` is a JS-style decimal BigInt literal: optional ``-``,
    one or more ASCII digits, and a required trailing ``n``. Mirrors the
    discriminator used by the Go IR decoder (compilers/go/ir/types.go).
    """
    if len(s) < 2 or s[-1] != "n":
        return False
    start = 1 if s[0] == "-" else 0
    body = s[start:-1]
    if not body:
        return False
    return all("0" <= c <= "9" for c in body)


def _decode_const_value(
    v: ANFValue, method_name: str, binding_name: str
) -> None:
    if v.raw_value is None:
        raise ValueError(
            f"method {method_name}: binding {binding_name}: load_const missing value"
        )

    raw = v.raw_value

    # Boolean -- must check before int because isinstance(True, int) is True
    if isinstance(raw, bool):
        v.const_bool = raw
        return

    # String. Either a JS-style oversize BigInt literal ('123...n' with the
    # canonical 'n' suffix) or a hex-encoded ByteString literal. The 'n'
    # suffix is the discriminator — without it the two cases are
    # indistinguishable when the literal is all-digit (e.g. '3030' is
    # both a valid decimal integer AND a valid hex bytestring).
    if isinstance(raw, str):
        if _is_decimal_bigint_literal(raw):
            int_val = int(raw[:-1])
            v.const_big_int = int_val
            v.const_int = int_val
            return
        v.const_string = raw
        return

    # Number (int or float from JSON)
    if isinstance(raw, (int, float)):
        int_val = int(raw)
        v.const_int = int_val
        v.const_big_int = int_val
        return

    raise ValueError(
        f"method {method_name}: binding {binding_name}: "
        f"unable to decode constant value: {raw!r}"
    )


# ---------------------------------------------------------------------------
# JSON deserialization helpers
# ---------------------------------------------------------------------------

def _decode_loop_start(raw: Any) -> int:
    """Decode a ``loop.start`` (N-133).

    A JSON integer, or the sanctioned ``"<decimal>n"`` string for a start too
    wide for a tier's native integer (issue #121). Anything else is REFUSED.

    This used to be ``int(raw[:-1]) if raw.endswith("n") else int(raw)``, which
    read two shapes it should not have::

        "5"    -> 5      while rust read the same input as 0
        True   -> 1      ``isinstance(True, int)`` is True, so a boolean walks
                         straight through an integer check that looks correct

    Both exit 0 and compile a loop the IR does not describe. The `n` suffix is
    what makes the string arm unambiguous -- the same discriminator
    ``load_const.value`` and ``ANFProperty.initialValue`` use -- no producer
    writes the bare form, and Java already required it. Stripping exactly one
    ``n`` and then requiring a plain decimal also keeps ``"5nn"``, ``"n"`` and
    the float-shaped ``"1.5n"`` refused.

    An ABSENT ``start`` still means a zero-start counting-up loop, and is not
    routed here; an explicit ``null`` is not the same thing and is refused,
    which is what go and java already did.
    """
    # bool first: isinstance(True, int) is True.
    if isinstance(raw, bool):
        raise ValueError(
            f"loop start: expected an integer or a `<decimal>n` string, got {raw!r}"
        )
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str):
        if _is_decimal_bigint_literal(raw):
            return int(raw[:-1])
        raise ValueError(
            f"loop start: a string start must be the `<decimal>n` form, got {raw!r}"
        )
    raise ValueError(
        f"loop start: expected an integer or a `<decimal>n` string, got {raw!r}"
    )


def _anf_value_from_dict(d: dict[str, Any]) -> ANFValue:
    """Build an ``ANFValue`` from a raw JSON dict."""
    v = ANFValue(kind=d.get("kind", ""))

    v.name = d.get("name")
    v.raw_value = d.get("value")
    v.op = d.get("op")
    v.left = d.get("left")
    v.right = d.get("right")
    v.result_type = d.get("result_type")
    v.operand = d.get("operand")
    v.func = d.get("func")
    v.args = d.get("args")
    v.object = d.get("object")
    v.method = d.get("method")
    v.cond = d.get("cond")
    v.count = d.get("count")
    v.iter_var = d.get("iterVar")
    # Loop start/step (issue #121). ``start`` is a JSON integer or the
    # sanctioned ``"<decimal>n"`` string; ``step`` is always a small integer
    # (1 or -1).
    if "start" in d:
        v.start = _decode_loop_start(d["start"])
    if d.get("step") is not None:
        v.step = int(d.get("step"))
    v.preimage = d.get("preimage")
    v.sighash_flag = d.get("sighashFlag")
    v.binding_variant = d.get("bindingVariant")
    v.satoshis = d.get("satoshis")
    v.state_values = d.get("stateValues")
    v.script_bytes = d.get("scriptBytes")
    v.elements = d.get("elements")
    v.bytes = d.get("bytes")
    v.in_arity = d.get("in_arity")
    v.out_arity = d.get("out_arity")
    v.is_auto_injected_state_check = bool(d.get("isAutoInjectedStateCheck", False))

    # Nested bindings
    if "then" in d and d["then"] is not None:
        v.then = [_anf_binding_from_dict(b) for b in d["then"]]
    if "else" in d and d["else"] is not None:
        v.else_ = [_anf_binding_from_dict(b) for b in d["else"]]
    if "results" in d and d["results"]:
        v.results = list(d["results"])
    if "body" in d and d["body"] is not None:
        v.body = [_anf_binding_from_dict(b) for b in d["body"]]

    return v


def _anf_binding_from_dict(d: dict[str, Any]) -> ANFBinding:
    """Build an ``ANFBinding`` from a raw JSON dict."""
    return ANFBinding(
        name=d.get("name", ""),
        value=_anf_value_from_dict(d.get("value", {})),
    )


def _anf_param_from_dict(d: dict[str, Any]) -> ANFParam:
    """Build an ``ANFParam`` from a raw JSON dict."""
    return ANFParam(name=d.get("name", ""), type=d.get("type", ""))


def _decode_property_initial_value(raw: Any) -> Any:
    """Decode ``ANFProperty.initialValue`` (N-132).

    The string arm carries two different things and the discriminator is the
    trailing ``n``, exactly as it is for ``load_const.value``::

        "42n"       a decimal bigint -> 42
        "deadbeef"  a hex ByteString -> b"\\xde\\xad\\xbe\\xef"

    Only the load_const half of that rule was ever applied. A ``"42n"``
    initialValue therefore reached ``_push_property_value``'s hex arm and died
    on ``non-hexadecimal number found in fromhex()`` — and the TS reference
    compiler emits that shape for EVERY bigint property initializer it writes,
    so this tier could not consume TS-produced IR for any contract with one.

    Everything else is returned untouched: a string without the suffix stays a
    hex ByteString (``"3030"`` is two bytes, not the number 3030), a bool stays
    a bool, a number stays a number.
    """
    if isinstance(raw, str) and _is_decimal_bigint_literal(raw):
        return int(raw[:-1])
    return raw


def _anf_property_from_dict(d: dict[str, Any]) -> ANFProperty:
    """Build an ``ANFProperty`` from a raw JSON dict."""
    return ANFProperty(
        name=d.get("name", ""),
        type=d.get("type", ""),
        readonly=d.get("readonly", False),
        initial_value=_decode_property_initial_value(d.get("initialValue")),
        # N-095: the wire spelling is `syntheticArrayChain` (Go's, and the one
        # `$defs.ANFProperty` declares). Reading only `__syntheticArrayChain`
        # meant this loader could regroup Rust's ANF and nobody else's — not
        # even its own.
        synthetic_array_chain=list(d.get("syntheticArrayChain", [])),
    )


def _anf_method_from_dict(d: dict[str, Any]) -> ANFMethod:
    """Build an ``ANFMethod`` from a raw JSON dict."""
    return ANFMethod(
        name=d.get("name", ""),
        params=[_anf_param_from_dict(p) for p in d.get("params", [])],
        body=[_anf_binding_from_dict(b) for b in d.get("body", [])],
        is_public=d.get("isPublic", False),
        sighash_type=d.get("sigHashType"),
    )


def anf_program_from_dict(d: dict[str, Any]) -> ANFProgram:
    """Build an ``ANFProgram`` from a parsed JSON dict."""
    return ANFProgram(
        contract_name=d.get("contractName", ""),
        properties=[_anf_property_from_dict(p) for p in d.get("properties", [])],
        methods=[_anf_method_from_dict(m) for m in d.get("methods", [])],
        # F-038: wire data; "" when absent (IR written before it existed).
        parent_class=d.get("parentClass") or "",
    )


def anf_program_from_json(json_str: str) -> ANFProgram:
    """Deserialize an ``ANFProgram`` from a JSON string.

    This does **not** decode constants or validate -- call
    :func:`decode_constants` and the loader's :func:`validate_ir` separately.
    """
    d = json.loads(json_str)
    return anf_program_from_dict(d)


#: Name prefix for the temporaries ANF lowering appends to BOTH arms of an
#: if-statement that merges two or more locals.
#:
#: An ``if`` carries one value, so post-branch references to a merged local can
#: only be rewired by aliasing when there is exactly ONE of them. For two or
#: more, both arms instead end with an identical K-binding block -- K copies
#: into ``__merge$0..K-1``, then K rebinds of the locals from those temps --
#: which leaves the merged values on top in the same canonical order whichever
#: branch runs. Stack lowering recognises that trailing block by this prefix,
#: trims each arm down to the K results, and adopts them by name.
#:
#: The prefix is part of the ANF wire format: all seven compilers emit and
#: recognise the same block.
MERGED_LOCAL_TEMP_PREFIX = "__merge$"
