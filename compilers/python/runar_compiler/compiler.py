"""Main compiler pipeline orchestrator.

Reads source files or ANF IR JSON, runs the compilation pipeline, and produces
a Runar artifact. Direct port of ``compilers/go/compiler.go``.
"""

from __future__ import annotations

import copy
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from runar_compiler.ir.types import ANFProgram, bigint_json_value, initial_value_to_json
from runar_compiler.frontend.sighash_directive import SIGHASH_DEFAULT as _SIGHASH_DEFAULT
from runar_compiler.script_code_params import script_code_params as _script_code_params
# F-213: every source entry point runs with recursion headroom for a
# MAX_SOURCE_NESTING-deep program (see input_limits.COMPILE_RECURSION_LIMIT).
from runar_compiler.frontend.input_limits import recursion_headroom


# ---------------------------------------------------------------------------
# Artifact types -- mirrors the TypeScript RunarArtifact schema
# ---------------------------------------------------------------------------

@dataclass
class ABIParam:
    """A parameter in the ABI."""

    name: str = ""
    type: str = ""
    # Present when this param represents an expanded FixedArray<T, N>.
    # ``fixed_array`` holds ``{"elementType", "length", "syntheticNames"}``.
    fixed_array: dict | None = None


@dataclass
class ABIConstructor:
    """The constructor ABI."""

    params: list[ABIParam] = field(default_factory=list)


@dataclass
class ABIMethod:
    """A method in the ABI."""

    name: str = ""
    params: list[ABIParam] = field(default_factory=list)
    is_public: bool = False
    is_terminal: bool | None = None
    # Unlocking script is prefixed with _codePart (issue #100).
    uses_code_part: bool | None = None
    # Issue #123: BIP-143 sighash type from a @sighash directive (e.g. 0x43 for
    # SINGLE|FORKID). ``None`` = default ALL|FORKID (0x41); the SDK falls back to
    # 0x41 so existing artifacts are unchanged and older SDKs keep working.
    sig_hash_type: int | None = None
    # F-0901: "all" when the method checks its preimage with the
    # ``@bindingVariant all`` construction, which only a transaction with
    # nVersion > 1 can satisfy, so the SDK builds version 2. ``None`` = default.
    binding_variant: str | None = None


@dataclass
class ABI:
    """The contract's public interface."""

    constructor: ABIConstructor = field(default_factory=ABIConstructor)
    methods: list[ABIMethod] = field(default_factory=list)


def _ctor_param_index_of(props, index: int) -> int:
    """F-0182: the ``abi.constructor.params`` position of the argument that
    seeds the property at ``index``: the deploy-time properties (no
    ``initial_value``) declared before it, counting the expanded leaves of one
    FixedArray (consecutive properties whose outermost chain level names the
    same base) as ONE grouped parameter. No source frontend makes a FixedArray
    deploy-time, so the grouping only matters for a hand-built IR.
    """
    def base(j):
        chain = getattr(props[j], "synthetic_array_chain", None) or []
        return chain[0].get("base") if chain else None

    n = 0
    for j in range(min(index, len(props))):
        if props[j].initial_value is not None:
            continue
        b = base(j)
        if b is not None and j > 0 and props[j - 1].initial_value is None and base(j - 1) == b:
            continue
        n += 1
    return n


@dataclass
class StateField:
    """A stateful contract field."""

    name: str = ""
    type: str = ""
    # Declaration position among ALL (expanded) properties, initialized ones
    # included. Ordering only: not a constructor-argument position (F-0182).
    index: int = 0
    initial_value: Any = None
    # F-0182: position in abi.constructor.params of the argument that seeds
    # this field at deploy (its position among the deploy-time properties,
    # those with no initial_value). Set exactly when initial_value is absent.
    ctor_param_index: int | None = None
    # Present for grouped FixedArray state fields. Holds
    # ``{"elementType", "length", "syntheticNames"}`` so the SDK can
    # flatten/unflatten array values on state read/write.
    fixed_array: dict | None = None


@dataclass
class ConstructorSlot:
    """Records a constructor parameter placeholder in the compiled script."""

    param_index: int = 0
    byte_offset: int = 0


@dataclass
class Artifact:
    """The final compiled output of a Runar compiler."""

    version: str = ""
    compiler_version: str = ""
    contract_name: str = ""
    # Base class the source contract extends. Authoritative stateful signal
    # for the issue-#42/#44 terminal sighash subscript trim (a
    # StatefulSmartContract with zero mutable fields still needs the trim).
    parent_class: str = ""
    abi: ABI = field(default_factory=ABI)
    script: str = ""
    asm: str = ""
    source_map: list | None = None  # list of SourceMapping dicts
    ir: dict | None = None  # {"anf": ..., "stack": ...}
    state_fields: list[StateField] = field(default_factory=list)
    constructor_slots: list[ConstructorSlot] = field(default_factory=list)
    code_sep_index_slots: list[dict] = field(default_factory=list)
    # N-051 -- deploy-time verify_code_part_len length fields (see emit.py).
    code_part_len_slots: list[dict] = field(default_factory=list)
    code_separator_index: int | None = None
    code_separator_indices: list[int] | None = None
    build_timestamp: str = ""
    anf: ANFProgram | None = None
    # Byte ranges produced by raw_script ANF nodes (asm({...}) calls).
    raw_script_spans: list | None = None
    # PQ-F1: constructor params passed directly as a post-quantum verifier's
    # public key: [{"index", "name", "scheme", "length"}]. None when empty.
    pq_pub_key_params: list | None = None
    # F-0204: which part of the locking script each Sig / SigHashPreimage param
    # is checked against: [{"method", "param", "separator"}]. None when empty.
    script_code_params: list | None = None
    script_code_paths: list | None = None
    # Lean 4 proof certificate attached by `--verify-lean` / `--verify-lean-direct`.
    lean_certificate: dict | None = None



# PQ-F1: the public-key length each post-quantum verifier's compiled script
# splits its pk operand into: WOTS+ pubSeed(32)||pkRoot(32), SLH-DSA
# PK.seed(n)||PK.root(n) with n = 16 / 24 / 32.
_PQ_PUBKEY_BYTES = {
    "verifyWOTS": 64,
    "verifyWOTSPlus": 104,
    "verifySLHDSA_SHA2_128s": 32,
    "verifySLHDSA_SHA2_128f": 32,
    "verifySLHDSA_SHA2_192s": 48,
    "verifySLHDSA_SHA2_192f": 48,
    "verifySLHDSA_SHA2_256s": 64,
    "verifySLHDSA_SHA2_256f": 64,
}


def _pq_pub_key_params(program: ANFProgram, ctor_names: list[str]) -> list[dict]:
    """PQ-F1: ``pqPubKeyParams`` from the final ANF, exactly as the TS
    reference (packages/runar-ir-schema/src/pq-pubkey.ts): every method,
    nested if / loop bodies, ``@ref:`` aliases, pk = the verifier call's third
    arg; kept to constructor params, deduplicated on (name, scheme), sorted by
    (index, scheme)."""
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()

    def const_str(v) -> str | None:
        if v.const_string is not None:
            return v.const_string
        return v.raw_value if isinstance(v.raw_value, str) else None

    for m in program.methods:
        prop_of: dict[str, str] = {}

        def walk(bindings) -> None:
            for b in bindings or []:
                v = b.value
                if v.kind == "load_prop" and v.name is not None:
                    prop_of[b.name] = v.name
                elif v.kind == "load_const":
                    sv = const_str(v)
                    if sv is not None and sv.startswith("@ref:"):
                        target = prop_of.get(sv[len("@ref:"):])
                        if target is not None:
                            prop_of[b.name] = target
                elif v.kind == "call" and v.func in _PQ_PUBKEY_BYTES:
                    args = v.args or []
                    prop = prop_of.get(args[2]) if len(args) > 2 else None
                    if prop is not None and prop in ctor_names and (prop, v.func) not in seen:
                        seen.add((prop, v.func))
                        out.append({
                            "index": ctor_names.index(prop),
                            "name": prop,
                            "scheme": v.func,
                            "length": _PQ_PUBKEY_BYTES[v.func],
                        })
                walk(v.then)
                walk(v.else_)
                walk(v.body)

        walk(m.body)
    out.sort(key=lambda e: (e["index"], e["scheme"]))
    return out


def _build_timestamp() -> str:
    """The artifact build time, as an ISO-8601 second-resolution UTC string.

    Honours SOURCE_DATE_EPOCH (https://reproducible-builds.org/specs/source-date-epoch/):
    when it holds a Unix seconds value that instant is stamped instead of the
    clock, so two builds of the same source produce byte-identical artifacts.
    Without it, the wall clock, exactly as before.

    R-212: the Go tier honoured this and the other six did not, so six of seven
    artifacts could not be reproduced — and reproducing the artifact is how
    someone other than the author checks that a published locking script is what
    the published source compiles to. A malformed value is ignored rather than
    failing the build: the variable is an environment convention, not input.
    """
    raw = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if raw.isdigit():
        return datetime.fromtimestamp(int(raw), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


SCHEMA_VERSION = "runar-v1.0.0-rc.1"
COMPILER_VERSION = "1.0.0-rc.1-python"


# ---------------------------------------------------------------------------
# Frontend stub imports (filled in as parsers are ported)
# ---------------------------------------------------------------------------

def _parse_source(source: str, file_name: str) -> Any:
    """Parse a source file, dispatching on its extension.

    Thin delegation to ``parser_dispatch.parse_source`` — the SINGLE
    extension-dispatch chain. This used to be a second, hand-maintained
    nine-way copy of that chain, and the copy carried neither the 4 MiB
    ``MAX_SOURCE_BYTES`` DoS bound nor the fail-closed ``@sighash`` /
    ``@embedAlways`` guard for the non-TS surfaces. Since every production
    entry point (``compile_from_source``, ``compile_source_to_ir``, the
    ``*_with_result`` variants, and every ``__main__`` CLI flag) reaches the
    parser through here, both guards were unreachable in shipped code while
    the test suite exercised only the guarded copy. Do NOT reintroduce a
    per-format dispatch here — add formats to ``parser_dispatch`` instead.

    Returns a :class:`ParseResult` from the frontend package.
    """
    from runar_compiler.frontend.parser_dispatch import parse_source
    return parse_source(source, file_name)


def _validate(contract: Any) -> Any:
    """Run validation on a parsed ContractNode.

    Returns a ValidationResult-like object.
    """
    from runar_compiler.frontend.validator import validate
    return validate(contract)


def _type_check(contract: Any) -> Any:
    """Run type checking on a parsed ContractNode.

    Returns a TypeCheckResult-like object.
    """
    from runar_compiler.frontend.typecheck import type_check
    return type_check(contract)


def _type_errors_ahead_of_loop_start(valid_result: Any, contract: Any) -> Any:
    """N-422: let the type checker speak before a loop-START refusal.

    The reference raises "Cannot determine loop start" from ANF lowering, i.e.
    after type checking, so a program that is both a type error and a
    non-literal-start loop (the loop variable is out of scope after the loop,
    so ``let acc = seed; while (acc < 5) {..}; assert_eq!(acc, ..)`` is an
    ``Undefined variable 'acc'``) reports the type error. This tier raises the
    loop-start sentence from validation, so when that is the ONLY validation
    complaint, return the type-check result if it has errors (else ``None``
    and the caller reports the validation errors as before). The program is
    refused either way; only which sentence is printed changes.
    """
    from runar_compiler.frontend.validator import LOOP_START_DIAGNOSTIC

    if not valid_result.errors:
        return None
    if any(e.message != LOOP_START_DIAGNOSTIC for e in valid_result.errors):
        return None
    tc_result = _type_check(contract)
    return tc_result if tc_result.errors else None


def _lower_to_anf(contract: Any) -> ANFProgram:
    """Lower a ContractNode to ANF IR."""
    from runar_compiler.frontend.anf_lower import lower_to_anf
    from runar_compiler.ir.loader import terminal_assert_error
    program = lower_to_anf(contract)
    # N-071 on the source path too (Go's F-004): a terminal stateful method
    # gets no injected continuation assert, so nothing else enforces it.
    terminal_error = terminal_assert_error(program)
    if terminal_error:
        raise CompilationError(f"IR validation: {terminal_error}")
    return program


def _expand_fixed_arrays(contract: Any) -> Any:
    """Pass 3b: Expand FixedArray properties into scalar siblings.

    Returns a tuple ``(rewritten_contract, errors)``. On any error the
    original contract is returned unchanged.
    """
    from runar_compiler.frontend.continuation_binding import inject_continuation_binding
    from runar_compiler.frontend.expand_fixed_arrays import expand_fixed_arrays
    # D25: a bound contract gains its hidden spent-outpoint state field here
    # (after typecheck, so user-facing arity rules never see it).
    result = expand_fixed_arrays(inject_continuation_binding(contract))
    return result.contract, result.errors


# ---------------------------------------------------------------------------
# Backend stub imports
# ---------------------------------------------------------------------------

def _fold_constants(program: ANFProgram) -> ANFProgram:
    """Constant folding: evaluate compile-time-known expressions (Pass 4.25)."""
    from runar_compiler.frontend.constant_fold import fold_constants_and_prune
    return fold_constants_and_prune(program)


def _optimize_ec(program: ANFProgram) -> ANFProgram:
    """Optimize EC operations in ANF IR (Pass 4.5)."""
    from runar_compiler.frontend.anf_optimize import optimize_ec
    return optimize_ec(program)


# R-240: a `_eliminate_dead_code` wrapper used to sit here, documented as
# "Dead Code Elimination (Pass 4.75) -- discrete named pass" that "runs as a
# safety net for any post-EC residual dead bindings". It was called by none of
# the three pipeline entry points, so it ran never and guarded nothing.
#
# Where dead-binding elimination actually happens: frontend/anf_optimize.py's
# optimize_ec imports `eliminate_dead_bindings` from frontend/dce.py and runs it
# only when the program contains EC calls — see the `if not any_changed: return
# program` gate. A program with no EC calls is not DCE'd at all.
#
# That gate is load-bearing, measured rather than assumed: moving the sweep ahead
# of it so DCE runs on every program makes this tier FAIL TO COMPILE 11 of the 78
# conformance fixtures — all-readonly-cleanstack, bounded-loop,
# branch-merged-locals, function-patterns, if-else, if-without-else,
# loop-if-merged-locals, loop-shapes, merge-locals-prop-updates,
# merge-locals-shapes, multi-method. Exactly the same 11 the TS tier fails under
# the same probe (R-194), so this is the shared DCE design removing bindings
# stack lowering still needs — filed as N-140 — and not a Python bug.
#
# `eliminate_dead_code` (the whole-program entry) is still used, on a deep-copied
# probe, by _collect_referenced_props below, for the @embedAlways warning.


def _lower_to_stack(program: ANFProgram) -> list[Any]:
    """Stack lowering: ANF -> Stack IR."""
    from runar_compiler.codegen.stack import lower_to_stack
    return lower_to_stack(program)


def _optimize_stack_ops(ops: list[Any]) -> list[Any]:
    """Peephole optimize a list of StackOps."""
    from runar_compiler.codegen.optimizer import optimize_stack_ops
    return optimize_stack_ops(ops)


def _emit(stack_methods: list[Any]) -> Any:
    """Emit Bitcoin Script from Stack IR."""
    from runar_compiler.codegen.emit import emit
    return emit(stack_methods)


def _load_ir(path: str) -> ANFProgram:
    """Load ANF IR from a JSON file."""
    from runar_compiler.ir.loader import load_ir_from_file
    return load_ir_from_file(path)


def _load_ir_from_bytes(data: bytes) -> ANFProgram:
    """Load ANF IR from raw JSON bytes."""
    from runar_compiler.ir.loader import load_ir
    return load_ir(data if isinstance(data, str) else data.decode("utf-8"))


# ---------------------------------------------------------------------------
# Compilation pipeline
# ---------------------------------------------------------------------------


def _apply_constructor_args(program: ANFProgram, args: dict[str, object] | None) -> None:
    """Bake constructor arg values into ANF property initial_values.

    Validates the args before and after baking so a mistyped or ill-shaped
    ``constructorArgs`` fails loudly instead of silently baking nothing and
    emitting OP_0 placeholder scripts that fail opaquely at runtime. The
    no-args placeholder path (``args`` falsy) stays byte-identical + unchecked.
    """
    if not args:
        return

    shape_errors = _validate_constructor_args_shape(program, args)
    if not isinstance(args, (list, tuple)):
        # (d) Value kind / width check (F-101), in property declaration order.
        for prop in program.properties:
            if prop.name in args:
                msg = _constructor_arg_type_error(prop.name, prop.type, args[prop.name])
                if msg is not None:
                    shape_errors.append(msg)
    if shape_errors:
        raise CompilationError("constructorArgs errors:\n  " + "\n  ".join(shape_errors))

    for prop in program.properties:
        if prop.name in args:
            prop.initial_value = args[prop.name]

    unbaked_errors = _find_unbaked_referenced_readonly(program)
    if unbaked_errors:
        raise CompilationError("constructorArgs errors:\n  " + "\n  ".join(unbaked_errors))


def _validate_constructor_args_shape(program: ANFProgram, args: object) -> list[str]:
    """Validate the shape of ``constructorArgs`` against the contract's
    properties BEFORE baking. Returns a list of error messages (empty = valid).

    Rejects:
     (a) positional arrays/sequences -- ``constructorArgs`` must be a record
         keyed by property name. A positional array matches no property names,
         so nothing would be baked and the script would silently keep its OP_0
         placeholders (failing opaquely at runtime).
     (b) keys that do not match any contract property name (typos would
         otherwise silently bake nothing for that key).
    """
    errors: list[str] = []

    if isinstance(args, (list, tuple)):
        prop_names = ", ".join(p.name for p in program.properties)
        first = program.properties[0].name if program.properties else "propName"
        errors.append(
            f"constructorArgs must be a record keyed by property name, not a "
            f"positional array. Contract '{program.contract_name}' properties: "
            f"[{prop_names}]. Example: {{ {first}: <value> }}"
        )
        return errors

    prop_name_set = {p.name for p in program.properties}
    for key in args.keys():  # type: ignore[union-attr]
        if key not in prop_name_set:
            prop_names = ", ".join(p.name for p in program.properties)
            errors.append(
                f"constructorArgs key '{key}' does not match any property of "
                f"contract '{program.contract_name}' (properties: [{prop_names}]). "
                f"Nothing would be baked for this key."
            )

    return errors


def _constructor_arg_type_error(name: str, typ: str, value: object) -> str | None:
    """F-101: the diagnostic for a ``constructorArgs`` value that does not
    match its property's declared type, or ``None`` when it matches. Stack
    lowering pushes whatever it is handed -- ``True`` as OP_1, ``42`` as a
    1-byte number, a 6-byte hex string as a 6-byte push -- so without this a
    wrong-typed value where a 20-byte hash belongs compiles cleanly into an
    unspendable script. Message text is shared verbatim with the TypeScript
    reference (``constructorArgTypeError`` in packages/runar-compiler/src/index.ts).
    """
    from runar_compiler.frontend.typecheck import is_bigint_family, is_byte_family
    from runar_compiler.codegen.stack import fixed_width_state_bytes

    is_bool = isinstance(value, bool)
    is_int = isinstance(value, int) and not is_bool
    hex_len: int | None = None
    if isinstance(value, str) and len(value) % 2 == 0 and all(
        c in "0123456789abcdefABCDEF" for c in value
    ):
        hex_len = len(value) // 2

    if is_bigint_family(typ):
        expected, ok = "an integer", is_int
    elif typ == "boolean":
        expected, ok = "a boolean", is_bool
    elif is_byte_family(typ):
        width = fixed_width_state_bytes(typ)
        if width > 0:
            expected, ok = f"exactly {width} bytes of hex", hex_len == width
        else:
            expected, ok = "a hex string", hex_len is not None
    else:
        return (
            f"constructorArgs value for property '{name}' ({typ}) cannot be baked: "
            f"unsupported property type."
        )
    if ok:
        return None
    if is_bool:
        got = "a boolean"
    elif is_int:
        got = "an integer"
    elif hex_len is not None:
        got = f"{hex_len} bytes of hex"
    elif isinstance(value, str):
        got = "a non-hex string"
    else:
        got = "an unsupported value"
    return (
        f"constructorArgs value for property '{name}' ({typ}) must be {expected}, "
        f"got {got}. Baking it would silently put the wrong value in the locking script."
    )


def _find_unbaked_referenced_readonly(program: ANFProgram) -> list[str]:
    """After baking ``constructorArgs``, find readonly properties that are
    REFERENCED by at least one method body but still have no baked
    ``initial_value``. Such properties would be emitted as OP_0 placeholders,
    making the compiled script fail opaquely at runtime.

    Only applies when the caller asked for baking -- unbaked placeholder
    compilation (no ``constructorArgs``) is the normal deploy-artifact path
    where the SDK substitutes values via ``constructorSlots``.
    """
    referenced = _collect_referenced_props(program)

    errors: list[str] = []
    for prop in program.properties:
        if prop.readonly and prop.initial_value is None and prop.name in referenced:
            errors.append(
                f"readonly property '{prop.name}' is referenced by a method but "
                f"has no value after baking constructorArgs -- the emitted script "
                f"would carry an OP_0 placeholder that fails at runtime. Provide "
                f"'{prop.name}' in constructorArgs (or give the property an "
                f"initializer)."
            )
    return errors


def _collect_referenced_props(program: ANFProgram) -> set[str]:
    """Collect the property names actually referenced by method bodies.

    The raw ANF from pass 4 loads every property at method entry; only after
    dead-binding elimination do the surviving ``load_prop`` nodes reflect real
    references. DCE mutates in place in this tier, so it runs on a deep-copied
    probe here and does not perturb the main pipeline.
    """
    import copy

    from runar_compiler.frontend.dce import eliminate_dead_code

    probe = copy.deepcopy(program)
    eliminate_dead_code(probe)

    referenced: set[str] = set()
    for method in probe.methods:
        # The constructor's super(...) call references every property but is
        # never emitted as script code -- only real method bodies count.
        if method.name == "constructor":
            continue
        _collect_load_prop_refs(method.body, referenced)
    return referenced


def _collect_load_prop_refs(bindings: list[Any], out: set[str]) -> None:
    """Recursively collect ``load_prop`` property names from ANF bindings."""
    for binding in bindings:
        v = binding.value
        if v.kind == "load_prop":
            if v.name is not None:
                out.add(v.name)
        elif v.kind == "if":
            _collect_load_prop_refs(v.then or [], out)
            _collect_load_prop_refs(v.else_ or [], out)
        elif v.kind == "loop":
            _collect_load_prop_refs(v.body or [], out)


def _ir_continues(program: ANFProgram, method: Any) -> bool:
    """N-038: whether a public stateful method produces a continuation, read
    off its IR (the same shape the --ir scaffolding check derives). Only
    consulted for a method that lacks ``_changePKH`` -- a SIGHASH_SINGLE
    continuation takes no change params."""
    from runar_compiler.ir.stateful_scaffold import _shape

    return _shape(program, method)[0]


def _warn_dropped_readonly_fields(result: Any, Diagnostic: Any, Severity: Any) -> None:
    """Issue #109: emit a warning for each un-annotated, unreferenced readonly
    field that DCE eliminated (no initializer, no method reference). The
    ``result.anf`` is already DCE-optimized here, so its surviving ``load_prop``
    nodes are the authoritative reference set — ``@embedAlways`` fields were
    forced back in during ANF lowering, so they appear referenced and never
    warn. Rides the existing diagnostics channel (non-fatal).
    """
    contract = result.contract
    if contract is None or result.anf is None:
        return

    referenced: set[str] = set()
    for method in result.anf.methods:
        if method.name == "constructor":
            continue
        _collect_load_prop_refs(method.body, referenced)

    for prop in contract.properties:
        if (
            prop.readonly
            and not getattr(prop, "embed_always", False)
            and prop.initializer is None
            and prop.name not in referenced
        ):
            result.diagnostics.append(
                Diagnostic(
                    message=(
                        f"readonly field '{prop.name}' is not referenced in any "
                        f"method body and may be eliminated by DCE; mark it "
                        f"with the embedAlways directive to preserve it in the on-chain script"
                    ),
                    severity=Severity.WARNING,
                    loc=prop.source_location,
                )
            )


# Constant folding is a source-pipeline optimization; never re-run it on
# already-lowered ANF IR (the ``--ir`` path). Re-folding pre-lowered IR rewrites
# bin_ops to constants but leaves the now-dead operand bindings in place (the
# fold does no dead-binding elimination), which stack-lowering then emits as
# wasteful push+drop sequences — diverging from both the fold-OFF goldens and
# the Zig tier, whose compileFromIR never folds IR input. So the IR entry points
# force folding off regardless of the flag; the peephole optimizer still folds.
def compile_from_ir(
    ir_path: str,
    disable_constant_folding: bool = False,
    constructor_args: dict[str, object] | None = None,
) -> Artifact:
    """Read an ANF IR JSON file and compile it to a Runar artifact."""
    program = _load_ir(ir_path)
    return _compile_from_program(
        program, disable_constant_folding=True, constructor_args=constructor_args, ir_input=True)


def compile_from_ir_bytes(
    data: bytes,
    disable_constant_folding: bool = False,
    constructor_args: dict[str, object] | None = None,
) -> Artifact:
    """Compile from raw ANF IR JSON bytes."""
    program = _load_ir_from_bytes(data)
    return _compile_from_program(
        program, disable_constant_folding=True, constructor_args=constructor_args, ir_input=True)


def compile_from_program(
    program: ANFProgram,
    disable_constant_folding: bool = False,
    constructor_args: dict[str, object] | None = None,
) -> Artifact:
    """Compile a parsed ANF program to a Runar artifact.

    N-095: ``constructor_args`` is validated and baked exactly as the source
    pipeline does (and as TS ``compileFromANF`` / Rust F-103 do), before
    folding and the EC optimizer. The caller's program is not mutated.

    F-0090: the program is first held to the IR loader's rules
    (``validate_program``), so a caller-built program is refused exactly as
    the same program read from an IR file is. The IR-file and source entry
    points call ``_compile_from_program`` directly: the loader has already
    run these rules, and the source path's ANF comes from this tier's own
    frontend.
    """
    from runar_compiler.ir.loader import validate_program

    validate_program(program)
    return _compile_from_program(
        program,
        disable_constant_folding=disable_constant_folding,
        constructor_args=constructor_args,
        ir_input=True,
    )


def _compile_from_program(
    program: ANFProgram,
    disable_constant_folding: bool = False,
    constructor_args: dict[str, object] | None = None,
    ir_input: bool = False,
) -> Artifact:
    if ir_input and not program.parent_class:
        # F-0631: an inferred StatefulSmartContract is proven by its own nodes,
        # so keep it. Without it a contract with no mutable property got an
        # artifact with no parentClass, anf or isTerminal, and the SDK signed
        # the wrong scriptCode. The other two inferred classes are guesses and
        # stay absent.
        from runar_compiler.ir.loader import _effective_parent_class

        if _effective_parent_class(program) == "StatefulSmartContract":
            program = copy.copy(program)
            program.parent_class = "StatefulSmartContract"

    if constructor_args:
        program = copy.copy(program)
        program.properties = [copy.copy(p) for p in program.properties]
        _apply_constructor_args(program, constructor_args)

    # Pass 4.25: Constant folding (on by default)
    if not disable_constant_folding:
        program = _fold_constants(program)

    # Pass 4.5: EC optimization. Delegates internally to frontend/dce.py for
    # dead-binding cleanup -- see anf_optimize._eliminate_dead_bindings.
    program = _optimize_ec(program)

    # Pass 5: Stack lowering
    stack_methods = _lower_to_stack(program)

    # F-0164 S1 (IR input only): unique property names, after lowering so a
    # refusal lowering raises (an unknown builtin such as bn254MultiPairing3)
    # keeps its own message. S2 runs in the IR loader.
    if ir_input:
        from runar_compiler.ir.ref_scope import (
            assert_ir_if_results, assert_ir_local_names, assert_ir_method_call_objects,
            assert_ir_unique_property_names,
        )
        assert_ir_unique_property_names(program)
        # F-0408: no PubKey parameter is copied while its width gate is left out.
        from runar_compiler.codegen.stack import assert_ir_pubkey_width_gates
        assert_ir_pubkey_width_gates(program)
        # F-0987: no local stands in for a property.
        assert_ir_local_names(program)
        assert_ir_method_call_objects(program)
        # S5: no property write is missing from its if's results.
        assert_ir_if_results(program)

    # Peephole optimization -- runs on Stack IR before emission.
    for sm in stack_methods:
        sm.ops = _optimize_stack_ops(sm.ops)

    # Pass 6: Emit
    emit_result = _emit(stack_methods)

    return _assemble_artifact(
        program,
        emit_result.script_hex,
        emit_result.script_asm,
        emit_result.constructor_slots,
        emit_result.code_sep_index_slots,
        emit_result.code_separator_index,
        emit_result.code_separator_indices,
        source_map=emit_result.source_map,
        stack_methods=stack_methods,
        raw_script_spans=emit_result.raw_script_spans,
        code_part_len_slots=emit_result.code_part_len_slots,
    )


def compile_from_source(
    source_path: str,
    disable_constant_folding: bool = False,
    constructor_args: dict[str, object] | None = None,
) -> Artifact:
    """Compile a source file through all passes to a Runar artifact.

    Supports .runar.ts, .runar.sol, .runar.move, .runar.go, .runar.rs,
    and .runar.py extensions (dispatched by file extension).

    Warning-severity validator diagnostics are discarded. A caller that wants
    to surface them -- the CLI does -- must use
    ``compile_from_source_collecting_warnings`` instead.
    """
    artifact, _warnings = compile_from_source_collecting_warnings(
        source_path,
        disable_constant_folding=disable_constant_folding,
        constructor_args=constructor_args,
    )
    return artifact


@recursion_headroom()
def compile_from_source_collecting_warnings(
    source_path: str,
    disable_constant_folding: bool = False,
    constructor_args: dict[str, object] | None = None,
) -> tuple[Artifact, list[str]]:
    """``compile_from_source`` plus the validator warnings it would discard.

    CL-BUG-104: ``__main__`` called ``compile_from_source``, whose single
    return value has no room for advisory diagnostics, so every validator
    warning died inside the compile call. Error handling is unchanged -- same
    ``CompilationError`` messages, same stop-at-first-failure ordering.
    """
    source = _read_file(source_path)

    # Pass 1: Parse
    parse_result = _parse_source(source, source_path)
    if parse_result.errors:
        raise CompilationError("parse errors:\n  " + "\n  ".join(parse_result.error_strings()))
    if parse_result.contract is None:
        raise CompilationError(f"no contract found in {source_path}")

    # Pass 2: Validate
    valid_result = _validate(parse_result.contract)
    early_tc = _type_errors_ahead_of_loop_start(valid_result, parse_result.contract)
    if early_tc is not None:
        raise CompilationError("type check errors:\n  " + "\n  ".join(early_tc.error_strings()))
    if valid_result.errors:
        raise CompilationError("validation errors:\n  " + "\n  ".join(valid_result.error_strings()))
    warnings = valid_result.warning_strings()

    # Pass 3: Type check
    tc_result = _type_check(parse_result.contract)
    if tc_result.errors:
        raise CompilationError("type check errors:\n  " + "\n  ".join(tc_result.error_strings()))

    # Pass 3b: Expand FixedArray properties
    expanded_contract, expand_errors = _expand_fixed_arrays(parse_result.contract)
    if expand_errors:
        msgs = [d.format_message() if hasattr(d, "format_message") else str(d) for d in expand_errors]
        raise CompilationError("expand-fixed-arrays errors:\n  " + "\n  ".join(msgs))

    # Pass 4: ANF lowering
    program = _lower_to_anf(expanded_contract)

    # Bake constructor args into ANF properties.
    _apply_constructor_args(program, constructor_args)

    # Feed into existing compilation pipeline (passes 4.25-6)
    artifact = _compile_from_program(program, disable_constant_folding=disable_constant_folding)

    # R-237: the issue-#109 notice for a readonly field DCE drops. This tier
    # HAS the check — `_warn_dropped_readonly_fields`, called from
    # `_compile_from_source_str_with_result` — but this entry point returned
    # only the VALIDATOR's warnings, so the CLI (which calls this one) never
    # showed it. Exactly the shape R-162 fixed in the Go tier, where
    # CollectEmbedAlwaysDCEWarnings ran only in the *WithResult path.
    warnings = list(warnings) + _dropped_readonly_field_warnings(expanded_contract, program)

    return artifact, warnings


def _dropped_readonly_field_warnings(contract: Any, program: ANFProgram) -> list[str]:
    """Warning strings for readonly fields DCE eliminated (R-237).

    Shares its reference set with `_collect_referenced_props`, which runs
    dead-binding elimination on a deep-copied probe and skips the constructor —
    so a field read only into a never-used local does not count as referenced.
    """
    if contract is None or program is None:
        return []

    referenced = _collect_referenced_props(program)
    return [
        (
            f"readonly field '{prop.name}' is not referenced in any method body "
            f"and may be eliminated by DCE; mark it with the embedAlways directive to "
            f"preserve it in the on-chain script"
        )
        for prop in contract.properties
        if prop.readonly
        and not getattr(prop, "embed_always", False)
        and prop.initializer is None
        and prop.name not in referenced
    ]


@recursion_headroom()
def compile_source_to_ir(
    source_path: str,
    disable_constant_folding: bool = False,
    constructor_args: dict[str, object] | None = None,
) -> ANFProgram:
    """Run passes 1-4 on a source file and return the ANF program."""
    program, _ = compile_source_to_ir_collecting_warnings(
        source_path,
        disable_constant_folding=disable_constant_folding,
        constructor_args=constructor_args,
    )
    return program


def compile_source_to_ir_collecting_warnings(
    source_path: str,
    disable_constant_folding: bool = False,
    constructor_args: dict[str, object] | None = None,
) -> tuple[ANFProgram, list[str]]:
    """``compile_source_to_ir`` plus the warnings it would discard.

    The same set ``compile_from_source_collecting_warnings`` reports: the
    validator's warnings and the issue-#109 DCE notice, computed from the
    same (expanded contract, lowered program) pair.

    F-220: ``__main__``'s ``--emit-ir`` used ``compile_source_to_ir``, so
    every warning (the H2 locktime-bypass advisory among them) was dropped
    on that path.
    """
    source = _read_file(source_path)

    parse_result = _parse_source(source, source_path)
    if parse_result.errors:
        raise CompilationError("parse errors:\n  " + "\n  ".join(parse_result.error_strings()))
    if parse_result.contract is None:
        raise CompilationError(f"no contract found in {source_path}")

    valid_result = _validate(parse_result.contract)
    early_tc = _type_errors_ahead_of_loop_start(valid_result, parse_result.contract)
    if early_tc is not None:
        raise CompilationError("type check errors:\n  " + "\n  ".join(early_tc.error_strings()))
    if valid_result.errors:
        raise CompilationError("validation errors:\n  " + "\n  ".join(valid_result.error_strings()))
    warnings = valid_result.warning_strings()

    tc_result = _type_check(parse_result.contract)
    if tc_result.errors:
        raise CompilationError("type check errors:\n  " + "\n  ".join(tc_result.error_strings()))

    # Pass 3b: Expand FixedArray properties
    expanded_contract, expand_errors = _expand_fixed_arrays(parse_result.contract)
    if expand_errors:
        msgs = [d.format_message() if hasattr(d, "format_message") else str(d) for d in expand_errors]
        raise CompilationError("expand-fixed-arrays errors:\n  " + "\n  ".join(msgs))

    program = _lower_to_anf(expanded_contract)

    # Bake constructor args into ANF properties.
    _apply_constructor_args(program, constructor_args)
    lowered = program

    # Pass 4.25: Constant folding (on by default)
    if not disable_constant_folding:
        program = _fold_constants(program)

    # Pass 4.5: EC optimization (delegates internally to frontend/dce.py).
    program = _optimize_ec(program)

    # compile_from_source_collecting_warnings passes the lowered program
    # object (after its folding/EC passes ran) to the DCE check; so does this.
    warnings = list(warnings) + _dropped_readonly_field_warnings(expanded_contract, lowered)

    return program, warnings


# ---------------------------------------------------------------------------
# Artifact assembly
# ---------------------------------------------------------------------------

def _entry_to_abi_param(e: dict) -> ABIParam:
    p = ABIParam(name=e["name"], type=e["type"])
    if e.get("fixed_array"):
        p.fixed_array = {
            "elementType": e["fixed_array"]["elementType"],
            "length": e["fixed_array"]["length"],
            "syntheticNames": list(e["fixed_array"]["syntheticNames"]),
        }
    return p


def _regroup_one_pass(entries: list[dict]) -> tuple[list[dict], bool]:
    """Collapse contiguous synthetic runs by one nesting level.

    Mirrors ``regroupOnePass`` in
    ``packages/runar-compiler/src/artifact/assembler.ts``. Each entry has
    ``name``, ``type``, ``chain`` (innermost last), optional
    ``initial_value``, optional ``fixed_array``, and ``index``.
    """
    out: list[dict] = []
    changed = False
    i = 0
    n = len(entries)
    while i < n:
        entry = entries[i]
        chain = entry["chain"]
        if not chain:
            out.append(entry)
            i += 1
            continue
        marker = chain[-1]
        if marker["index"] != 0:
            # R-289: a sibling reaching the head of the loop has no run head
            # before it -- the head consumes its whole run and advances past
            # it, so index != 0 here means the chain was not written by pass
            # 3b. Emitting it as a scalar publishes an ABI the SDK reads as N
            # independent fields instead of one array, with no diagnostic.
            raise ValueError(
                f"malformed synthetic-array chain on {entry['name']!r}: element "
                f"{marker['index']} of {marker['base']!r} appears without the element 0 "
                "that starts its run. Synthetic-array chains are written by the "
                "expand-fixed-arrays pass; this IR did not come from it"
            )

        # Greedy extend: collect run of sequential siblings.
        run_entries = [entry]
        k = 1
        j = i + 1
        marker_base = marker["base"]
        marker_len = marker["length"]
        while j < n and k < marker_len:
            nxt = entries[j]
            if not nxt["chain"]:
                break
            m2 = nxt["chain"][-1]
            if (
                m2["base"] != marker_base
                or m2["length"] != marker_len
                or m2["index"] != k
                or nxt["type"] != entry["type"]
            ):
                break
            run_entries.append(nxt)
            k += 1
            j += 1

        if len(run_entries) != marker_len:
            # R-289: a well-formed expansion always emits all N siblings
            # contiguously, so a short run means the chain was not written by
            # pass 3b. Leaving them ungrouped published an ABI the SDK reads as
            # N independent fields instead of one array -- a wrong state layout
            # from an artifact the compiler called valid.
            raise ValueError(
                f"malformed synthetic-array chain on {entry['name']!r}: "
                f"{marker_base!r} declares {marker_len} elements but the "
                f"contiguous run has {len(run_entries)}. "
                "Synthetic-array chains are written by the expand-fixed-arrays "
                "pass; this IR did not come from it"
            )

        inner_type = entry["type"]
        grouped_type = f"FixedArray<{inner_type}, {marker_len}>"

        synthetic_names: list[str] = []
        for e in run_entries:
            if e.get("fixed_array"):
                synthetic_names.extend(e["fixed_array"]["syntheticNames"])
            else:
                synthetic_names.append(e["name"])

        collapsed_init = None
        if all("initial_value" in e and e["initial_value"] is not None for e in run_entries):
            collapsed_init = [e["initial_value"] for e in run_entries]

        grouped: dict = {
            "name": marker_base,
            "type": grouped_type,
            "chain": list(chain[:-1]),
            "fixed_array": {
                "elementType": inner_type,
                "length": marker_len,
                "syntheticNames": synthetic_names,
            },
            "index": run_entries[0]["index"],
        }
        if collapsed_init is not None:
            grouped["initial_value"] = collapsed_init
        out.append(grouped)
        i = j
        changed = True
    return out, changed


def _regroup_synthetic_runs(entries: list[dict]) -> list[dict]:
    current = entries
    for _ in range(1024):
        current, changed = _regroup_one_pass(current)
        if not changed:
            return current
    raise RuntimeError("regroup_synthetic_runs: exceeded iteration cap")


def _uses_all_variant(program: ANFProgram, body: list[Any] | None, seen: set[str]) -> bool:
    """Whether a check_preimage in ``body``, or in a private helper it calls,
    has the ``@bindingVariant all`` construction (F-0901)."""
    for b in body or []:
        v = b.value
        if v.kind == "check_preimage":
            if v.binding_variant == "all":
                return True
        elif v.kind == "if":
            if _uses_all_variant(program, v.then, seen) or _uses_all_variant(program, v.else_, seen):
                return True
        elif v.kind == "loop":
            if _uses_all_variant(program, v.body, seen):
                return True
        elif v.kind == "method_call" and v.method not in seen:
            seen.add(v.method)
            for h in program.methods:
                if h.name == v.method and not h.is_public and _uses_all_variant(program, h.body, seen):
                    return True
    return False


def _assemble_artifact(
    program: ANFProgram,
    script_hex: str,
    script_asm: str,
    constructor_slots: list[ConstructorSlot],
    code_sep_index_slots: list[dict] | None = None,
    code_separator_index: int = -1,
    code_separator_indices: list[int] | None = None,
    source_map: list | None = None,
    stack_methods: list | None = None,
    include_ir: bool = False,
    include_source_map: bool = True,
    raw_script_spans: list | None = None,
    code_part_len_slots: list[dict] | None = None,
) -> Artifact:
    """Build the final output artifact from the compilation products."""
    # Build ABI
    # Initialized properties are excluded from constructor params — they
    # get their values from the initializer, not from the caller.
    constructor_params_raw = [
        {"name": prop.name, "type": prop.type, "chain": []}
        for prop in program.properties
        if prop.initial_value is None
    ]
    constructor_params = [
        _entry_to_abi_param(e) for e in _regroup_synthetic_runs(constructor_params_raw)
    ]

    # Build state fields for stateful contracts — stream each mutable
    # property into a flat entry carrying the full synthetic-array chain,
    # then iteratively regroup. Scalars with empty chains pass through.
    flat: list[dict] = []
    for i, prop in enumerate(program.properties):
        if prop.readonly:
            continue
        entry: dict = {
            "name": prop.name,
            "type": prop.type,
            "chain": [dict(c) for c in getattr(prop, "synthetic_array_chain", [])],
            "index": i,
        }
        if prop.initial_value is not None:
            entry["initial_value"] = prop.initial_value
        flat.append(entry)

    regrouped = _regroup_synthetic_runs(flat)
    state_fields: list[StateField] = []
    for e in regrouped:
        sf = StateField(
            name=e["name"],
            type=e["type"],
            index=e.get("index", 0),
        )
        if "initial_value" in e and e["initial_value"] is not None:
            sf.initial_value = e["initial_value"]
        else:
            sf.ctor_param_index = _ctor_param_index_of(program.properties, sf.index)
        if e.get("fixed_array"):
            sf.fixed_array = {
                "elementType": e["fixed_array"]["elementType"],
                "length": e["fixed_array"]["length"],
                "syntheticNames": list(e["fixed_array"]["syntheticNames"]),
            }
        state_fields.append(sf)

    # F-192: parent_class is the authoritative stateful signal (see
    # ir/types.py ANFProgram.parent_class) -- a StatefulSmartContract with
    # zero mutable fields still needs is_terminal / the ANF snapshot even
    # though state_fields is empty. len(state_fields) > 0 was a proxy that
    # happened to agree with parent_class whenever a contract had mutable
    # state, but silently disagreed for an all-readonly StatefulSmartContract.
    # Fall back to the old proxy only when parent_class is unset (IR loaded
    # without the F-038 field, e.g. pre-parentClass --ir input), mirroring
    # the N-087 fail-closed inference in ir/loader.py's
    # _effective_parent_class -- a mutable property there requires
    # parent_class to already be "StatefulSmartContract", so this fallback
    # never disagrees with that inference for IR that passed validation.
    is_stateful = (
        program.parent_class == "StatefulSmartContract"
        if program.parent_class
        else len(state_fields) > 0
    )

    # Build method ABIs (exclude constructor — it's in abi.constructor, not methods)
    methods: list[ABIMethod] = []
    for method in program.methods:
        if method.name == "constructor":
            continue
        # N-360: a reassigned property-named public param is bound in the ANF
        # under its ``<name>@local`` slot; the ABI keeps the source name the
        # caller passes.
        params = [
            ABIParam(
                name=p.name[: -len("@local")] if method.is_public and p.name.endswith("@local") else p.name,
                type=p.type,
            )
            for p in method.params
        ]
        # For stateful contracts, mark public methods without a continuation as
        # terminal. N-038: a SIGHASH_SINGLE method continues without
        # _changePKH, so its continuation is read off the IR instead.
        is_terminal: bool | None = None
        if is_stateful and method.is_public:
            has_change = any(p.name == "_changePKH" for p in method.params)
            if not has_change and not _ir_continues(program, method):
                is_terminal = True
        # Propagate the authoritative _codePart decision from stack-lowering
        # into the ABI so the SDK supplies _codePart for terminal var-length
        # reads (issue #100).
        uses_code_part: bool | None = None
        if stack_methods:
            for sm in stack_methods:
                if getattr(sm, "name", None) == method.name and getattr(sm, "uses_code_part", False):
                    uses_code_part = True
                    break
        # Issue #123: carry a non-default @sighash mode into the ABI so the SDK
        # builds the BIP-143 preimage under the same flags the covenant expects.
        # Omitted for the default (0x41) → existing artifacts are byte-identical.
        sig_hash_type: int | None = None
        m_sig = getattr(method, "sighash_type", None)
        if method.is_public and m_sig is not None and m_sig != _SIGHASH_DEFAULT:
            sig_hash_type = m_sig
        methods.append(ABIMethod(
            name=method.name,
            params=params,
            is_public=method.is_public,
            is_terminal=is_terminal,
            uses_code_part=uses_code_part,
            sig_hash_type=sig_hash_type,
            binding_variant="all" if method.is_public and _uses_all_variant(program, method.body, set()) else None,
        ))

    cs_index = code_separator_index if code_separator_index >= 0 else None
    cs_indices = code_separator_indices if code_separator_indices else None

    # Source map (include if non-empty and requested)
    sm = None
    if include_source_map and source_map:
        sm = source_map

    # IR snapshots (include only when explicitly requested)
    ir_snapshot = None
    if include_ir and stack_methods is not None:
        ir_snapshot = {
            "anf": program,
            "stack": stack_methods,
        }

    art = Artifact(
        version=SCHEMA_VERSION,
        compiler_version=COMPILER_VERSION,
        contract_name=program.contract_name,
        parent_class=program.parent_class,
        abi=ABI(
            constructor=ABIConstructor(params=constructor_params),
            methods=methods,
        ),
        script=script_hex,
        asm=script_asm,
        source_map=sm,
        ir=ir_snapshot,
        state_fields=state_fields,
        constructor_slots=constructor_slots,
        code_sep_index_slots=code_sep_index_slots or [],
        code_part_len_slots=code_part_len_slots or [],
        code_separator_index=cs_index,
        code_separator_indices=cs_indices,
        build_timestamp=_build_timestamp(),
        raw_script_spans=raw_script_spans if raw_script_spans else None,
        pq_pub_key_params=_pq_pub_key_params(program, [p.name for p in constructor_params]) or None,
    )
    code_params, code_paths = _script_code_params(program, len(cs_indices or []))
    art.script_code_params = code_params or None
    art.script_code_paths = code_paths or None

    # Always include ANF IR for stateful contracts — the SDK uses it
    # to auto-compute state transitions without requiring manual newState.
    if is_stateful:
        art.anf = program

    return art


# ---------------------------------------------------------------------------
# JSON serialization
# ---------------------------------------------------------------------------

def _abi_param_to_dict(p: ABIParam) -> dict[str, Any]:
    d: dict[str, Any] = {"name": p.name, "type": p.type}
    if p.fixed_array:
        d["fixedArray"] = {
            "elementType": p.fixed_array["elementType"],
            "length": p.fixed_array["length"],
            "syntheticNames": list(p.fixed_array["syntheticNames"]),
        }
    return d


def artifact_to_json(artifact: Artifact) -> str:
    """Serialize an artifact to pretty-printed JSON."""
    d: dict[str, Any] = {
        "version": artifact.version,
        "compilerVersion": artifact.compiler_version,
        "contractName": artifact.contract_name,
        # parentClass (when present) is inserted here so it sits right after
        # contractName, matching the other tiers' artifact field order.
        **({"parentClass": artifact.parent_class} if artifact.parent_class else {}),
        "abi": {
            "constructor": {
                "params": [
                    _abi_param_to_dict(p)
                    for p in artifact.abi.constructor.params
                ],
            },
            "methods": [
                {
                    "name": m.name,
                    "params": [_abi_param_to_dict(p) for p in m.params],
                    "isPublic": m.is_public,
                    **({"isTerminal": m.is_terminal} if m.is_terminal is not None else {}),
                    **({"usesCodePart": m.uses_code_part} if m.uses_code_part is not None else {}),
                    **({"sigHashType": m.sig_hash_type} if getattr(m, "sig_hash_type", None) is not None else {}),
                    **({"bindingVariant": m.binding_variant} if m.binding_variant else {}),
                }
                for m in artifact.abi.methods
            ],
        },
        "script": artifact.script,
        "asm": artifact.asm,
    }
    if artifact.source_map:
        from runar_compiler.codegen.emit import SourceMapping
        d["sourceMap"] = {
            "mappings": [
                {
                    "opcodeIndex": sm.opcode_index,
                    "sourceFile": sm.source_file,
                    "line": sm.line,
                    "column": sm.column,
                }
                if isinstance(sm, SourceMapping)
                else sm
                for sm in artifact.source_map
            ],
        }
    if artifact.ir is not None:
        ir_dict: dict[str, Any] = {}
        if "anf" in artifact.ir and artifact.ir["anf"] is not None:
            ir_dict["anf"] = _serialize_anf_program(artifact.ir["anf"])
        if "stack" in artifact.ir and artifact.ir["stack"] is not None:
            ir_dict["stack"] = _serialize_stack_methods(artifact.ir["stack"])
        if ir_dict:
            d["ir"] = ir_dict
    if artifact.state_fields:
        state_fields_out: list[dict[str, Any]] = []
        for sf in artifact.state_fields:
            sf_dict: dict[str, Any] = {
                "name": sf.name, "type": sf.type, "index": sf.index,
            }
            if sf.ctor_param_index is not None:
                sf_dict["ctorParamIndex"] = sf.ctor_param_index
            if sf.initial_value is not None:
                sf_dict["initialValue"] = initial_value_to_json(sf.initial_value)
            if sf.fixed_array:
                sf_dict["fixedArray"] = {
                    "elementType": sf.fixed_array["elementType"],
                    "length": sf.fixed_array["length"],
                    "syntheticNames": list(sf.fixed_array["syntheticNames"]),
                }
            state_fields_out.append(sf_dict)
        d["stateFields"] = state_fields_out
    if artifact.constructor_slots:
        d["constructorSlots"] = [
            {"paramIndex": cs.param_index, "byteOffset": cs.byte_offset}
            for cs in artifact.constructor_slots
        ]
    if artifact.code_sep_index_slots:
        d["codeSepIndexSlots"] = artifact.code_sep_index_slots
    if artifact.code_part_len_slots:
        d["codePartLenSlots"] = [
            {"byteOffset": s["byteOffset"]} for s in artifact.code_part_len_slots
        ]
    if artifact.code_separator_index is not None:
        d["codeSeparatorIndex"] = artifact.code_separator_index
    if artifact.code_separator_indices is not None:
        d["codeSeparatorIndices"] = artifact.code_separator_indices
    if artifact.raw_script_spans:
        d["rawScriptSpans"] = [
            {
                "offset": s.offset,
                "length": s.length,
                "inArity": s.in_arity,
                "outArity": s.out_arity,
            }
            for s in artifact.raw_script_spans
        ]
    if artifact.pq_pub_key_params:
        d["pqPubKeyParams"] = [dict(e) for e in artifact.pq_pub_key_params]
    if artifact.script_code_params:
        d["scriptCodeParams"] = [dict(e) for e in artifact.script_code_params]
    if artifact.script_code_paths:
        d["scriptCodePaths"] = [dict(e) for e in artifact.script_code_paths]
    d["buildTimestamp"] = artifact.build_timestamp
    if artifact.anf is not None:
        d["anf"] = _serialize_anf_program(artifact.anf)
    if artifact.lean_certificate is not None:
        d["leanCertificate"] = artifact.lean_certificate
    return json.dumps(d, indent=2)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def source_loc_to_wire(loc: Any) -> dict[str, Any]:
    """N-498: ANF `sourceLoc` wire shape ({file, line, column}, 0-based column)."""
    return {"file": loc.file, "line": loc.line, "column": loc.column}


def _serialize_anf_program(program: ANFProgram) -> dict[str, Any]:
    """Serialize an ANFProgram to a JSON-compatible dict (camelCase keys)."""
    def _ser_value(v: Any) -> dict[str, Any]:
        """Serialize an ANFValue to a dict."""
        d: dict[str, Any] = {"kind": v.kind}
        if v.name is not None:
            d["name"] = v.name
        if v.raw_value is not None:
            # `raw_value` is the DECODED JSON value on both build paths — the
            # source frontend and `ir/types.py`'s loader agree since the fix
            # for the `--ir --output` crash. Re-parsing it here was what broke:
            # `json.loads("@ref:t0")` raised, and `json.loads("3030")` would
            # have silently turned a hex ByteString into a number.
            d["value"] = v.raw_value
        if v.op is not None:
            d["op"] = v.op
        if v.left is not None:
            d["left"] = v.left
        if v.right is not None:
            d["right"] = v.right
        if v.result_type is not None:
            d["result_type"] = v.result_type
        if v.operand is not None:
            d["operand"] = v.operand
        if v.func is not None:
            d["func"] = v.func
        if v.args is not None:
            d["args"] = v.args
        if v.object is not None:
            d["object"] = v.object
        if v.method is not None:
            d["method"] = v.method
        if v.cond is not None:
            d["cond"] = v.cond
        if v.then is not None:
            d["then"] = [_ser_binding(b) for b in v.then]
        if v.else_ is not None:
            d["else"] = [_ser_binding(b) for b in v.else_]
        if v.results:
            d["results"] = list(v.results)
        if v.count is not None:
            d["count"] = v.count
        if v.iter_var is not None:
            d["iterVar"] = v.iter_var
        # Loop start/step (issue #121). Emitted as plain integers to match the
        # TS reference tier after the conformance runner's bigint reviver
        # normalizes its ``"0n"`` artifact form to a JSON number — and, past
        # Number.MAX_SAFE_INTEGER, as the ``"<n>n"`` string the reviver keeps.
        if v.start is not None:
            d["start"] = bigint_json_value(v.start)
        if v.step is not None:
            d["step"] = v.step
        if v.body is not None:
            d["body"] = [_ser_binding(b) for b in v.body]
        if v.value_ref is not None:
            d["value"] = v.value_ref
        if v.kind == "assert" and v.is_auto_injected_state_check:
            d["isAutoInjectedStateCheck"] = True
        if v.preimage is not None:
            d["preimage"] = v.preimage
        # Issue #123: non-default @sighash flag on a check_preimage node. Omitted
        # for the default (None) so existing ANF is byte-identical.
        if v.kind == "check_preimage" and v.sighash_flag is not None:
            d["sighashFlag"] = v.sighash_flag
        if v.kind == "check_preimage" and v.binding_variant is not None:
            d["bindingVariant"] = v.binding_variant
        if v.satoshis is not None:
            d["satoshis"] = v.satoshis
        if v.state_values is not None:
            d["stateValues"] = v.state_values
        if v.script_bytes is not None:
            d["scriptBytes"] = v.script_bytes
        if v.elements is not None:
            d["elements"] = v.elements
        if v.kind == "raw_script":
            # Opaque opcode-byte span -- emit bytes + arities explicitly so
            # in_arity 0 / out_arity 0 survive the round-trip.
            d["bytes"] = v.bytes or ""
            d["in_arity"] = v.in_arity or 0
            d["out_arity"] = v.out_arity or 0
        return d

    def _ser_binding(b: Any) -> dict[str, Any]:
        d = {"name": b.name, "value": _ser_value(b.value)}
        if b.source_loc is not None:
            d["sourceLoc"] = source_loc_to_wire(b.source_loc)
        return d

    return {
        "contractName": program.contract_name,
        "properties": [
            {
                "name": p.name,
                "type": p.type,
                "readonly": p.readonly,
                **({"initialValue": initial_value_to_json(p.initial_value)} if p.initial_value is not None else {}),
                # N-095 / F-038: same wire key, same omit-when-empty rule as --emit-ir.
                **({"syntheticArrayChain": [dict(c) for c in p.synthetic_array_chain]}
                   if p.synthetic_array_chain else {}),
            }
            for p in program.properties
        ],
        "methods": [
            {
                "name": m.name,
                "params": [{"name": p.name, "type": p.type} for p in m.params],
                "body": [_ser_binding(b) for b in m.body],
                "isPublic": m.is_public,
                # Omit the default (and None) so explicit ``@sighash ALL|FORKID``
                # and no-directive produce byte-identical ANF (zero golden churn).
                **({"sigHashType": m.sighash_type}
                   if getattr(m, "sighash_type", None) not in (None, _SIGHASH_DEFAULT) else {}),
            }
            for m in program.methods
        ],
        # F-038: wire data (anf-ir.schema.json), emitted as --emit-ir does.
        **({"parentClass": program.parent_class} if program.parent_class else {}),
    }


def _serialize_stack_methods(methods: list) -> dict[str, Any]:
    """Serialize a list of StackMethod objects to a JSON-compatible dict."""
    def _ser_push_value(v: Any) -> Any:
        if v is None:
            return None
        if v.kind == "bigint":
            return {"kind": "bigint", "value": v.big_int}
        if v.kind == "bool":
            return {"kind": "bool", "value": v.bool_val}
        if v.kind == "bytes":
            return {"kind": "bytes", "value": v.bytes_val.hex() if v.bytes_val else ""}
        return {"kind": v.kind}

    def _ser_op(op: Any) -> dict[str, Any]:
        d: dict[str, Any] = {"op": op.op}
        if op.op == "push" and op.value is not None:
            d["value"] = _ser_push_value(op.value)
        if op.op in ("roll", "pick") and op.depth != 0:
            d["depth"] = op.depth
        if op.op == "opcode":
            d["code"] = op.code
        if op.op == "if":
            d["then"] = [_ser_op(o) for o in op.then]
            if op.else_ops:
                d["else"] = [_ser_op(o) for o in op.else_ops]
        if op.op == "placeholder":
            d["paramIndex"] = op.param_index
            d["paramName"] = op.param_name
        if op.source_loc is not None:
            d["sourceLoc"] = {
                "file": op.source_loc.file,
                "line": op.source_loc.line,
                "column": op.source_loc.column,
            }
        return d

    return {
        "methods": [
            {
                "name": m.name,
                "ops": [_ser_op(op) for op in m.ops],
                "maxStackDepth": m.max_stack_depth,
            }
            for m in methods
        ],
    }


class CompilationError(Exception):
    """Raised when any compiler pass produces errors."""


def _read_file(path: str) -> str:
    """Read a file as text, without newline translation (N-440).

    A lone CR must reach the parsers as CR: every surface but .runar.py
    refuses it (X-0007, F-0263), where universal newlines made it an LF.
    """
    with open(path, "r", encoding="utf-8", newline="") as f:
        return f.read()


# ---------------------------------------------------------------------------
# CompileResult — rich compilation output (mirrors TypeScript CompileResult)
# ---------------------------------------------------------------------------

@dataclass
class CompileResult:
    """Rich compilation result that collects ALL diagnostics from ALL passes
    and returns partial results as they become available.

    Unlike ``compile_from_source`` (which raises ``CompilationError`` on first
    error batch), ``CompileResult`` captures all diagnostics and returns
    partial results (contract AST, ANF IR) as they become available.
    """

    contract: Any = None  # ContractNode or None (available after parse)
    anf: ANFProgram | None = None  # Available after ANF lowering
    diagnostics: list = field(default_factory=list)  # list[Diagnostic]
    success: bool = False  # True if no error-severity diagnostics
    artifact: Artifact | None = None  # Available if compilation succeeds
    script_hex: str | None = None  # Available if compilation succeeds
    script_asm: str | None = None  # Available if compilation succeeds

    def has_errors(self) -> bool:
        """Return True if any diagnostic has error severity."""
        from runar_compiler.frontend.diagnostic import Severity
        return any(d.severity == Severity.ERROR for d in self.diagnostics)


def compile_from_source_with_result(
    source_path: str,
    disable_constant_folding: bool = False,
    parse_only: bool = False,
    validate_only: bool = False,
    typecheck_only: bool = False,
    constructor_args: dict[str, object] | None = None,
) -> CompileResult:
    """Compile a source file through all passes, collecting ALL diagnostics.

    Unlike ``compile_from_source``, this function never raises — all errors
    are captured in ``CompileResult.diagnostics``.

    Supports .runar.ts, .runar.sol, .runar.move, .runar.go, .runar.rs,
    and .runar.py extensions (dispatched by file extension).
    """
    from runar_compiler.frontend.diagnostic import Diagnostic, Severity

    result = CompileResult()

    # Read source file
    try:
        source = _read_file(source_path)
    except Exception as e:
        result.diagnostics.append(
            Diagnostic(message=f"reading source file: {e}", severity=Severity.ERROR)
        )
        return result

    return _compile_from_source_str_with_result(
        source,
        source_path,
        disable_constant_folding=disable_constant_folding,
        parse_only=parse_only,
        validate_only=validate_only,
        typecheck_only=typecheck_only,
        constructor_args=constructor_args,
    )


def compile_from_source_str_with_result(
    source: str,
    file_name: str,
    disable_constant_folding: bool = False,
    parse_only: bool = False,
    validate_only: bool = False,
    typecheck_only: bool = False,
    constructor_args: dict[str, object] | None = None,
) -> CompileResult:
    """Compile a source string through all passes, collecting ALL diagnostics.

    The ``file_name`` parameter determines which parser to use.
    Unlike ``compile_from_source``, this function never raises — all errors
    are captured in ``CompileResult.diagnostics``.
    """
    return _compile_from_source_str_with_result(
        source,
        file_name,
        disable_constant_folding=disable_constant_folding,
        parse_only=parse_only,
        validate_only=validate_only,
        typecheck_only=typecheck_only,
        constructor_args=constructor_args,
    )


@recursion_headroom()
def _compile_from_source_str_with_result(
    source: str,
    file_name: str,
    disable_constant_folding: bool = False,
    parse_only: bool = False,
    validate_only: bool = False,
    typecheck_only: bool = False,
    constructor_args: dict[str, object] | None = None,
) -> CompileResult:
    """Internal implementation: compile source string, collect all diagnostics."""
    from runar_compiler.frontend.diagnostic import Diagnostic, Severity

    result = CompileResult()

    # Pass 1: Parse
    try:
        parse_result = _parse_source(source, file_name)
        result.diagnostics.extend(parse_result.errors)
        result.contract = parse_result.contract
    except Exception as e:
        result.diagnostics.append(
            Diagnostic(message=f"parse error: {e}", severity=Severity.ERROR)
        )
        return result

    if result.has_errors() or result.contract is None:
        if result.contract is None and not result.has_errors():
            result.diagnostics.append(
                Diagnostic(
                    message=f"no contract found in {file_name}",
                    severity=Severity.ERROR,
                )
            )
        return result

    if parse_only:
        result.success = not result.has_errors()
        return result

    # Pass 2: Validate
    try:
        valid_result = _validate(result.contract)
        if not validate_only:
            early_tc = _type_errors_ahead_of_loop_start(valid_result, result.contract)
            if early_tc is not None:
                result.diagnostics.extend(early_tc.errors)
                return result
        result.diagnostics.extend(valid_result.errors)
        result.diagnostics.extend(valid_result.warnings)
    except Exception as e:
        result.diagnostics.append(
            Diagnostic(message=f"validation error: {e}", severity=Severity.ERROR)
        )
        return result

    if result.has_errors():
        return result

    if validate_only:
        result.success = not result.has_errors()
        return result

    # Pass 3: Type check
    try:
        tc_result = _type_check(result.contract)
        result.diagnostics.extend(tc_result.errors)
    except Exception as e:
        result.diagnostics.append(
            Diagnostic(message=f"type check error: {e}", severity=Severity.ERROR)
        )
        return result

    if result.has_errors():
        return result

    if typecheck_only:
        result.success = not result.has_errors()
        return result

    # Pass 3b: Expand FixedArray properties
    try:
        expanded_contract, expand_errors = _expand_fixed_arrays(result.contract)
        result.diagnostics.extend(expand_errors)
        result.contract = expanded_contract
    except Exception as e:
        result.diagnostics.append(
            Diagnostic(message=f"expand-fixed-arrays error: {e}", severity=Severity.ERROR)
        )
        return result

    if result.has_errors():
        return result

    # Pass 4: ANF lowering
    try:
        result.anf = _lower_to_anf(result.contract)
    except Exception as e:
        result.diagnostics.append(
            Diagnostic(message=f"ANF lowering error: {e}", severity=Severity.ERROR)
        )
        return result

    # Bake constructor args into ANF properties.
    _apply_constructor_args(result.anf, constructor_args)

    # Pass 4.25: Constant folding (on by default)
    if not disable_constant_folding:
        try:
            result.anf = _fold_constants(result.anf)
        except Exception as e:
            result.diagnostics.append(
                Diagnostic(
                    message=f"constant folding error: {e}", severity=Severity.ERROR
                )
            )
            return result

    # Pass 4.5: EC optimization (delegates internally to frontend/dce.py).
    try:
        result.anf = _optimize_ec(result.anf)
    except Exception as e:
        result.diagnostics.append(
            Diagnostic(message=f"EC optimization error: {e}", severity=Severity.ERROR)
        )
        return result

    # Issue #109: warn when DCE strips an un-annotated readonly field. Such a
    # field carries no compile-time value (no initializer) and is referenced by
    # no method, so it is eliminated from the locking script entirely — silently
    # dropping deploy-time metadata an author may intend to recover from the
    # on-chain script later. ``@embedAlways`` fields were forced back in during
    # ANF lowering, so they are "referenced" here and never warn.
    _warn_dropped_readonly_fields(result, Diagnostic, Severity)

    # Pass 5: Stack lowering
    try:
        stack_methods = _lower_to_stack(result.anf)
    except Exception as e:
        result.diagnostics.append(
            Diagnostic(message=f"stack lowering: {e}", severity=Severity.ERROR)
        )
        return result

    if result.has_errors():
        return result

    # Peephole optimization
    for sm in stack_methods:
        sm.ops = _optimize_stack_ops(sm.ops)

    # Pass 6: Emit
    try:
        emit_result = _emit(stack_methods)
    except Exception as e:
        result.diagnostics.append(
            Diagnostic(message=f"emit: {e}", severity=Severity.ERROR)
        )
        return result

    artifact = _assemble_artifact(
        result.anf,
        emit_result.script_hex,
        emit_result.script_asm,
        emit_result.constructor_slots,
        emit_result.code_sep_index_slots,
        emit_result.code_separator_index,
        emit_result.code_separator_indices,
        source_map=emit_result.source_map,
        stack_methods=stack_methods,
        raw_script_spans=emit_result.raw_script_spans,
        code_part_len_slots=emit_result.code_part_len_slots,
    )
    result.artifact = artifact
    result.script_hex = emit_result.script_hex
    result.script_asm = emit_result.script_asm
    result.success = not result.has_errors()
    return result
