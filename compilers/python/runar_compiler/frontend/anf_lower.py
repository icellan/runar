"""ANF lowering pass for the Runar compiler.

Lowers a type-checked Runar AST to A-Normal Form IR.
Direct port of ``compilers/go/frontend/anf_lower.go``.

This is the most complex frontend pass. Every expression is recursively
flattened into a sequence of let-bindings (``ANFBinding``) with fresh temp
names (``t0``, ``t1``, ...).
"""

from __future__ import annotations

import dataclasses
import json
from dataclasses import dataclass

from runar_compiler.frontend.ast_nodes import (
    ArrayLiteralExpr,
    AssignmentStmt,
    BigIntLiteral,
    BinaryExpr,
    BoolLiteral,
    ByteStringLiteral,
    CallExpr,
    ContractNode,
    CustomType,
    DecrementExpr,
    Expression,
    ExpressionStmt,
    FixedArrayType,
    ForStmt,
    Identifier,
    IfStmt,
    IncrementExpr,
    IndexAccessExpr,
    MemberExpr,
    PrimitiveType,
    PropertyAccessExpr,
    ReturnStmt,
    SourceLocation as ASTSourceLocation,
    Statement,
    TernaryExpr,
    TypeNode,
    UnaryExpr,
    VariableDeclStmt,
)
from runar_compiler.frontend.validator import (
    is_to_byte_string_literal,
    loop_output_intrinsic_msg,
    ternary_output_intrinsic_msg,
)
from runar_compiler.ir.types import (
    ANFBinding,
    ANFMethod,
    ANFParam,
    ANFProgram,
    ANFProperty,
    ANFValue,
    MERGED_LOCAL_TEMP_PREFIX,
    SourceLocation,
    bigint_json_value,
)
from runar_compiler.frontend.side_effect_summary import (
    MethodEffects,
    compute_side_effect_summary,
    continuation_shape_for,
)
from runar_compiler.frontend.sighash_directive import SIGHASH_DEFAULT
from runar_compiler.frontend.array_locals import ArrayLocalPlan, plan_array_locals
from runar_compiler.frontend.continuation_binding import TWIN_BINDING_FIELD
from runar_compiler.frontend.loop_var_write import (
    find_loop_variable_writes,
    loop_variable_read_only_message,
)
from runar_compiler.ir.loader import MAX_LOOP_COUNT


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def lower_to_anf(contract: ContractNode) -> ANFProgram:
    """Lower a type-checked Runar AST to ANF IR.

    Matches the TypeScript reference compiler's ``04-anf-lower.ts`` exactly.
    """
    # D12 FE-F1: operator lowering reads the operand family typecheck records
    # on the AST. The compiler always type-checks first; a caller handing this
    # public entry point a contract that never went through the type checker
    # gets it run here (its diagnostics are the caller's business), so the
    # types still come from the checker and never from a guess. A node the
    # checker could not type keeps no annotation and is refused below.
    if _has_untyped_operator(contract):
        from runar_compiler.frontend.typecheck import type_check
        type_check(contract)
    # D25: the same for the twin-input binding. A caller that assembles its
    # own pipeline and skips inject_continuation_binding would otherwise lower
    # a mixed contract with no _spentOutpointHash, leaving its continuations
    # unbound. Idempotent: a contract that already carries the field is
    # returned unchanged, so the compiler's own path is unaffected.
    from runar_compiler.frontend.continuation_binding import inject_continuation_binding
    contract = inject_continuation_binding(contract)
    properties = _lower_properties(contract)
    methods = _lower_methods(contract)

    # Post-pass: lift update_prop from if-else branches into flat conditionals.
    # Mirrors the TS reference compiler's liftBranchUpdateProps
    # (04-anf-lower.ts) and the Go port (anf_lower.go). This prevents phantom
    # stack entries in stack lowering for patterns like position dispatch,
    # where different properties get updated in different branches.
    for method in methods:
        method.body = _lift_branch_update_props(
            method.body, _lift_mutable_props(contract), not method.is_public
        )
        if method.is_public:
            _drop_terminal_if_results(method.body)

    return ANFProgram(
        contract_name=contract.name,
        properties=properties,
        methods=methods,
        parent_class=contract.parent_class,
    )


# ---------------------------------------------------------------------------
# Typed operators (D12 FE-F1)
# ---------------------------------------------------------------------------

# Binary operators whose opcode depends on the operand family.
_TYPED_BINARY_OPS: frozenset[str] = frozenset({"+", "===", "!==", "&", "|", "^"})


def _has_untyped_operator(node) -> bool:
    """Does any operator whose lowering needs an operand type lack one?"""
    if isinstance(node, (list, tuple)):
        return any(_has_untyped_operator(n) for n in node)
    if not dataclasses.is_dataclass(node) or isinstance(node, type):
        return False
    if getattr(node, "operand_type", "") is None and (
        (isinstance(node, BinaryExpr) and node.op in _TYPED_BINARY_OPS)
        or (isinstance(node, UnaryExpr) and node.op == "~")
    ):
        return True
    return any(_has_untyped_operator(getattr(node, f.name)) for f in dataclasses.fields(node))


def _require_operand_type(op: str, t: str | None) -> str:
    """D12 FE-F1: the operand family typecheck recorded on an operator node.

    There is deliberately no fallback. The previous heuristic
    (``_is_byte_typed_expr``) defaulted to numeric whenever it could not see a
    byte type -- a ternary, a helper result, ``this.arr[i]``, a bitwise result,
    or a local built from one -- and compiled byte-string ``+`` to OP_ADD and
    ``===`` to OP_NUMEQUAL. A node without the annotation was never
    type-checked, so it is refused.
    """
    if t is None:
        raise RuntimeError(
            f"ANF lowering: operator '{op}' carries no operand type from the type checker; "
            "run type_check() on the contract before lower_to_anf() "
            "(refusing to guess byte string vs number)"
        )
    return t


# ---------------------------------------------------------------------------
# Properties
# ---------------------------------------------------------------------------

def _constructor_assigned_properties(contract: ContractNode) -> set[str]:
    """Properties the constructor assigns a constructor PARAMETER to.

    These get their value from the deploy-time argument, so any initializer on
    them is a default the argument overrides -- carrying it into
    ``initial_value`` would bake the default into the artifact and silently
    discard the argument (NEW-001). The property must instead stay in the
    constructor slot list (``initial_value is None``) so the SDK writes the
    argument.

    Deliberately narrow in three ways.

    1. Only a BARE parameter reference counts. ``this.a = 5n`` assigns a
       literal, not an argument, and keeps its initializer.
    2. The property<->parameter mapping must be ONE-TO-ONE. The artifact model
       is positional, so a parameter feeding two properties has no
       representation -- that shape is already undeployable today when written
       without initializers, and belongs to NEW-002.
    3. A property assigned more than once in the constructor is skipped, for
       the same reason.
    """
    ctor = contract.constructor
    if ctor is None:
        return set()
    params = {p.name for p in ctor.params}
    prop_to_params: dict[str, set[str]] = {}
    param_to_props: dict[str, set[str]] = {}

    for stmt in ctor.body:
        if not isinstance(stmt, AssignmentStmt):
            continue
        if not isinstance(stmt.target, PropertyAccessExpr):
            continue
        prop = stmt.target.property
        if not isinstance(stmt.value, Identifier) or stmt.value.name not in params:
            # Not a constructor argument: never strip this property.
            prop_to_params.setdefault(prop, set())
            continue
        param = stmt.value.name
        prop_to_params.setdefault(prop, set()).add(param)
        param_to_props.setdefault(param, set()).add(prop)

    out: set[str] = set()
    for prop, ps in prop_to_params.items():
        if len(ps) != 1:
            continue
        (param,) = ps
        if len(param_to_props[param]) == 1:
            out.add(prop)
    return out


def _lower_properties(contract: ContractNode) -> list[ANFProperty]:
    ctor_assigned = _constructor_assigned_properties(contract)
    result = []
    for prop in contract.properties:
        anf_prop = ANFProperty(
            name=prop.name,
            type=_type_node_to_string(prop.type),
            readonly=prop.readonly,
        )
        if prop.initializer is not None and prop.name not in ctor_assigned:
            anf_prop.initial_value = _extract_literal_value(prop.initializer)
            _check_state_bigint_magnitude(anf_prop, prop.source_location)
        # Propagate synthetic FixedArray chain (set by expand_fixed_arrays)
        # so the artifact assembler can iteratively re-group synthetic runs.
        chain = getattr(prop, "synthetic_array_chain", None)
        if chain:
            anf_prop.synthetic_array_chain = [
                {"base": c.base, "index": c.index, "length": c.length}
                for c in chain
            ]
        result.append(anf_prop)
    return result


# Magnitude a bigint state field gets: ``num2bin-le8`` is a fixed 8-byte
# little-endian SIGN-MAGNITUDE word, so bytes 0..6 plus the low 7 bits of byte
# 7 carry the magnitude and 0x80 of byte 7 carries the sign.
_STATE_BIGINT_MAGNITUDE_LIMIT = 1 << 63


def _check_state_bigint_magnitude(prop: ANFProperty, loc: object = None) -> None:
    """Reject a MUTABLE bigint property initialised beyond the 8-byte state word.

    The state section writes every bigint field with OP_NUM2BIN 8, which cannot
    represent a magnitude of 2**63 or more. Nothing used to check: the compiler
    stamped ``encoding: "num2bin-le8"`` on the field and carried the initializer
    verbatim, the SDK wrote the low 8 bytes of it into the deployed state
    section, and the covenant then rebuilt the continuation with its own
    OP_NUM2BIN 8 -- which produces different bytes -- so hash256(outputs) never
    matched and the UTXO was permanently unspendable. It deployed cleanly, with
    no diagnostic at compile time or deploy time.

    This catches the statically-known half. Values that only exist at call time
    are stopped by the SDK serializer (packages/runar-py/runar/sdk/state.py).

    READONLY properties are deliberately exempt: they are baked into the locking
    script as script-number pushes, never into the state section, and BSV script
    numbers are arbitrary-precision after Genesis.
    """
    if prop.readonly or prop.type not in ("bigint", "int"):
        return
    value = prop.initial_value
    if not isinstance(value, int) or isinstance(value, bool):
        return
    if -_STATE_BIGINT_MAGNITUDE_LIMIT < value < _STATE_BIGINT_MAGNITUDE_LIMIT:
        return
    raise ValueError(
        f"{_at(loc)}"
        f"Cannot compile state property '{prop.name}' initialised to {value}: it "
        "does not fit the fixed 8-byte sign-magnitude state word (magnitude must "
        "be < 2^63). Reduce the value, or make the property readonly if it is a "
        "constant rather than state."
    )


def _flatten_add_output_args(args: list[Expression]) -> list[Expression]:
    """Mirror flattenAddOutputArgs in 04-anf-lower.ts: when this.addOutput is
    called as ``this.addOutput(satoshis, .{ v1, v2, ... })`` (the surface
    form Zig / Move tuple syntax produce), unwrap the trailing array
    literal so each element becomes an individual state value.
    """
    if len(args) == 2 and isinstance(args[1], ArrayLiteralExpr):
        return [args[0], *args[1].elements]
    return args


def _extract_literal_value(expr: Expression) -> str | int | bool | None:
    """Extract a literal value from an expression for property initializers."""
    if isinstance(expr, BigIntLiteral):
        return expr.value
    if isinstance(expr, BoolLiteral):
        return expr.value
    if isinstance(expr, ByteStringLiteral):
        return expr.value
    if isinstance(expr, UnaryExpr) and expr.op == "-":
        if isinstance(expr.operand, BigIntLiteral):
            return -expr.operand.value
    # `toByteString('<hex>')` IS the ByteStringLiteral production (see
    # spec/grammar.md section 11 and the peer check in validator.py). UNWRAP it
    # so `initial_value` holds the bare value, byte-identical to what the bare
    # `'<hex>'` spelling produces. Without this the validator would accept the
    # property and this function would return None for it -- silently DROPPING
    # the default rather than storing a call node. Literal argument only.
    if is_to_byte_string_literal(expr):
        return expr.args[0].value
    return None


# ---------------------------------------------------------------------------
# Methods
# ---------------------------------------------------------------------------

def _lower_methods(contract: ContractNode) -> list[ANFMethod]:
    result: list[ANFMethod] = []

    # Single source of truth for "does this method (transitively)
    # mutate state, emit outputs, or use the preimage?" Shared across
    # the lowering pass so every public method's auto-injection sees
    # private-helper effects, not just direct ones.
    side_effects = compute_side_effect_summary(contract)

    # Issue #109: readonly fields carrying a ``/** @embedAlways */`` directive
    # must survive DCE into the locking script. A readonly field no method
    # references lowers to no ``load_prop``, so no constructor slot is emitted
    # and the field's deploy-time bytes vanish. We inject a ``load_prop`` + a
    # ``@ref:`` alias (the exact shape ``const _bind = this.field;`` produces)
    # into the first public method's body — the alias keeps the ``load_prop``
    # alive through dead-binding DCE, and stack lowering threads the pushed
    # value through and cleans it up (OP_NIP) at method end. One slot in the
    # deployed script suffices; every spending branch shares it.
    embed_fields = [p for p in contract.properties if p.readonly and p.embed_always]
    embed_injected = False

    # Lower constructor
    ctor_ctx = _LowerCtx(contract, side_effects)
    ctor_ctx.lift_untrusted_inputs = True
    for p in contract.constructor.params:
        ctor_ctx.register_param_type(p.name, _type_node_to_string(p.type))
    ctor_ctx.array_plan = _array_plan_of(contract.constructor.body)
    ctor_ctx.lower_statements(contract.constructor.body)
    result.append(ANFMethod(
        name="constructor",
        params=_lower_params(contract.constructor.params),
        body=ctor_ctx.bindings,
        is_public=False,
    ))

    # Lower each method
    for method in contract.methods:
        method_ctx = _LowerCtx(contract, side_effects)
        method_ctx.lift_untrusted_inputs = method.visibility != "public"
        # Issue #123: non-default @sighash mode drives the OP_PUSH_TX binding
        # flag for any checkPreimage (auto-injected below, or a manual call) in
        # this method.
        if method.sighash_type is not None and method.sighash_type != SIGHASH_DEFAULT:
            method_ctx.sighash_flag = method.sighash_type
        # Ports #170: `@bindingVariant all` selects the compact binding for
        # every checkPreimage in this method (auto-injected or manual).
        if method.binding_variant == "all":
            method_ctx.binding_variant = "all"
        for p in method.params:
            method_ctx.register_param_type(p.name, _type_node_to_string(p.type))

        # Register the declared param NAMES so a bare identifier resolves to
        # ``load_param`` before falling through to ``load_prop`` (issue #130).
        # Without this, a param whose name collides with a mutable state
        # property lowered to the stale deserialized property value instead of
        # the witness param. Explicit ``this.x`` is unaffected: it lowers via
        # the property_access / member paths, which prefer a real property.
        for p in method.params:
            method_ctx.add_param(p.name)
            # N-016: a private helper's parameter is not part of any ABI, so one
            # that shadows a property is bound under the collision-proof local
            # name. (A PUBLIC parameter keeps its ABI name.) N-360: a public one
            # the body REASSIGNS is renamed too -- its rebinding is merged out of
            # an if by name, where a property result of the same name would
            # capture it. The ABI keeps the source name either way.
            if method_ctx.is_property(p.name) and (
                method.visibility == "private" or _statements_reassign(method.body, p.name)
            ):
                method_ctx._renamed_private_params[p.name] = method_ctx.local_name(p.name)

        if contract.parent_class == "StatefulSmartContract" and method.visibility == "public":
            # Continuation requirements come from the side-effect
            # summary, which walks the private-method call graph. A
            # public method that calls a private helper which mutates
            # state or emits an output must therefore inject the same
            # continuation params as if the public body did so directly.
            eff = side_effects.get(method.name, MethodEffects())
            # N-038: under a SINGLE base the change output is not committed,
            # so the method takes no _changePKH / _changeAmount.
            shape = continuation_shape_for(eff, method.sighash_type)
            needs_continuation = shape.needs_change
            needs_change_output = shape.includes_change
            needs_new_amount = shape.needs_new_amount

            # Register implicit parameters
            if needs_change_output:
                method_ctx.add_param("_changePKH")
                method_ctx.add_param("_changeAmount")
                method_ctx.register_param_type("_changePKH", "Ripemd160")
                method_ctx.register_param_type("_changeAmount", "bigint")
            if needs_new_amount:
                method_ctx.add_param("_newAmount")
                method_ctx.register_param_type("_newAmount", "bigint")
            method_ctx.add_param("txPreimage")
            method_ctx.register_param_type("txPreimage", "SigHashPreimage")

            # Issue #123: the declared per-method sighash mode (default
            # ALL|FORKID). Drives BOTH the OP_PUSH_TX binding flag (so the
            # derived sig re-computes the tx sighash under this mode) AND the
            # runtime preimage-type assert.
            sighash_mode = method.sighash_type if method.sighash_type is not None else SIGHASH_DEFAULT
            is_default_sighash = sighash_mode == SIGHASH_DEFAULT

            # Inject checkPreimage(txPreimage) at the start
            preimage_ref = method_ctx.emit(ANFValue(kind="load_param", name="txPreimage"))
            check_pre_value = ANFValue(kind="check_preimage", preimage=preimage_ref)
            # Omit for the default so the ANF (and pinned binding blob) is unchanged.
            if not is_default_sighash:
                check_pre_value.sighash_flag = sighash_mode
            check_pre_value.binding_variant = method_ctx.binding_variant
            check_result = method_ctx.emit(check_pre_value)
            method_ctx.emit(_make_assert(check_result))

            # GAP-302 / #123: pin the sighash type to the declared mode. The
            # auto-injected covenant verifies a real tx preimage, but without
            # this check the spend could use a DIFFERENT sighash flag than
            # declared that zeroes out preimage fields the contract (or its
            # continuation) relies on (hashOutputs / hashPrevouts / hashSequence).
            # The value defaults to 0x41 (SIGHASH_ALL|FORKID) so existing
            # contracts emit byte-identical ANF.
            sig_hash_preimage_ref = method_ctx.emit(ANFValue(kind="load_param", name="txPreimage"))
            sig_hash_type_ref = method_ctx.emit(_make_call("extractSigHashType", [sig_hash_preimage_ref]))
            expected_sig_hash_ref = method_ctx.emit(_make_load_const_int(sighash_mode))
            sig_hash_ok_ref = method_ctx.emit(ANFValue(
                kind="bin_op", op="===",
                left=sig_hash_type_ref, right=expected_sig_hash_ref,
            ))
            method_ctx.emit(_make_assert(sig_hash_ok_ref))

            # Deserialize mutable state from the preimage's scriptCode
            has_state_prop = any(not p.readonly for p in contract.properties)
            if has_state_prop:
                preimage_ref3 = method_ctx.emit(ANFValue(kind="load_param", name="txPreimage"))
                method_ctx.emit(ANFValue(kind="deserialize_state", preimage=preimage_ref3))

            # Issue #109: preserve @embedAlways fields at the first user-statement
            # position (after the checkPreimage/deserialize preamble), mirroring
            # where a ``const _bind = this.field;`` idiom would sit.
            if not embed_injected and embed_fields:
                _emit_embed_always_preservation(method_ctx, embed_fields)
                embed_injected = True

            # Lower the developer's method body
            method_ctx.array_plan = _array_plan_of(method.body)
            method_ctx.lower_statements(method.body)

            # Determine state continuation type.
            #
            # === Continuation-hash construction ===
            #
            # Outputs are concatenated in the following order before hashing
            # with hash256:
            #   1. state outputs  (addOutput / addRawOutput, via addOutputRef)
            #   2. data outputs   (addDataOutput, via addDataOutputRef)
            #   3. change output  (P2PKH to _changePKH, value = _changeAmount)
            #
            # For the "single-output" fast path (no addOutput, but state mutates
            # or a data output is emitted), the state output is computed on the
            # fly from (preimage, stateScript, _newAmount); data outputs are
            # inserted BETWEEN the single state output and the change output.
            add_output_refs = method_ctx.get_add_output_refs()
            add_data_output_refs = method_ctx.get_add_data_output_refs()
            # Gate the continuation assertion on the same shape used
            # for param injection. Both must agree or the deployed
            # locking script will not match the auto-injected parameter
            # list.
            if needs_continuation:
                # F-024 (R14): the default single-output continuation carries
                # the spender-chosen ``_newAmount`` into the new state UTXO.
                # Without this check a spender sets ``_newAmount = 1`` and pays
                # the rest of the input value to their own change output -- the
                # committed outputs then match the covenant's hash exactly.
                # Value may grow (a deposit) but never shrink below the input
                # amount. addOutput/addRawOutput methods size their outputs
                # explicitly and terminal methods have no continuation.
                # Mirrors 04-anf-lower.ts binding for binding.
                if not add_output_refs:
                    amount_preimage_ref = method_ctx.emit(ANFValue(kind="load_param", name="txPreimage"))
                    input_amount_ref = method_ctx.emit(_make_call("extractAmount", [amount_preimage_ref]))
                    new_amount_check_ref = method_ctx.emit(ANFValue(kind="load_param", name="_newAmount"))
                    amount_ok_ref = method_ctx.emit(ANFValue(
                        kind="bin_op", op=">=",
                        left=new_amount_check_ref, right=input_amount_ref,
                    ))
                    method_ctx.emit(_make_assert(amount_ok_ref))

                # Build the P2PKH change output for hashOutputs verification.
                #
                # Issue #116: the SDK's build_call_transaction OMITS the change
                # output when ``change <= 0`` (an exact-cover call) and passes
                # ``_changeAmount = 0``. Gate the change segment on
                # ``_changeAmount != 0`` at runtime so the hashed output set
                # matches the SDK at the exact-zero boundary -- the segment is
                # the P2PKH change output when non-zero, and empty bytes (cat
                # with empty is a no-op) when zero, reproducing the omission.
                # For any change > 0 the hashed bytes are unchanged; only the
                # emitted script gains the guard.
                # N-038: under a SIGHASH_SINGLE base no change segment exists
                # (hashOutputs = hash256(output[inputIndex])).
                change_output_ref = None
                if needs_change_output:
                    change_pkh_ref = method_ctx.emit(ANFValue(kind="load_param", name="_changePKH"))
                    change_amount_ref = method_ctx.emit(ANFValue(kind="load_param", name="_changeAmount"))
                    zero_ref = method_ctx.emit(_make_load_const_int(0))
                    change_non_zero_ref = method_ctx.emit(ANFValue(
                        kind="bin_op", op="!==",
                        left=change_amount_ref, right=zero_ref,
                    ))
                    change_then_ctx = method_ctx.sub_context()
                    change_then_ctx.emit(_make_call("buildChangeOutput", [change_pkh_ref, change_amount_ref]))
                    method_ctx.sync_counter(change_then_ctx)
                    change_else_ctx = method_ctx.sub_context()
                    change_else_ctx.emit(_make_load_const_string(""))
                    method_ctx.sync_counter(change_else_ctx)
                    change_output_ref = method_ctx.emit(ANFValue(
                        kind="if",
                        cond=change_non_zero_ref,
                        then=change_then_ctx.bindings,
                        else_=change_else_ctx.bindings,
                    ))

                def cat_change(acc):
                    if change_output_ref is None:
                        return acc
                    return method_ctx.emit(_make_call("cat", [acc, change_output_ref]))

                if add_output_refs:
                    # Multi-output continuation: concat all state outputs, then
                    # all data outputs, then change output, then hash.
                    accumulated = add_output_refs[0]
                    for i in range(1, len(add_output_refs)):
                        accumulated = method_ctx.emit(_make_call("cat", [accumulated, add_output_refs[i]]))
                    for data_ref in add_data_output_refs:
                        accumulated = method_ctx.emit(_make_call("cat", [accumulated, data_ref]))
                    accumulated = cat_change(accumulated)
                    hash_ref = method_ctx.emit(_make_call("hash256", [accumulated]))
                    preimage_ref2 = method_ctx.emit(ANFValue(kind="load_param", name="txPreimage"))
                    output_hash_ref = method_ctx.emit(_make_call("extractOutputHash", [preimage_ref2]))
                    eq_ref = method_ctx.emit(ANFValue(
                        kind="bin_op", op="===",
                        left=hash_ref, right=output_hash_ref,
                        result_type="bytes",
                    ))
                    method_ctx.emit(_make_auto_injected_state_check_assert(eq_ref))
                else:
                    # Single-output continuation: build raw output bytes, then
                    # splice in any declared data outputs, then concat with
                    # change, then hash.
                    # D25: a bound contract first records the spent outpoint
                    # in its hidden last state field, so this continuation
                    # differs from every other input's and no two inputs can
                    # share one output list.
                    if method_ctx.binds_outpoint:
                        binding_ref = _emit_outpoint_binding(method_ctx)
                        method_ctx.emit(_make_update_prop(TWIN_BINDING_FIELD, binding_ref))
                    state_script_ref = method_ctx.emit(ANFValue(kind="get_state_script"))
                    preimage_ref2 = method_ctx.emit(ANFValue(kind="load_param", name="txPreimage"))
                    new_amount_ref = method_ctx.emit(ANFValue(kind="load_param", name="_newAmount"))
                    contract_output_ref = method_ctx.emit(_make_call("computeStateOutput", [preimage_ref2, state_script_ref, new_amount_ref]))
                    accumulated = contract_output_ref
                    for data_ref in add_data_output_refs:
                        accumulated = method_ctx.emit(_make_call("cat", [accumulated, data_ref]))
                    all_outputs = cat_change(accumulated)
                    hash_ref = method_ctx.emit(_make_call("hash256", [all_outputs]))
                    preimage_ref4 = method_ctx.emit(ANFValue(kind="load_param", name="txPreimage"))
                    output_hash_ref = method_ctx.emit(_make_call("extractOutputHash", [preimage_ref4]))
                    eq_ref = method_ctx.emit(ANFValue(
                        kind="bin_op", op="===",
                        left=hash_ref, right=output_hash_ref,
                        result_type="bytes",
                    ))
                    method_ctx.emit(_make_auto_injected_state_check_assert(eq_ref))

            # Build augmented params list for ABI
            augmented_params = _lower_params(method.params)
            for ap in augmented_params:
                ap.name = method_ctx.param_slot(ap.name)
            if needs_change_output:
                augmented_params += [
                    ANFParam(name="_changePKH", type="Ripemd160"),
                    ANFParam(name="_changeAmount", type="bigint"),
                ]
            if needs_new_amount:
                augmented_params.append(ANFParam(name="_newAmount", type="bigint"))
            augmented_params.append(ANFParam(name="txPreimage", type="SigHashPreimage"))

            # Intent-covenant intrinsic auto-injected witness params:
            # extractPrevOutputScript adds `_prevOutScript_<inputIndex>`
            # (one per distinct literal index referenced in the method);
            # requireOutputP2PKH adds a single `_serialisedOutputs`. Order
            # follows insertion order via method_scope.auto_injected_params.
            # Appended AFTER txPreimage so unlocking scripts push them
            # adjacent to the preimage (matches existing _changePKH /
            # _changeAmount / _newAmount convention of trailing the user
            # args before the preimage anchor).
            augmented_params += list(method_ctx.method_scope.auto_injected_params)

            result.append(ANFMethod(
                name=method.name,
                params=augmented_params,
                body=method_ctx.bindings,
                is_public=True,
                sighash_type=method.sighash_type,
            ))
        else:
            # Issue #109: stateless public methods (and stateless contracts'
            # spending entry points) are lowered here — inject @embedAlways
            # preservation into the first PUBLIC one before its body.
            if not embed_injected and embed_fields and method.visibility == "public":
                _emit_embed_always_preservation(method_ctx, embed_fields)
                embed_injected = True
            method_ctx.array_plan = _array_plan_of(method.body)
            method_ctx.lower_statements(method.body)
            # Private methods can also call the intent intrinsics; capture
            # their auto-injected witness params so a public method that
            # inlines this private picks them up via the shared method_scope.
            augmented = _lower_params(method.params)
            for ap in augmented:
                ap.name = method_ctx.param_slot(ap.name)
            augmented += list(method_ctx.method_scope.auto_injected_params)
            result.append(ANFMethod(
                name=method.name,
                params=augmented,
                body=method_ctx.bindings,
                is_public=method.visibility == "public",
                sighash_type=method.sighash_type,
            ))

    return result


# N-016: suffix of the binding name of a local that shadows a property.
SHADOW_LOCAL_SUFFIX = "@local"


def _array_plan_of(body: list[Statement], bound_params: list[str] | None = None) -> ArrayLocalPlan:
    """The plan for one body's array locals (see array_locals.py)."""
    return plan_array_locals(body, bound_params or [], _collect_expression_reads, _branch_ends_with_return)


def _array_element_name(array: str, i: int) -> str:
    """The binding of element ``i`` of a scalar array local. No identifier can
    spell it."""
    return f"{array}@e{i}"


def _source_local_name(binding_name: str) -> str:
    """N-016 / N-046: the source spelling of a local's binding name (undoes
    ``local_name`` and ``declare_local``: everything before the first ``@``)."""
    return binding_name.split("@", 1)[0]


def _lower_params(params: list) -> list[ANFParam]:
    return [
        ANFParam(name=p.name, type=_type_node_to_string(p.type))
        for p in params
    ]


def _emit_embed_always_preservation(ctx: "_LowerCtx", fields: list) -> None:
    """Issue #109: emit the DCE-surviving preservation ``load_prop`` for each
    ``@embedAlways`` readonly field, into the given (public) method context.

    The injected ``load_prop`` carries ``preserve=True``, so ``has_side_effect``
    in the DCE pass keeps it even though nothing references it; stack lowering
    then emits the field's constructor-slot placeholder and NIPs the unused
    value off the stack at method end. The field's bytes therefore remain in the
    deployed locking script for downstream recovery.

    This used to emit an alias pair instead -- the ``load_prop`` plus a
    ``load_const("@ref:<t>")`` whose only job was to make the ``load_prop`` look
    referenced. That survives ONE DCE sweep but not the fixed-point loop in
    ``frontend/dce.py``: sweep 1 drops the now-unreferenced alias, sweep 2 then
    drops the ``load_prop`` it was protecting, and both halves vanish. Marking
    the node itself does not depend on a referencing binding surviving. Mirrors
    the Zig reference (``compilers/zig/src/passes/anf_lower.zig``).
    """
    for field in fields:
        ctx.emit(ANFValue(kind="load_prop", name=field.name, preserve=True))


# ---------------------------------------------------------------------------
# Lowering context
# ---------------------------------------------------------------------------

class _MethodScope:
    """Per-method bookkeeping shared by parent and sub-contexts.

    Tracks auto-injected witness parameters needed by intent-covenant
    intrinsics (``extractPrevOutputScript``, ``requireOutputP2PKH``)
    regardless of whether the intrinsic is called from the method's
    top-level body or from inside a nested block (if/else, ternary).
    Mirrors the Go ``methodScopeT`` struct.
    """

    def __init__(self) -> None:
        # Append-only list of auto-injected params (insertion order).
        self.auto_injected_params: list[ANFParam] = []
        # Set of names already recorded (dedup).
        self.auto_injected_set: set[str] = set()
        # N-046 / N-047: the last ``<name>@<n>`` suffix handed out.
        self.shadow_seq: int = 0
        # F-0167: the binding names declared by each inlined helper body being
        # lowered (innermost last), and every binding name an inlined body that
        # has already been left declared in this method. A helper that ends on a
        # named local hands the caller that local's NAME as the call's value, and
        # the helper's scope is gone by the time a second inline in the same
        # expression declares the same name, so ``this.h(a) + this.h(b)`` read the
        # second binding twice. A declaration in an inlined body is therefore
        # renamed when a FINISHED inlined body already bound its name. A body's
        # names join the set only when the body is left, so sibling scopes inside
        # one body keep their names, and a helper inlined once keeps its IR.
        self.inlined_bodies: list[set[str]] = []
        self.inlined_binding_names: set[str] = set()

    def next_shadow_name(self, name: str) -> str:
        """N-046 / N-047: a method-unique ``<name>@<n>`` binding name, shared
        by every sub-context and inlined helper body of the method."""
        self.shadow_seq += 1
        return f"{name}@{self.shadow_seq}"

    def record_auto_injected_param(self, name: str, typ: str) -> None:
        """Idempotent: second call with the same name is a no-op."""
        if name in self.auto_injected_set:
            return
        self.auto_injected_set.add(name)
        self.auto_injected_params.append(ANFParam(name=name, type=typ))


_OUTPUT_KIND_TO_INTRINSIC = {
    "add_output": "addOutput",
    "add_raw_output": "addRawOutput",
    "add_data_output": "addDataOutput",
}


def _first_output_intrinsic(bindings: list[ANFBinding] | None) -> str:
    """Name the source intrinsic of the first output node in ``bindings``,
    searching nested if/loop bodies, for the N-006 refusal."""
    for b in bindings or []:
        v = b.value
        if v.kind in _OUTPUT_KIND_TO_INTRINSIC:
            return _OUTPUT_KIND_TO_INTRINSIC[v.kind]
        if v.kind == "if":
            name = _first_output_intrinsic(v.then) or _first_output_intrinsic(v.else_)
        elif v.kind == "loop":
            name = _first_output_intrinsic(v.body)
        else:
            name = ""
        if name:
            return name
    return ""


def _emit_outpoint_binding(ctx: "_LowerCtx") -> str:
    """D25: ``sha256(extractOutpoint(txPreimage))``, the value a 'bind'
    contract stores in its hidden last state field in every continuation it
    makes (mirrors ``emitOutpointBinding`` in stateful-scaffold.ts)."""
    preimage_ref = ctx.emit(ANFValue(kind="load_param", name="txPreimage"))
    outpoint_ref = ctx.emit(_make_call("extractOutpoint", [preimage_ref]))
    return ctx.emit(_make_call("sha256", [outpoint_ref]))


class _LowerCtx:
    """Manages temp variable generation and binding emission.

    Mirrors the Go ``lowerCtx`` struct exactly.
    """

    def __init__(
        self,
        contract: ContractNode,
        side_effects: dict[str, MethodEffects] | None = None,
        method_scope: _MethodScope | None = None,
    ) -> None:
        self.bindings: list[ANFBinding] = []
        # F-0169: this context lowers a method that is not public (a private
        # helper that stays a method_call, or the constructor). Its parameters
        # and the properties it reads hold whatever its caller passed or
        # stored, so the lift trusts none of them (see _lift_seed_written).
        self.lift_untrusted_inputs: bool = False
        self._counter: int = 0
        self._contract: ContractNode = contract
        self._local_names: set[str] = set()
        self._param_names: set[str] = set()
        # Issue #123: the declared non-default @sighash flag for the method being
        # lowered, so a MANUAL ``checkPreimage(pre)`` call (stateless / explicit)
        # binds under the same mode as the method's declared sighash. ``None`` =
        # default ALL|FORKID, keeping the pinned binding blob unchanged.
        self.sighash_flag: int | None = None
        # Ports #170: the method's non-default @bindingVariant ("all"), or None.
        self.binding_variant: str | None = None
        # True in every context produced by ``sub_context()`` -- inside an if
        # arm, a loop body, or an inlined helper's block -- and False only in
        # the context a method's own body is lowered into.
        self.nested: bool = False
        # N-202: the product of the counts of every for-loop enclosing the
        # block this context lowers (1 at method top level). Copied unchanged
        # into if / ternary arms; a loop body gets ``enclosing * count``. The
        # per-loop MAX_LOOP_COUNT check bounds one loop; this bounds the
        # unrolled work along a nesting path, the rule the --ir loader applies
        # (F-283).
        self.enclosing_loop_count: int = 1
        # Method-scoped parameter type table. Populated once per
        # method/constructor (and for auto-injected continuation params)
        # before its body is lowered. Mirrors the TS reference's
        # per-method getParamType: a local named ``x`` in one method must
        # NOT pick up a same-named parameter (e.g. ``x: ByteString``) of a
        # DIFFERENT method, which would poison byte-type analysis and emit
        # OP_CAT where OP_ADD is correct. Shared by reference into
        # sub-contexts so if/else blocks see the same scope.
        self._param_types: dict[str, str] = {}
        self._add_output_refs: list[str] = []
        self._add_data_output_refs: list[str] = []
        self._local_aliases: dict[str, str] = {}
        # N-016: private-helper params renamed because they shadow a property,
        # and loop variables in scope whose name is a property's.
        self._renamed_private_params: dict[str, str] = {}
        self._shadowing_loop_vars: set[str] = set()
        # N-046 / N-047: source name -> binding name of a declaration that
        # reused a name already bound in an enclosing scope (an outer local, a
        # parameter, a loop variable, or, inside an inlined helper, a caller
        # local). Copied by value into sub-contexts, so the rename ends with the
        # declaring block.
        self._scope_renames: dict[str, str] = {}
        # N-046: source names of the loop variables in scope.
        self._loop_vars: set[str] = set()
        # How the array locals of the body being lowered are bound (see
        # array_locals.py).
        self.array_plan = ArrayLocalPlan()
        # Array locals bound element by element: binding name -> element count.
        self._scalar_arrays: dict[str, int] = {}
        # The other array locals in scope, by binding name. They have no stack
        # slot.
        self._slotless_arrays: set[str] = set()
        self.current_source_loc: SourceLocation | None = None
        # Param substitution stack used when inlining a private method's
        # body into this context. When the inlined body references that
        # param, the lowered identifier resolves to the aliased ref
        # instead of emitting load_param. Stacked so nested inlines
        # compose correctly.
        self._param_alias_stack: dict[str, list[str]] = {}
        # Side-effect summary shared with auto-injection decisions. Used
        # at lowering time to decide whether a private call should be
        # inlined (so that helper's add_output / add_data_output ANF
        # nodes register on the caller's continuation hash) or remain a
        # method_call for stack lowering to inline later.
        self._side_effects: dict[str, MethodEffects] | None = side_effects
        # Per-method scope shared by parent and sub-contexts. Tracks
        # auto-injected witness params for intent-covenant intrinsics.
        # Always non-None so sub-contexts inherit the same scope and
        # auto-injection registers regardless of nesting depth.
        self.method_scope: _MethodScope = method_scope if method_scope is not None else _MethodScope()
        # requireOutputP2PKH emits its hashOutputs(preimage) commitment at most
        # once per CONTROL-FLOW PATH -- deliberately NOT on ``method_scope``.
        # A sub-context inherits the flag from its parent (the commitment on a
        # dominating path really has been established), but its writes stay
        # local, so an ``if``'s two arms cannot latch it for each other. Only
        # one arm runs on chain, and the arm-local per-output assertion
        # compares a substring of the attacker-supplied ``_serialisedOutputs``
        # witness: without its own commitment that arm constrains nothing about
        # the transaction's real outputs.
        self.did_emit_hash_outputs_check: bool = False

    def push_param_alias(self, name: str, alias_ref: str) -> None:
        self._param_alias_stack.setdefault(name, []).append(alias_ref)

    def pop_param_alias(self, name: str) -> None:
        stack = self._param_alias_stack.get(name)
        if not stack:
            return
        stack.pop()
        if not stack:
            self._param_alias_stack.pop(name, None)

    def get_param_alias(self, name: str) -> str | None:
        stack = self._param_alias_stack.get(name)
        if not stack:
            return None
        return stack[-1]

    def should_inline_private(self, name: str) -> bool:
        """Whether a call to ``name`` should be ANF-inlined rather than
        emitted as a method_call. True iff ``name`` is a private method
        that (transitively) emits state outputs (addOutput /
        addRawOutput) or data outputs (addDataOutput). Those refs MUST
        appear in the caller's binding stream so they participate in
        the continuation hash.

        Mutation-only private helpers are intentionally NOT inlined —
        state mutation flows through state continuity (the
        continuation hash reads state via get_state_script after all
        mutations apply). Keeping the existing method_call +
        stack-lowering inlining path for those preserves byte-equality
        with the pre-fix corpus.
        """
        if self._side_effects is None:
            return False
        if not self._is_private_method(name):
            return False
        eff = self._side_effects.get(name)
        if eff is None:
            return False
        # N-070: a helper that calls requireOutputP2PKH is inlined too, so
        # the _serialisedOutputs witness lands on the public method. N-315:
        # the same for extractPrevOutputScript and _prevOutScript_<i>.
        return (
            eff.has_state_output
            or eff.has_data_output
            or eff.calls_require_output_p2pkh
            or eff.calls_extract_prev_output_script
        )

    def props_written_by(self, name: str) -> list[str]:
        """The properties a call to ``name`` writes, in contract declaration order."""
        eff = (self._side_effects or {}).get(name)
        return [p.name for p in self._contract.properties if eff and p.name in eff.written_props]

    def get_private_method(self, name: str) -> MethodNode | None:
        for m in self._contract.methods:
            if m.name == name and m.visibility != "public":
                return m
        return None

    def check_private_call_arity(self, name: str, arg_refs: list[str]) -> None:
        """Refuse a private-method call whose arg count != the method's params.

        R-189: typecheck resolves a BARE-IDENTIFIER call against the builtin
        table first, while ANF lowering resolves it against the contract's
        private methods first. A private method that shadows a builtin name
        with a different arity -- `private min(a, b, c)` called as
        `min(x, y)` -- therefore passes the arity check for `min` the BUILTIN
        and then lowers as `min` the METHOD. Nothing forbids the shadowing.

        Downstream, params and args were zipped pairwise up to the shorter of
        the two, so the surplus was dropped on the floor: the extra argument
        was evaluated and discarded, or the unbound parameter compiled to a
        dangling reference. When the unbound parameter happened to be UNUSED
        the contract compiled clean -- an arity mismatch silently accepted.
        When it was used, it surfaced two passes later as "method parameter
        'c' is not on the stack", naming a pass the author never wrote in.

        Refused here, where both counts are known, on every call form
        (`m(x)`, `this.m(x)`, member `this.m(x)`) and for both the inlined and
        the method_call lowering path.
        """
        method = self.get_private_method(name)
        if method is None:
            return
        if len(method.params) == len(arg_refs):
            return
        raise ValueError(
            f"private method '{name}' expects {len(method.params)} "
            f"argument(s), got {len(arg_refs)}."
        )

    def fresh_temp(self) -> str:
        name = f"t{self._counter}"
        self._counter += 1
        return name

    def emit(self, value: ANFValue) -> str:
        name = self.fresh_temp()
        binding = ANFBinding(name=name, value=value)
        if self.current_source_loc:
            binding.source_loc = self.current_source_loc
        self.bindings.append(binding)
        return name

    def emit_named(self, name: str, value: ANFValue) -> None:
        binding = ANFBinding(name=name, value=value)
        if self.current_source_loc:
            binding.source_loc = self.current_source_loc
        self.bindings.append(binding)

    def add_local(self, name: str) -> None:
        self._local_names.add(name)

    def is_local(self, name: str) -> bool:
        return name in self._local_names

    def add_param(self, name: str) -> None:
        self._param_names.add(name)

    def register_param_type(self, name: str, type_str: str | None) -> None:
        """Record the type of a parameter for the CURRENT method scope."""
        if type_str is not None:
            self._param_types[name] = type_str

    def is_param(self, name: str) -> bool:
        return name in self._param_names

    def set_local_alias(self, local_name: str, binding_name: str) -> None:
        self._local_aliases[local_name] = binding_name

    def get_local_alias(self, local_name: str) -> str:
        return self._local_aliases.get(local_name, "")

    @property
    def binds_outpoint(self) -> bool:
        """D25: the contract carries the hidden spent-outpoint field."""
        return any(p.name == TWIN_BINDING_FIELD for p in self._contract.properties)

    def add_output_ref(self, ref: str) -> None:
        self._add_output_refs.append(ref)

    def get_add_output_refs(self) -> list[str]:
        return self._add_output_refs

    def add_data_output_ref(self, ref: str) -> None:
        """Track an addDataOutput binding ref -- distinct from state outputs."""
        self._add_data_output_refs.append(ref)

    def get_add_data_output_refs(self) -> list[str]:
        """Get all addDataOutput refs collected during lowering."""
        return self._add_data_output_refs

    def is_property(self, name: str) -> bool:
        return any(p.name == name for p in self._contract.properties)

    def local_name(self, name: str) -> str:
        """N-016: the ANF binding name for a source-level local (or loop
        variable, or private-helper parameter) called ``name``.

        Binding names and property names share one namespace downstream --
        stack lowering resolves ``load_prop`` / ``update_prop`` / the state
        continuation / an ``if``'s ``results`` by name -- so a local bound as
        ``x`` next to a property ``x`` made ``this.x`` read the local. A
        property-named local is bound under ``<name>@local`` (``@`` is in no
        surface's identifiers, so it cannot collide with a property, another
        local or a temp); every other name is unchanged, keeping non-shadowing
        ANF byte-identical.
        """
        renamed = self._scope_renames.get(name)
        if renamed is not None:
            return renamed
        return name + SHADOW_LOCAL_SUFFIX if self.is_property(name) else name

    def declare_local(self, name: str) -> str:
        """N-046 / N-047: the binding name of a block-scoped declaration of
        ``name``. A declaration that reuses a name already bound in an
        enclosing scope (an outer local, a parameter, a loop variable, an
        inlined helper's parameter) is bound under the fresh ``<name>@<n>`` and
        recorded in this scope, so it can never be mistaken for a reassignment
        of the outer binding (if-arm reconciliation matches arm bindings to
        outer locals BY NAME). A declaration that collides with nothing keeps
        ``local_name(name)``, which keeps non-shadowing ANF byte-identical."""
        in_scope = (
            name in self._scope_renames
            or self.is_local(self.local_name(name))
            or self.is_param(name)
            or self.get_param_alias(name) is not None
            or name in self._loop_vars
            # F-0167: taken by an earlier inlined helper body in this method.
            or (
                len(self.method_scope.inlined_bodies) > 0
                and self.local_name(name) in self.method_scope.inlined_binding_names
            )
        )
        if not in_scope:
            binding = self.local_name(name)
        else:
            binding = self.method_scope.next_shadow_name(name)
            self._scope_renames[name] = binding
        if self.method_scope.inlined_bodies:
            self.method_scope.inlined_bodies[-1].add(binding)
        return binding

    def enter_inlined_scope(self) -> tuple:
        """N-047: an inlined private helper's body is its own lexical scope:
        none of the caller's renames apply inside it, and none of its locals
        outlive it. Returns the state ``leave_inlined_scope`` restores."""
        saved = (
            self._scope_renames,
            set(self._local_names),
            dict(self._local_aliases),
            set(self._loop_vars),
            self.array_plan,
            self._scalar_arrays,
            self._slotless_arrays,
            # F-0622: the caller's statement goes on after the helper returns.
            self.current_source_loc,
        )
        self._scope_renames = {}
        self._scalar_arrays = {}
        self._slotless_arrays = set()
        self.method_scope.inlined_bodies.append(set())
        return saved

    def leave_inlined_scope(self, saved: tuple) -> None:
        self.method_scope.inlined_binding_names.update(self.method_scope.inlined_bodies.pop())
        (
            self._scope_renames,
            self._local_names,
            self._local_aliases,
            self._loop_vars,
            self.array_plan,
            self._scalar_arrays,
            self._slotless_arrays,
            self.current_source_loc,
        ) = saved

    def local_target(self, name: str) -> str:
        """N-016: the binding a write to the bare identifier ``name`` rebinds --
        the local's (possibly renamed) binding when a local of that name is in
        scope, otherwise the name itself, exactly as before."""
        local = self.local_name(name)
        if self.is_local(local):
            return local
        # N-360: a renamed parameter is read from its slot, so it is rebound there.
        return self.param_slot(name) if self.is_param(name) else name

    def _is_bare_local_read(self, name: str) -> bool:
        """F-0170: whether reading ``name`` lowers to the bare binding name a
        ``++``/``--`` of it rebinds."""
        renamed = self._scope_renames.get(name)
        if renamed is not None:
            local = renamed
        elif self.get_param_alias(name) is not None or self.is_param(name):
            return False
        else:
            local = self.local_name(name)
        return self.is_local(local) and not self.get_local_alias(local) and local == self.local_target(name)

    def _refuse_read_before_increment(self, operands: list[Expression]) -> None:
        """F-0170: a bare read of a local is the local's own binding NAME, and
        it is consumed only when its parent operation is emitted, after every
        later sibling has been lowered. A later sibling that ``++``/``--``es
        the same local rebinds that name first, so the earlier read would see
        the new value (``x + x++``, ``x += x++``, ``x === x++``,
        ``max(x, x++)``, ``x + ++x``). Such an expression is refused, the same
        in every tier. A read AFTER the update in evaluation order
        (``x++ + x``) is correct and is not affected; neither is a read through
        a fresh temp (a parameter, a property, an if-merged alias)."""
        for i in range(len(operands) - 1):
            e = operands[i]
            if not isinstance(e, Identifier) or not self._is_bare_local_read(e.name):
                continue
            for later in operands[i + 1:]:
                if _expression_reassigns(later, e.name):
                    raise ValueError(_read_before_increment_diagnostic(e.name))

    def is_param_slot(self, name: str) -> bool:
        """N-360: whether ``name`` is the ``load_param`` slot of one of this
        method's parameters."""
        return any(self.param_slot(p) == name for p in self._param_names)

    def param_slot(self, name: str) -> str:
        """N-016: the ``load_param`` name a source parameter resolves to."""
        return self._renamed_private_params.get(name, name)

    def _is_private_method(self, name: str) -> bool:
        """Whether ``name`` is a private (non-public) method on the contract.
        Used to route bare-identifier calls through the method_call inlining
        path so Move's free-function helpers match TypeScript's ``this.foo()``
        lowering."""
        for m in self._contract.methods:
            if m.name == name and m.name != "constructor" and m.visibility != "public":
                return True
        return False

    def get_param_type(self, name: str) -> str | None:
        # Method-scoped: read ONLY the current method's parameter types.
        # Searching all methods would let a local in one method falsely
        # match a same-named param of a different method (issue #34).
        return self._param_types.get(name)

    def sub_context(self) -> _LowerCtx:
        """Create a sub-context for nested blocks (if/else, loops).

        The counter continues from the parent. Local names and param names
        are shared (copied). The method_scope is *shared by reference* so
        auto-injection from intent intrinsics registers on the parent
        method's ABI augmentation regardless of nesting depth.
        """
        sub = _LowerCtx(self._contract, side_effects=self._side_effects, method_scope=self.method_scope)
        sub._counter = self._counter
        sub._local_names = set(self._local_names)
        sub._param_names = set(self._param_names)
        # Issue #123: a manual checkPreimage() inside a nested block must bind
        # under the same declared @sighash mode as the enclosing method.
        sub.sighash_flag = self.sighash_flag
        sub.binding_variant = self.binding_variant
        # Inherit (copy, not share) the output-hash commitment state: a
        # commitment already emitted on the dominating path covers this block
        # too, but a commitment emitted INSIDE this block must not be visible
        # to the parent or to a sibling arm.
        sub.did_emit_hash_outputs_check = self.did_emit_hash_outputs_check
        # N-202: if / ternary arms inherit the enclosing loop product.
        sub.enclosing_loop_count = self.enclosing_loop_count
        # Share the method-scoped param-type table by reference so if/else
        # sub-contexts resolve parameter types against the same method.
        sub._param_types = self._param_types
        sub._local_aliases = dict(self._local_aliases)
        sub._renamed_private_params = dict(self._renamed_private_params)
        sub._shadowing_loop_vars = set(self._shadowing_loop_vars)
        # N-046: the block inherits the enclosing renames and loop variables by
        # value, so a rename made inside it ends with it.
        sub._scope_renames = dict(self._scope_renames)
        sub._loop_vars = set(self._loop_vars)
        sub.array_plan = self.array_plan
        sub._scalar_arrays = dict(self._scalar_arrays)
        sub._slotless_arrays = set(self._slotless_arrays)
        # Deep-copy the inlined-param alias stack. ``_inline_private_method_call``
        # pushes the caller's argument refs onto the CURRENT context before
        # lowering the private body; without this, an if arm / loop body /
        # ternary arm inside that body lowers with no aliases and falls through
        # to ``load_param`` naming the PRIVATE's own parameter -- which resolves
        # to the CALLER's same-named parameter instead of the argument that was
        # passed in. ``spec/semantics.md`` 6.3 makes inlining substitution, so
        # the helper form and the hand-inlined form must compile to the same
        # script. Copied (not shared) because push/pop inside the nested block
        # are balanced there and must not disturb the parent's frames.
        sub._param_alias_stack = {k: list(v) for k, v in self._param_alias_stack.items()}
        # ``_lift_branch_update_props`` walks ``method.body`` and does NOT
        # recurse, so an ``if`` its recogniser accepts is only actually
        # REWRITTEN at method top level. ``lower_if_statement`` needs the same
        # distinction before it defers to that pass.
        sub.nested = True
        return sub

    def sync_counter(self, sub: _LowerCtx) -> None:
        if sub._counter > self._counter:
            self._counter = sub._counter

    # -------------------------------------------------------------------
    # Statement lowering
    # -------------------------------------------------------------------

    def lower_statements(
        self, stmts: list[Statement], reads_after_block: frozenset[str] = frozenset()
    ) -> None:
        """Lower a statement block, threading down the set of identifiers the
        enclosing blocks still read after this block ends. Only the
        block-forming statements (if / for) consume it; see
        ``_reads_after_statement``.
        """
        for i, stmt in enumerate(stmts):
            # Early-return nesting: when an if-statement's then-block ends with a
            # return and there is no else-branch, the remaining statements after the
            # if logically belong in the else-branch (they only execute when the
            # condition is false).
            if (
                isinstance(stmt, IfStmt)
                and not stmt.else_
                and i + 1 < len(stmts)
                and _branch_ends_with_return(stmt.then)
            ):
                remaining = stmts[i + 1:]
                modified_if = IfStmt(
                    condition=stmt.condition,
                    then=stmt.then,
                    else_=remaining,
                    source_location=stmt.source_location,
                )
                self.lower_statement(modified_if, reads_after_block)
                return
            # Only the block-forming statements need to know what the code after
            # them still reads; computing it for every statement would be
            # quadratic for no benefit.
            reads_after: frozenset[str] = frozenset()
            if isinstance(stmt, (IfStmt, ForStmt)):
                reads_after = _reads_after_statement(stmts, i, reads_after_block)
            self.lower_statement(stmt, reads_after)

    def lower_statement(
        self, stmt: Statement, reads_after: frozenset[str] = frozenset()
    ) -> None:
        # Propagate source location to emitted ANF bindings
        stmt_loc = getattr(stmt, "source_location", None)
        if stmt_loc is not None:
            self.current_source_loc = SourceLocation(
                file=stmt_loc.file, line=stmt_loc.line, column=stmt_loc.column,
            )

        if isinstance(stmt, VariableDeclStmt):
            self._lower_variable_decl(stmt)
        elif isinstance(stmt, AssignmentStmt):
            self._lower_assignment(stmt)
        elif isinstance(stmt, IfStmt):
            self._lower_if_statement(stmt, reads_after)
        elif isinstance(stmt, ForStmt):
            self._lower_for_statement(stmt, reads_after)
        elif isinstance(stmt, ExpressionStmt):
            # F-0170: a statement `x++;` has no value, so it never needs the
            # old-value copy a postfix expression makes.
            if isinstance(stmt.expr, IncrementExpr):
                self._lower_increment_expr(stmt.expr, value_discarded=True)
            elif isinstance(stmt.expr, DecrementExpr):
                self._lower_decrement_expr(stmt.expr, value_discarded=True)
            else:
                self.lower_expr_to_ref(stmt.expr)
        elif isinstance(stmt, ReturnStmt):
            if stmt.value is not None:
                ref = self.lower_expr_to_ref(stmt.value)
                # If the returned ref is not the name of the last emitted binding,
                # emit an explicit load so the return value is the last (top-of-stack)
                # binding.  This matters when a local variable is returned after
                # control flow (e.g., `let count = 0n; if (...) { count += 1n; }
                # return count;`).  Without this, the last binding is the if, not
                # `count`, so _inline_method_call in stack lowering can't find the
                # return value.
                # F-0131: an empty context (an arm whose only statement is `return r`, r an outer local) needs the load too, or the arm carries no value.
                if not self.bindings or self.bindings[-1].name != ref:
                    self.emit(_make_load_const_string(f"@ref:{ref}"))
        else:
            # F-0529: a statement kind this pass does not know used to vanish.
            raise ValueError(f"ANF lowering: cannot lower a statement of type {type(stmt).__name__}")

        self.current_source_loc = None

    def _array_element_refs(self, array: str) -> list[str]:
        """The current refs of a scalar array local's elements."""
        names = [_array_element_name(array, i) for i in range(self._scalar_arrays[array])]
        return [self.get_local_alias(name) or name for name in names]

    def _local_binding(self, expr: Expression | None) -> str | None:
        """The binding a bare identifier names, or None if it names a parameter
        (or ``expr`` is no identifier)."""
        if not isinstance(expr, Identifier):
            return None
        renamed = self._scope_renames.get(expr.name)
        if renamed is not None:
            return renamed
        if self.get_param_alias(expr.name) is not None or self.is_param(expr.name):
            return None
        return self.local_name(expr.name)

    def _scalar_array_of(self, expr: Expression | None) -> str | None:
        """The binding of ``expr`` if it names a scalar array local."""
        binding = self._local_binding(expr)
        return binding if binding in self._scalar_arrays else None

    def _is_slotless_array(self, expr: Expression | None) -> bool:
        """Whether ``expr`` is an array value that gets no stack slot."""
        if isinstance(expr, ArrayLiteralExpr):
            return True
        binding = self._local_binding(expr)
        return binding in self._scalar_arrays or binding in self._slotless_arrays

    def _lower_array_elements(self, expr: Expression | None) -> list[str] | None:
        """The element refs of an array value, or None if they are not known here."""
        if isinstance(expr, ArrayLiteralExpr):
            self._refuse_read_before_increment(expr.elements)
            return [self.lower_expr_to_ref(e) for e in expr.elements]
        array = self._scalar_array_of(expr)
        return None if array is None else self._array_element_refs(array)

    def _bind_array_elements(self, array: str, refs: list[str]) -> None:
        """Bind each element of a scalar array local."""
        for i, ref in enumerate(refs):
            name = _array_element_name(array, i)
            self.add_local(name)
            self.emit_named(name, _make_load_const_string("@ref:" + ref))
        self._scalar_arrays[array] = len(refs)

    def _lower_array_value(self, name: str, value: Expression | None) -> str:
        """Lower the value bound to the local ``name``. An array that holds locals
        reassigned before it is read gets copies of them."""
        copied = self.array_plan.snapshots.get(name)
        refs = self._lower_array_elements(value) if copied else None
        if refs is None:
            return self.lower_expr_to_ref(value)
        for i, ref in enumerate(refs):
            source = value.elements[i] if isinstance(value, ArrayLiteralExpr) else value
            if isinstance(source, Identifier) and source.name in copied:
                refs[i] = self.emit(_make_load_const_string("@ref:" + ref))
        return self.emit(ANFValue(kind="array_literal", elements=refs))

    def _assign_scalar_array(self, array: str, stmt: AssignmentStmt) -> None:
        """Lower ``target = value`` for the scalar array local bound as ``array``."""
        value = stmt.value
        if isinstance(value, TernaryExpr):
            # ``k = c ? a : b`` is ``if (c) { k = a; } else { k = b; }``.
            self._lower_if_statement(IfStmt(
                condition=value.condition,
                then=[dataclasses.replace(stmt, value=value.consequent)],
                else_=[dataclasses.replace(stmt, value=value.alternate)],
                source_location=stmt.source_location,
            ))
            return
        refs = self._lower_array_elements(value)
        if refs is None:
            raise ValueError(
                f"Array local '{_source_local_name(array)}' is assigned a value whose elements are not known at "
                "compile time: assign an array literal or another array local"
            )
        self._bind_array_elements(array, refs)

    def _require_same_array_lengths(self, block: _LowerCtx) -> None:
        """The element count of an array local is fixed at compile time, so a nested
        block may not change it for the code after the block."""
        for array, count in sorted(self._scalar_arrays.items()):
            inner = block._scalar_arrays.get(array)
            if inner is not None and inner != count:
                raise ValueError(
                    f"Array local '{_source_local_name(array)}' has {count} element(s) before a conditional or loop "
                    f"that assigns it {inner}: the number of elements must be the same on every path"
                )

    def _lower_variable_decl(self, stmt: VariableDeclStmt) -> None:
        if stmt.name in self.array_plan.scalar:
            refs = self._lower_array_elements(stmt.init)
            if refs is not None:
                array = self.declare_local(stmt.name)
                self.add_local(array)
                self._bind_array_elements(array, refs)
                return
        value_ref = self._lower_array_value(stmt.name, stmt.init)
        slotless = self._is_slotless_array(stmt.init)
        # N-046 / N-047: a declaration reusing an enclosing binding's name is
        # alpha-renamed (see ``declare_local``).
        binding_name = self.declare_local(stmt.name)
        self.add_local(binding_name)
        if slotless:
            self._slotless_arrays.add(binding_name)
        self.emit_named(binding_name, _make_load_const_string("@ref:" + value_ref))

    def _lower_assignment(self, stmt: AssignmentStmt) -> None:
        if isinstance(stmt.target, Identifier):
            target = self.local_target(stmt.target.name)
            if target in self._scalar_arrays:
                self._assign_scalar_array(target, stmt)
                return
            value_ref = self._lower_array_value(stmt.target.name, stmt.value)
        else:
            value_ref = self.lower_expr_to_ref(stmt.value)

        # this.x = expr -> update_prop
        if isinstance(stmt.target, PropertyAccessExpr):
            self.emit(_make_update_prop(stmt.target.property, value_ref))
            return

        # local = expr -> re-bind
        if isinstance(stmt.target, Identifier):
            self.emit_named(self.local_target(stmt.target.name), _make_load_const_string("@ref:" + value_ref))
            return

        # F-0529: any other target used to be lowered as a read, dropping the
        # write. The type checker refuses one from source (F-0034).
        raise ValueError(f"ANF lowering: cannot assign to a target of type {type(stmt.target).__name__}")

    def _lower_if_statement(
        self, stmt: IfStmt, reads_after: frozenset[str] = frozenset()
    ) -> None:
        cond_ref = self.lower_expr_to_ref(stmt.condition)

        # Lower then-block into sub-context
        then_ctx = self.sub_context()
        then_ctx.lower_statements(stmt.then, reads_after)
        self.sync_counter(then_ctx)

        # Lower else-block into sub-context
        else_ctx = self.sub_context()
        if stmt.else_:
            else_ctx.lower_statements(stmt.else_, reads_after)
        self.sync_counter(else_ctx)
        self._require_same_array_lengths(then_ctx)
        self._require_same_array_lengths(else_ctx)

        # 2026-04-30 audit finding F2: when a branch contains output
        # intrinsics, append a cat-chain inside each branch so the
        # branch's terminal value is the concat of its output bytes
        # (state then data, in declaration order). Balances runtime
        # stack effects across branches and lets the parent's
        # continuation hash see one ref per if representing the
        # chosen branch's full output set.
        branch_has_state_output = bool(
            then_ctx.get_add_output_refs() or else_ctx.get_add_output_refs()
        )
        branch_has_outputs = (
            branch_has_state_output
            or bool(then_ctx.get_add_data_output_refs() or else_ctx.get_add_data_output_refs())
        )

        then_output_bytes = ""
        else_output_bytes = ""
        if branch_has_outputs:
            then_output_bytes = _append_branch_output_concat(then_ctx)
            else_output_bytes = _append_branch_output_concat(else_ctx)

        # Branch-merged locals (2 or more). An ``if`` expression carries exactly
        # ONE value, so the alias below can only rewire post-branch references
        # for a SINGLE merged local. With two or more -- or with the arms
        # reassigning DIFFERENT locals -- every later reference kept naming the
        # pre-branch binding, i.e. the dead initial value, and stack lowering
        # then registered one stack-map slot for N physical results and resolved
        # every later operand one slot off. Reported privately 2026-08-03; see
        # packages/runar-testing/src/__tests__/branch-merged-locals-vm.test.ts.
        #
        # Fix: give both arms the SAME result set in the SAME order by appending
        # an explicit rebind of every merged local to each arm.
        #
        # A local an arm reassigns only inside a NESTED `if` changes on that arm
        # just the same (X-0032), so it is appended when something reads it after this
        # `if`. An arm that emits outputs has no second result to give, so there the
        # nested names stay out and stack lowering refuses what it cannot represent.
        merged_locals = self._collect_branch_merged_locals(then_ctx, else_ctx)
        if not branch_has_outputs:
            merged_locals += self._collect_nested_merged_locals(
                then_ctx, else_ctx, reads_after, merged_locals,
            )

        if branch_has_outputs:
            reason = _branch_output_rejection_reason(
                then_ctx, else_ctx, then_output_bytes, else_output_bytes,
                merged_locals, reads_after,
            )
            if reason is not None:
                raise ValueError(
                    f"{_at(stmt.source_location)}"
                    "Cannot compile conditional that both declares outputs and "
                    f"{reason}. Move the addOutput/addRawOutput/addDataOutput "
                    "call after the if-statement."
                )

        # The ``if``'s multi-result contract. Locals first, in the canonical
        # merge order both arms agree on, then the properties either arm
        # writes, in contract declaration order -- so all seven tiers derive the
        # same list from the same source. ``results[0]`` is the deepest slot.
        arm_props: list[str] = []
        _collect_updated_props(then_ctx.bindings, self, arm_props)
        _collect_updated_props(else_ctx.bindings, self, arm_props)
        result_names = list(merged_locals) + [
            p.name for p in self._contract.properties if p.name in arm_props
        ]

        # The result list is keyed by NAME everywhere downstream, so a local
        # that shares a contract property's name appears TWICE and both entries
        # take the PROPERTY path -- the local's value is silently replaced by
        # the property's, and the layout assertion cannot see it because both
        # slots are legitimately named the same. Refuse the exact collision
        # only; shadowing a property is otherwise fine.
        for _name in merged_locals:
            if _name in arm_props:
                raise ValueError(
                    f"{_at(stmt.source_location)}"
                    f"Local variable '{_name}' shadows contract property "
                    f"'this.{_name}', and the conditional assigns both. The "
                    f"branch's result slots are identified by name, so the two "
                    f"cannot be told apart and the local's value would be "
                    f"silently replaced by the property's. Rename the local."
                )

        # When to materialise the contract instead of leaving the arms to the
        # stack-lowerer's inference:
        #
        #   - two or more merged locals -- the pre-existing normalisation. Kept
        #     on exactly its old trigger so the four ``__merge$`` goldens do not
        #     move.
        #   - any result at all when the ELSE arm carries code. This is the new
        #     case, and it is where every measured miscompile lives: one arm
        #     rebinds its local IN PLACE (net depth 0) while the other pushes a
        #     fresh slot (net +1), or an arm writes a property beside a rebound
        #     local, or the two arms write the same properties in a different
        #     order. The arms then leave different LAYOUTS, which no depth or
        #     liveness predicate can see.
        #
        # An ``if`` WITHOUT an else keeps the preserve-the-old-value path in
        # ``lower_if`` (phase 3 copies each missing slot's same-named parent
        # value), which already produces exactly these results by construction
        # -- deliberately left intact. An arm that emits outputs is excluded:
        # its single value is the serialised output bytes, and
        # ``_branch_output_rejection_reason`` above already refuses every
        # combination that would need a second result.
        #
        # EXCLUDED: an ``if`` that ``_lift_branch_update_props`` will rewrite.
        # That pass (deep-review finding C20) turns a
        # conditional-property-assignment chain into one flat single-valued
        # ``if`` per property plus a top-level ``update_prop``, so the surviving
        # ``if``s carry no property result and need no declaration. Appending
        # the normalisation block first would ALSO silently disable that pass:
        # its recogniser requires the arm's last binding to be the
        # ``update_prop`` with everything before it side-effect free, and the
        # block adds a second ``update_prop`` behind it. TicTacToe's position
        # dispatch is exactly that shape, and losing the lift there produced an
        # unspendable ``move`` script.
        #
        # The exclusion must be exactly "the lift WILL rewrite this ``if``",
        # which is narrower than "the lift's recogniser accepts it" in TWO ways
        # -- both were live defects producing an unspendable UTXO: the lift only
        # rewrites chains of TWO OR MORE branches (``_collect_update_branches``
        # returns a ONE-element list for the assert-false-else guard), and it
        # only walks ``method.body``, passing loop bodies and surviving arms
        # through untouched, while ``declares_results`` is evaluated at EVERY
        # nesting depth.
        #
        # A chain's DEEPEST ``if`` is never at top level, so it now declares
        # results and carries a normalisation block -- which is why
        # ``_collect_update_branches`` strips a declared block before matching
        # (``_strip_declared_results``).
        lifted = _collect_update_branches(
            cond_ref, then_ctx.bindings, else_ctx.bindings,
            _lift_written_names(
                self.bindings,
                _lift_mutable_props(self._contract),
                _lift_seed_written(self.lift_untrusted_inputs, _lift_mutable_props(self._contract)),
            ),
        )
        will_be_lifted = (
            not self.nested and lifted is not None and len(lifted) >= 2
        )
        declares_results = not branch_has_outputs and not will_be_lifted and (
            len(merged_locals) >= 2
            or (len(result_names) >= 1 and bool(else_ctx.bindings))
        )

        if declares_results:
            _append_branch_results(then_ctx, result_names, arm_props)
            self.sync_counter(then_ctx)
            _append_branch_results(else_ctx, result_names, arm_props)
            self.sync_counter(else_ctx)

        if_name = self.emit(ANFValue(
            kind="if",
            cond=cond_ref,
            then=then_ctx.bindings,
            else_=else_ctx.bindings,
            results=list(result_names) if declares_results else None,
        ))

        if branch_has_outputs:
            # F-0251: the concats above were minted after the arms' counters were
            # synced. Sync again so no later temporary reuses one of their names.
            self.sync_counter(then_ctx)
            self.sync_counter(else_ctx)
            # Register the if's value once with the parent's continuation
            # tracker. CRITICAL: pick the right tracker. If either
            # branch produces a STATE output, the parent must take the
            # multi-output continuation path, so we register as a
            # state output ref. If neither branch produces a state
            # output and at least one branch produces a data output,
            # we register as a DATA output ref so the parent keeps
            # its single-output `computeStateOutput` continuation
            # and the data-output bytes splice in BETWEEN the state
            # output and the change output. Without this, a branch
            # with only `addDataOutput` was incorrectly forced onto
            # the multi-output path, dropping the canonical state
            # continuation.
            if branch_has_state_output:
                self.add_output_ref(if_name)
            else:
                self.add_data_output_ref(if_name)

        # If both branches end by reassigning the same single local variable,
        # alias that variable to the if-expression result.
        #
        # Skipped when the arms were normalised above: there the ``if``
        # DECLARES its results, and each one keeps its OWN name through the
        # reconcile in the stack lowerer.
        if not declares_results and then_ctx.bindings and else_ctx.bindings:
            then_last = then_ctx.bindings[-1]
            else_last = else_ctx.bindings[-1]
            if (then_last.name == else_last.name and self.is_local(then_last.name)
                    and then_last.name not in self._slotless_arrays):
                self.set_local_alias(then_last.name, if_name)

    def _collect_branch_merged_locals(self, then_ctx, else_ctx) -> list[str]:
        """Locals from the enclosing scope that either arm of an if-statement
        reassigns, in a canonical order both arms can agree on: the then-arm's
        reassignments in order of last rebind, then the else-only ones in the
        same order.

        Only names the PARENT already knows as locals count -- ``sub_context``
        copies the local-name set by value, so a local declared inside a branch
        never reaches the parent's set and is correctly excluded (it is not live
        after the if).
        """
        def last_rebind_order(branch) -> list[str]:
            last_index: dict[str, int] = {}
            for i, b in enumerate(branch.bindings):
                # An array without a slot has nothing to merge, and nothing reads
                # it after the ``if`` (array_locals.py would have made it scalar).
                if b.name in self._slotless_arrays:
                    continue
                # N-360: a reassigned parameter merges like a local (by its slot name).
                if self.is_local(b.name) or self.is_param_slot(b.name):
                    last_index[b.name] = i
            return [n for n, _ in sorted(last_index.items(), key=lambda kv: kv[1])]

        merged = last_rebind_order(then_ctx)
        for name in last_rebind_order(else_ctx):
            if name not in merged:
                merged.append(name)
        return merged

    def _collect_nested_merged_locals(
        self, then_ctx, else_ctx, reads_after: frozenset[str], direct_locals: list[str]
    ) -> list[str]:
        """X-0032: the locals an arm reassigns only inside an ``if`` nested in it, at any
        depth, and that are read after this ``if``. In the order their first nested
        reassignment appears, then-arm first.

        Left out of the results, such a local's new value was one of the slots the
        stack lowerer trims as dead, and later reads took an earlier copy.

        Only live names are listed: one nothing reads again needs no result, and
        listing it would grow the script for nothing.

        What a loop body assigns directly is not listed, also in a nested arm: stack
        lowering updates that slot in place (F-0130).
        """
        nested: list[str] = []

        def visit(bindings, in_nested_arm: bool) -> None:
            for b in bindings:
                if b.value.kind == "if":
                    visit(b.value.then or [], True)
                    visit(b.value.else_ or [], True)
                elif b.value.kind == "loop":
                    visit(b.value.body or [], False)
                elif (
                    in_nested_arm
                    and (self.is_local(b.name) or self.is_param_slot(b.name))
                    and b.name not in self._slotless_arrays
                    and _source_local_name(b.name) in reads_after
                    and b.name not in direct_locals
                    and b.name not in nested
                ):
                    nested.append(b.name)

        visit(then_ctx.bindings, False)
        visit(else_ctx.bindings, False)
        return nested

    def _lower_for_statement(
        self, stmt: ForStmt, reads_after: frozenset[str] = frozenset()
    ) -> None:
        # Resolve the loop's compile-time shape: start value, step direction,
        # and iteration count. Rúnar requires bounded loops, so all three must
        # be statically determinable (issue #121).
        start, step, count = _extract_loop_shape(stmt)

        # N-202: bound the PRODUCT along the nesting path, not just this loop.
        total_loop_count = self.enclosing_loop_count * count
        if total_loop_count > MAX_LOOP_COUNT:
            raise ValueError(
                f"{_at(stmt.source_location)}"
                f"For loop unrolls to {count} iterations nested inside an "
                f"enclosing loop of total count {self.enclosing_loop_count}, "
                f"producing {total_loop_count} total iterations, exceeding the "
                f"maximum loop count of {MAX_LOOP_COUNT}."
            )

        # F-0028 backstop. The trip count above comes from the header alone and
        # the iterator is rebound on every lap, so a body write to it would be
        # ignored and the source's skipped lap would still run. The validator
        # refuses this with a location; ``lower_to_anf`` is public, so refuse
        # here too.
        if stmt.init is not None and find_loop_variable_writes(stmt.body, stmt.init.name):
            raise ValueError(
                f"{_at(stmt.source_location)}"
                f"{loop_variable_read_only_message(stmt.init.name)}"
            )

        # Lower body into sub-context. The body repeats, so every read anywhere
        # in it is a read that happens after any given statement inside it.
        body_reads = set(reads_after)
        for s in stmt.body:
            _collect_statement_reads(s, body_reads)

        body_ctx = self.sub_context()
        body_ctx.enclosing_loop_count = total_loop_count
        if stmt.init and self.is_property(stmt.init.name):
            body_ctx._shadowing_loop_vars.add(stmt.init.name)
        # N-046: a loop variable reusing an enclosing binding's name is
        # alpha-renamed in the body's scope (see ``declare_local``).
        iter_var = ""
        if stmt.init:
            iter_var = body_ctx.declare_local(stmt.init.name)
            body_ctx._loop_vars.add(stmt.init.name)
        body_ctx.lower_statements(stmt.body, frozenset(body_reads))
        self.sync_counter(body_ctx)
        self._require_same_array_lengths(body_ctx)

        # N-006 backstop for R-127 (mirrors Go's F-005 fix). An output
        # intrinsic in the body registered its ref on body_ctx, which is
        # dropped here, so the continuation hash would not commit to that
        # output. Merging the refs cannot work (one body name denotes N
        # unrolled slots), so refuse. ``lower_to_anf`` is public, so this
        # cannot rely on the validator having run.
        if body_ctx.get_add_output_refs() or body_ctx.get_add_data_output_refs():
            raise ValueError(loop_output_intrinsic_msg(
                _first_output_intrinsic(body_ctx.bindings) or "addOutput"
            ))

        self.emit(ANFValue(
            kind="loop",
            count=count,
            body=body_ctx.bindings,
            iter_var=iter_var,
            start=start,
            step=step,
        ))

    # -------------------------------------------------------------------
    # Expression lowering (the core ANF conversion)
    # -------------------------------------------------------------------

    def lower_expr_to_ref(self, expr: Expression) -> str:
        if isinstance(expr, BigIntLiteral):
            return self.emit(_make_load_const_int(expr.value))

        if isinstance(expr, BoolLiteral):
            return self.emit(_make_load_const_bool(expr.value))

        if isinstance(expr, ByteStringLiteral):
            return self.emit(_make_load_const_string(expr.value))

        if isinstance(expr, Identifier):
            return self._lower_identifier(expr)

        if isinstance(expr, PropertyAccessExpr):
            # Explicit ``this.x``: a real contract property always wins, even
            # when a method param shares the name (issue #130). Now that
            # declared params are registered, the is_param branch below must not
            # shadow a stored property.
            if self.is_property(expr.property):
                return self.emit(ANFValue(kind="load_prop", name=expr.property))
            # this.txPreimage in StatefulSmartContract -> load_param (implicit
            # injected param, not a stored property).
            if self.is_param(expr.property):
                return self.emit(ANFValue(kind="load_param", name=expr.property))
            # this.x -> load_prop
            return self.emit(ANFValue(kind="load_prop", name=expr.property))

        if isinstance(expr, MemberExpr):
            return self._lower_member_expr(expr)

        if isinstance(expr, BinaryExpr):
            # NEW-014: ``and`` / ``or`` (``&&`` / ``||``) SHORT-CIRCUIT. They
            # desugar to the ternary, which stack lowering already emits as
            # real OP_IF / OP_ELSE control flow:
            #
            #     a && b   ==>   a ? b : false
            #     a || b   ==>   a ? true : b
            #
            # They used to lower to ``bin_op``, i.e. OP_BOOLAND / OP_BOOLOR --
            # binary stack ops, so BOTH operands were pushed and therefore both
            # evaluated. ``spec/semantics.md`` §3.7 licensed that with "This is
            # safe in Rúnar because all expressions are pure (no side effects
            # beyond ``assert``)". Purity is not TOTALITY: the same document's
            # §10 and §11.3 list division by zero as a runtime failure, and
            # OP_SPLIT / OP_NUM2BIN abort out of range. Evaluating the operand
            # the source skipped therefore aborted the script, and the ordinary
            # defensive guard --
            #
            #     assert(d === 0n || (100n / d) > 1n);
            #
            # -- compiled to a locking script the chain rejects for exactly the
            # input the guard exists to protect, while the AST interpreter
            # (which short-circuits, like every surface syntax the frontends
            # accept) reported success. §3.9 already specifies the ternary's
            # untaken arm as unevaluated, so laziness was already in the
            # language; ``&&`` / ``||`` were the sole eager outlier.
            #
            # Only SOURCE-level ``&&`` / ``||`` desugar here. The compiler still
            # synthesises ``bin_op`` ``&&`` / ``||`` internally to fold
            # if/else-chain guard conditions; those operands are already-bound
            # refs to plain comparison results, so they cannot abort and stay on
            # the cheap opcodes.
            if expr.op in ("&&", "||"):
                is_or = expr.op == "||"
                constant = BoolLiteral(value=is_or)
                return self._lower_ternary_expr(TernaryExpr(
                    condition=expr.left,
                    consequent=constant if is_or else expr.right,
                    alternate=expr.right if is_or else constant,
                ))

            self._refuse_read_before_increment([expr.left, expr.right])
            left_ref = self.lower_expr_to_ref(expr.left)
            right_ref = self.lower_expr_to_ref(expr.right)

            # D12 FE-F1: `+` (OP_CAT / OP_ADD), `===` / `!==` (OP_EQUAL /
            # OP_NUMEQUAL) and `& | ^` (byte string vs number) are lowered from
            # the operand family the TYPE CHECKER resolved and recorded on the
            # node -- never from a guess.
            result_type: str | None = None
            if expr.op in _TYPED_BINARY_OPS and _require_operand_type(expr.op, expr.operand_type) == "bytes":
                result_type = "bytes"

            return self.emit(ANFValue(
                kind="bin_op", op=expr.op,
                left=left_ref, right=right_ref,
                result_type=result_type,
            ))

        if isinstance(expr, UnaryExpr):
            operand_ref = self.lower_expr_to_ref(expr.operand)
            unary_val = ANFValue(kind="unary_op", op=expr.op, operand=operand_ref)
            # D12 FE-F1: see the binary case.
            if expr.op == "~" and _require_operand_type("~", expr.operand_type) == "bytes":
                unary_val.result_type = "bytes"
            return self.emit(unary_val)

        if isinstance(expr, CallExpr):
            return self._lower_call_expr(expr)

        if isinstance(expr, TernaryExpr):
            return self._lower_ternary_expr(expr)

        if isinstance(expr, IndexAccessExpr):
            self._refuse_read_before_increment([expr.object, expr.index])
            obj_ref = self.lower_expr_to_ref(expr.object)
            index_ref = self.lower_expr_to_ref(expr.index)
            return self.emit(_make_call("__array_access", [obj_ref, index_ref]))

        if isinstance(expr, IncrementExpr):
            return self._lower_increment_expr(expr)

        if isinstance(expr, DecrementExpr):
            return self._lower_decrement_expr(expr)

        if isinstance(expr, ArrayLiteralExpr):
            self._refuse_read_before_increment(list(expr.elements))
            element_refs = [self.lower_expr_to_ref(elem) for elem in expr.elements]
            return self.emit(ANFValue(kind="array_literal", elements=element_refs))

        # F-0529: a missing expression, or a kind this pass does not know, used
        # to become the number 0.
        raise ValueError(f"ANF lowering: cannot lower an expression of type {type(expr).__name__}")

    def _lower_identifier(self, id_node: Identifier) -> str:
        name = id_node.name

        # 'this' is not a value in ANF
        if name == "this":
            return self.emit(_make_load_const_string("@this"))

        # An array local bound element by element is rebuilt where it is read.
        array = self._scalar_array_of(id_node)
        if array is not None:
            return self.emit(ANFValue(kind="array_literal", elements=self._array_element_refs(array)))

        # N-046 / N-047: a declaration that shadowed an enclosing binding is
        # the innermost binding of its name, ahead of params and param aliases.
        # A renamed loop variable is not a local; it is read with load_param
        # like every loop variable.
        renamed = self._scope_renames.get(name)
        if renamed is not None:
            if self.is_local(renamed):
                return self.get_local_alias(renamed) or renamed
            return self.emit(ANFValue(kind="load_param", name=renamed))

        # Param alias takes precedence over normal param lookup. Set
        # when a private method's body is being inlined into this
        # context — the private's param names map to the caller's arg
        # refs.
        alias = self.get_param_alias(name)
        if alias is not None:
            return alias

        # Check if it's a registered parameter (e.g. txPreimage)
        if self.is_param(name):
            return self.emit(ANFValue(kind="load_param", name=self.param_slot(name)))

        # Check if it's a local variable -- reference it directly
        # (or use its alias if reassigned by an if-statement)
        local = self.local_name(name)
        if self.is_local(local):
            alias = self.get_local_alias(local)
            if alias:
                return alias
            return local

        # N-016: a loop variable named like a property is the loop variable,
        # not the property (it used to fall through to load_prop below).
        if name in self._shadowing_loop_vars:
            return self.emit(ANFValue(kind="load_param", name=local))

        # Check if it's a contract property
        if self.is_property(name):
            return self.emit(ANFValue(kind="load_prop", name=name))

        # Default: treat as parameter (this is how params get loaded lazily)
        return self.emit(ANFValue(kind="load_param", name=name))

    def _lower_member_expr(self, e: MemberExpr) -> str:
        # this.x -> load_prop
        if isinstance(e.object, Identifier) and e.object.name == "this":
            return self.emit(ANFValue(kind="load_prop", name=e.property))

        # SigHash.ALL etc. -> load constant
        if isinstance(e.object, Identifier) and e.object.name == "SigHash":
            sig_hash_values: dict[str, int] = {
                "ALL":          0x01,
                "NONE":         0x02,
                "SINGLE":       0x03,
                "FORKID":       0x40,
                "ANYONECANPAY": 0x80,
            }
            val = sig_hash_values.get(e.property)
            if val is not None:
                return self.emit(_make_load_const_int(val))

        # General member access
        obj_ref = self.lower_expr_to_ref(e.object)
        return self.emit(ANFValue(kind="method_call", object=obj_ref, method=e.property))

    def _lower_call_expr(self, e: CallExpr) -> str:
        callee = e.callee
        self._refuse_read_before_increment(list(e.args))
        self._refuse_read_before_increment(_flatten_add_output_args(list(e.args)))

        # `toByteString('<hex>')` IS the ByteStringLiteral production — see
        # spec/grammar.md section 11:
        #
        #     ByteStringLiteral = 'toByteString' '(' StringLiteral ')' ;
        #
        # so it must reach the IR as a literal, indistinguishable from the bare
        # `'<hex>'` spelling the other surfaces use. Lowering it to a
        # `toByteString` call node instead made the `.runar.rs` surface — where a
        # bare literal is not valid Rust and this wrapper is the ONLY spelling
        # that is both valid Rust and valid Rúnar — unable to match the one
        # `expected-ir.json` every format is compared against.
        #
        # Literal argument only. `toByteString(x)` for a non-literal `x` is not
        # this production; it stays an identity-cast call node (the typechecker
        # types it ByteString -> ByteString and stack lowering already treats it
        # as a no-op), so its behaviour is unchanged.
        if (
            isinstance(callee, Identifier) and callee.name == "toByteString"
            and len(e.args) == 1 and isinstance(e.args[0], ByteStringLiteral)
        ):
            return self.lower_expr_to_ref(e.args[0])

        # super(...) call — accepts both Identifier("super") and MemberExpr(super, "")
        is_super = (isinstance(callee, Identifier) and callee.name == "super") or (
            isinstance(callee, MemberExpr) and isinstance(callee.object, Identifier)
            and callee.object.name == "super"
        )
        if is_super:
            arg_refs = self._lower_args(e.args)
            return self.emit(_make_call("super", arg_refs))

        # assert(expr)
        if isinstance(callee, Identifier) and callee.name == "assert":
            if len(e.args) >= 1:
                value_ref = self.lower_expr_to_ref(e.args[0])
                return self.emit(_make_assert(value_ref))
            false_ref = self.emit(_make_load_const_bool(False))
            return self.emit(_make_assert(false_ref))

        # checkPreimage(preimage)
        if isinstance(callee, Identifier) and callee.name == "checkPreimage":
            if len(e.args) >= 1:
                preimage_ref = self.lower_expr_to_ref(e.args[0])
                cp = ANFValue(kind="check_preimage", preimage=preimage_ref)
                # Issue #123: honour the method's declared @sighash on manual calls.
                if self.sighash_flag is not None:
                    cp.sighash_flag = self.sighash_flag
                cp.binding_variant = self.binding_variant
                return self.emit(cp)

        # extractPrevOutputScript(inputIndex_literal, expectedScriptHash) -> ByteString.
        # extractPrevOutputScript(inputIndex_literal, expectedScriptPrefixHash, prefixLen_literal) -> ByteString.
        #
        # Witness-bridge sugar (BSVM Phase 13). Auto-injects a hidden method
        # parameter named `_prevOutScript_<inputIndex>` (one per distinct index
        # in the method body), emits a hash assertion, and returns the witness
        # ref for caller substring extraction.
        #
        # 2-arg form: hash256(witness) === expectedScriptHash. Pins the full
        #   prev-output script byte-for-byte. Use when the prev-output is a
        #   single fixed-shape contract.
        # 3-arg form: hash256(substr(witness, 0, prefixLen)) ===
        #   expectedScriptPrefixHash. Pins the policy prefix only, leaving the
        #   pushdata tail free to vary. Required for the intent-template
        #   matching use case where each successor intent UTXO has a unique
        #   tail (BSVM Mode 3 permissionless step-in).
        if isinstance(callee, Identifier) and callee.name == "extractPrevOutputScript":
            # GK-GAP-013: typecheck refuses these shapes first; lowering is a
            # public entry point, so refuse here too rather than emit an empty
            # constant in place of the hash assertion.
            if len(e.args) != 2 and len(e.args) != 3:
                raise ValueError(
                    f"extractPrevOutputScript: expected 2 or 3 arguments, got {len(e.args)}"
                )
            idx_lit = e.args[0]
            if not isinstance(idx_lit, BigIntLiteral):
                raise ValueError("extractPrevOutputScript: inputIndex must be a bigint literal")
            idx = idx_lit.value
            param_name = f"_prevOutScript_{idx}"
            self.method_scope.record_auto_injected_param(param_name, "ByteString")
            self.add_param(param_name)
            self.register_param_type(param_name, "ByteString")
            witness_ref = self.emit(ANFValue(kind="load_param", name=param_name))
            expected_hash_ref = self.lower_expr_to_ref(e.args[1])

            # Determine which bytes to hash: full witness (2-arg) or
            # prefix (3-arg). The substr happens at script-execution time;
            # the literal prefixLen is baked into the emitted Stack-IR.
            if len(e.args) == 3:
                prefix_len_lit = e.args[2]
                if not isinstance(prefix_len_lit, BigIntLiteral):
                    raise ValueError("extractPrevOutputScript: prefixLen must be a bigint literal")
                zero_ref = self.emit(_make_load_const_int(0))
                prefix_len_ref = self.emit(_make_load_const_int(prefix_len_lit.value))
                bytes_to_hash_ref = self.emit(
                    _make_call("substr", [witness_ref, zero_ref, prefix_len_ref])
                )
            else:
                bytes_to_hash_ref = witness_ref

            actual_hash_ref = self.emit(_make_call("hash256", [bytes_to_hash_ref]))
            eq_ref = self.emit(ANFValue(
                kind="bin_op", op="===",
                left=actual_hash_ref, right=expected_hash_ref,
                result_type="bytes",
            ))
            self.emit(_make_assert(eq_ref))
            return witness_ref

        # requireOutputP2PKH(outputIndex_literal, pubkeyHash, amount) -> void.
        # Asserts that the tx's output at outputIndex is a standard P2PKH
        # paying `amount` satoshis to `pubkeyHash`. Auto-injects
        # `_serialisedOutputs` (once per method) and emits
        # hash256(serialisedOutputs) == extractOutputHash(txPreimage) the
        # first time the intrinsic is called on a given CONTROL-FLOW PATH.
        # A later call on that same path skips the hashOutputs check (already
        # established) and emits only the per-output substring assertion; a
        # call in a sibling ``if`` arm re-emits it, because that arm does not
        # execute the other arm's commitment.
        #
        # v1 assumes all outputs in the serialised set are exactly 34 bytes
        # (8-byte LE amount || 0x19 length || 25-byte P2PKH script). Byte
        # offset of output i is i*34.
        if isinstance(callee, Identifier) and callee.name == "requireOutputP2PKH":
            # GK-GAP-013: refuse, never emit an empty constant in place of the pin.
            if len(e.args) != 3:
                raise ValueError(f"requireOutputP2PKH: expected 3 arguments, got {len(e.args)}")
            idx_lit = e.args[0]
            if not isinstance(idx_lit, BigIntLiteral):
                raise ValueError("requireOutputP2PKH: outputIndex must be a bigint literal")
            idx = idx_lit.value
            # W2 backstop. The user-facing refusal lives in the typechecker, where a
            # diagnostic carries a source location -- but ANF lowering is reachable from
            # callers that run no typechecker, and R-012 is this repo's standing lesson about
            # a security check that lives in exactly one pass. Unreachable in the normal
            # pipeline: typecheck answers first.
            if idx != 0:
                raise ValueError(
                    f"requireOutputP2PKH: outputIndex must be 0; got {idx}. The emitted assertion reads output i at byte offset i*34, which is an output boundary only if every earlier output is exactly 34 bytes -- an attacker sizes output 0 freely and can put the expected P2PKH bytes inside its OP_RETURN payload at that offset."
                )

            self.method_scope.record_auto_injected_param("_serialisedOutputs", "ByteString")
            self.add_param("_serialisedOutputs")
            self.register_param_type("_serialisedOutputs", "ByteString")

            # Emit the hashOutputs(preimage) check exactly once per path.
            if not self.did_emit_hash_outputs_check:
                self.did_emit_hash_outputs_check = True
                serialised_ref = self.emit(ANFValue(kind="load_param", name="_serialisedOutputs"))
                actual_out_hash_ref = self.emit(_make_call("hash256", [serialised_ref]))
                preimage_ref = self.emit(ANFValue(kind="load_param", name="txPreimage"))
                expected_out_hash_ref = self.emit(_make_call("extractOutputHash", [preimage_ref]))
                hash_eq_ref = self.emit(ANFValue(
                    kind="bin_op", op="===",
                    left=actual_out_hash_ref, right=expected_out_hash_ref,
                    result_type="bytes",
                ))
                self.emit(_make_assert(hash_eq_ref))

            # Lower the user-supplied args (pubkeyHash, amount).
            pubkey_hash_ref = self.lower_expr_to_ref(e.args[1])
            amount_ref = self.lower_expr_to_ref(e.args[2])

            # Construct expected P2PKH output bytes:
            #   <amount: 8-byte LE> || 0x19 0x76 0xa9 0x14
            #     || <pubkeyHash: 20 bytes> || 0x88 0xac
            eight_ref = self.emit(_make_load_const_int(8))
            amount_bytes_ref = self.emit(_make_call("num2bin", [amount_ref, eight_ref]))
            # 0x19 0x76 0xa9 0x14 -- script length byte + OP_DUP OP_HASH160 OP_PUSH20
            prefix_ref = self.emit(_make_load_const_string("1976a914"))
            # 0x88 0xac -- OP_EQUALVERIFY OP_CHECKSIG
            suffix_ref = self.emit(_make_load_const_string("88ac"))
            cat1_ref = self.emit(_make_call("cat", [amount_bytes_ref, prefix_ref]))
            cat2_ref = self.emit(_make_call("cat", [cat1_ref, pubkey_hash_ref]))
            expected_output_ref = self.emit(_make_call("cat", [cat2_ref, suffix_ref]))

            # Substring extract at idx*34 length 34, assert equal.
            serialised_ref2 = self.emit(ANFValue(kind="load_param", name="_serialisedOutputs"))
            offset_ref = self.emit(_make_load_const_int(idx * 34))
            length_ref = self.emit(_make_load_const_int(34))
            extracted_ref = self.emit(_make_call("substr", [serialised_ref2, offset_ref, length_ref]))
            out_eq_ref = self.emit(ANFValue(
                kind="bin_op", op="===",
                left=extracted_ref, right=expected_output_ref,
                result_type="bytes",
            ))
            return self.emit(_make_assert(out_eq_ref))

        # continuationAmount() -> bigint. F-024 (R14): a read-only view of the
        # auto-injected ``_newAmount`` witness. It exists only in a public
        # StatefulSmartContract method that continues through the default
        # single-output continuation; anywhere else (private helpers, terminal
        # methods, addOutput methods) it is refused. Mirrors 04-anf-lower.ts.
        if isinstance(callee, Identifier) and callee.name == "continuationAmount":
            if not self.is_param("_newAmount"):
                raise ValueError(CONTINUATION_AMOUNT_UNAVAILABLE)
            return self.emit(ANFValue(kind="load_param", name="_newAmount"))

        # currentBlockHeight() -> bigint. Desugars to extractLocktime(this.txPreimage)
        # AND pins the locktime domain at the use site (an nLockTime >= 500000000
        # is a Unix timestamp). One pin per call; emission order matches
        # 04-anf-lower.ts byte for byte. The value is the extractLocktime binding.
        # Only valid in StatefulSmartContract methods (typecheck enforces).
        # The preimage resolves as ``this.txPreimage`` does here: load_param in a
        # public method, load_prop in a private helper (an inlined helper's
        # load_param is its own last use of the caller's preimage and consumed it).
        if isinstance(callee, Identifier) and callee.name == "currentBlockHeight":
            preimage_kind = "load_param" if self.is_param("txPreimage") else "load_prop"
            preimage_ref = self.emit(ANFValue(kind=preimage_kind, name="txPreimage"))
            height_ref = self.emit(_make_call("extractLocktime", [preimage_ref]))
            threshold_ref = self.emit(_make_load_const_int(500000000))
            in_domain_ref = self.emit(ANFValue(kind="bin_op", op="<", left=height_ref, right=threshold_ref))
            self.emit(_make_assert(in_domain_ref))
            return height_ref

        # this.addOutput(satoshis, val1, val2, ...) via PropertyAccessExpr.
        # Mirrors flattenAddOutputArgs in 04-anf-lower.ts: when addOutput is
        # called as `this.addOutput(satoshis, .{ v1, v2, ... })` (the surface
        # form Zig / Move tuple syntax produce), unwrap the trailing array
        # literal so each element becomes an individual state value.
        if isinstance(callee, PropertyAccessExpr) and callee.property == "addOutput":
            flat_args = _flatten_add_output_args(e.args)
            arg_refs = self._lower_args(flat_args)
            satoshis = arg_refs[0]
            state_values = arg_refs[1:]
            # D25: a bound contract's hidden last state field is the spent outpoint.
            if self.binds_outpoint:
                state_values.append(_emit_outpoint_binding(self))
            ref = self.emit(ANFValue(kind="add_output", satoshis=satoshis, state_values=state_values, preimage=""))
            self.add_output_ref(ref)
            return ref

        # this.addRawOutput(satoshis, scriptBytes) via PropertyAccessExpr
        if isinstance(callee, PropertyAccessExpr) and callee.property == "addRawOutput":
            arg_refs = self._lower_args(e.args)
            satoshis = arg_refs[0]
            script_bytes_ref = arg_refs[1]
            ref = self.emit(ANFValue(kind="add_raw_output", satoshis=satoshis, script_bytes=script_bytes_ref))
            self.add_output_ref(ref)
            return ref

        # this.addDataOutput(satoshis, scriptBytes) via PropertyAccessExpr. Like
        # addRawOutput in wire shape, but included in the continuation hash
        # AFTER state outputs and BEFORE the change output.
        if isinstance(callee, PropertyAccessExpr) and callee.property == "addDataOutput":
            arg_refs = self._lower_args(e.args)
            satoshis = arg_refs[0]
            script_bytes_ref = arg_refs[1]
            ref = self.emit(ANFValue(kind="add_data_output", satoshis=satoshis, script_bytes=script_bytes_ref))
            self.add_data_output_ref(ref)
            return ref

        # this.addOutput(satoshis, val1, val2, ...) via MemberExpr. N-257: an
        # explicit-receiver `this.addOutput(...)` / `self.add_output(...)`
        # call reaches THIS branch in every surface parser that does not
        # specially normalise addOutput to a bare property access --
        # parser_ts.py's `_parse_postfix` and parser_ruby.py's
        # `_parse_postfix_from` both build a MemberExpr callee for every
        # `this.x(...)`/`self.x(...)` call. (Only parser_zig.py normalises
        # addOutput/addRawOutput/addDataOutput/getStateScript to
        # PropertyAccessExpr outright, and parser_ruby.py's
        # `_rewrite_bare_method_calls` does the same for a BARE
        # `add_output(...)` call with no receiver.) This branch must unwrap a
        # trailing array-literal value list the same way the
        # PropertyAccessExpr branch above does (and the same way TS's
        # 04-anf-lower.ts applies `normalizedAddOutputArgs` to BOTH its
        # property_access and member_expr addOutput branches) -- otherwise
        # the array literal lowers as a metadata-only `array_literal` ANF
        # binding that never reaches the stack, and `_lower_add_output`'s
        # `bring_to_top` crashes with "value '<ref>' not found on stack".
        if isinstance(callee, MemberExpr):
            if (
                isinstance(callee.object, Identifier)
                and callee.object.name == "this"
                and callee.property == "addOutput"
            ):
                flat_args = _flatten_add_output_args(e.args)
                arg_refs = self._lower_args(flat_args)
                satoshis = arg_refs[0]
                state_values = arg_refs[1:]
                # D25: a bound contract's hidden last state field is the spent outpoint.
                if self.binds_outpoint:
                    state_values.append(_emit_outpoint_binding(self))
                ref = self.emit(ANFValue(kind="add_output", satoshis=satoshis, state_values=state_values, preimage=""))
                self.add_output_ref(ref)
                return ref

        # this.addRawOutput(satoshis, scriptBytes) via MemberExpr
        if isinstance(callee, MemberExpr):
            if (
                isinstance(callee.object, Identifier)
                and callee.object.name == "this"
                and callee.property == "addRawOutput"
            ):
                arg_refs = self._lower_args(e.args)
                satoshis = arg_refs[0]
                script_bytes_ref = arg_refs[1]
                ref = self.emit(ANFValue(kind="add_raw_output", satoshis=satoshis, script_bytes=script_bytes_ref))
                self.add_output_ref(ref)
                return ref

        # this.addDataOutput(satoshis, scriptBytes) via MemberExpr
        if isinstance(callee, MemberExpr):
            if (
                isinstance(callee.object, Identifier)
                and callee.object.name == "this"
                and callee.property == "addDataOutput"
            ):
                arg_refs = self._lower_args(e.args)
                satoshis = arg_refs[0]
                script_bytes_ref = arg_refs[1]
                ref = self.emit(ANFValue(kind="add_data_output", satoshis=satoshis, script_bytes=script_bytes_ref))
                self.add_data_output_ref(ref)
                return ref

        # this.getStateScript() via PropertyAccessExpr
        if isinstance(callee, PropertyAccessExpr) and callee.property == "getStateScript":
            return self.emit(ANFValue(kind="get_state_script"))

        # this.getStateScript() via MemberExpr
        if isinstance(callee, MemberExpr):
            if (
                isinstance(callee.object, Identifier)
                and callee.object.name == "this"
                and callee.property == "getStateScript"
            ):
                return self.emit(ANFValue(kind="get_state_script"))

        # this.method(...) via PropertyAccessExpr (or inlined if the
        # target is a private method with continuation-relevant side
        # effects).
        if isinstance(callee, PropertyAccessExpr):
            arg_refs = self._lower_args(e.args)
            self.check_private_call_arity(callee.property, arg_refs)
            if self.should_inline_private(callee.property):
                return self._inline_private_method_call(callee.property, arg_refs)
            this_ref = self.emit(_make_load_const_string("@this"))
            return self.emit(ANFValue(
                kind="method_call", object=this_ref,
                method=callee.property, args=arg_refs,
            ))

        # this.method(...) via MemberExpr
        if isinstance(callee, MemberExpr):
            if isinstance(callee.object, Identifier) and callee.object.name == "this":
                arg_refs = self._lower_args(e.args)
                self.check_private_call_arity(callee.property, arg_refs)
                if self.should_inline_private(callee.property):
                    return self._inline_private_method_call(callee.property, arg_refs)
                this_ref = self.emit(_make_load_const_string("@this"))
                return self.emit(ANFValue(
                    kind="method_call", object=this_ref,
                    method=callee.property, args=arg_refs,
                ))

        # asm({...}) compiler intrinsic -- the parser has already normalised
        # the object-literal argument into three positional args
        # (body, in_arity, out_arity). Lower it to a single opaque raw_script
        # ANF binding; the hex body passes through unchanged. Diagnostics for
        # malformed args were already pushed by the validator -- here we
        # defensively coerce missing values to safe defaults.
        if isinstance(callee, Identifier) and callee.name == "asm":
            bytes_hex = ""
            in_arity = 0
            out_arity = 1
            if len(e.args) >= 1 and isinstance(e.args[0], ByteStringLiteral):
                bytes_hex = e.args[0].value
            if len(e.args) >= 2 and isinstance(e.args[1], BigIntLiteral):
                in_arity = e.args[1].value
            if len(e.args) >= 3 and isinstance(e.args[2], BigIntLiteral):
                out_arity = e.args[2].value
            return self.emit(ANFValue(
                kind="raw_script",
                bytes=bytes_hex,
                in_arity=in_arity,
                out_arity=out_arity,
            ))

        # Direct function call: sha256(x), checkSig(sig, pk), etc.
        if isinstance(callee, Identifier):
            arg_refs = self._lower_args(e.args)
            # Bare identifier calls that match a private method on the contract
            # (e.g. Move's `require_owner(contract, sig)` which the parser
            # strips to `requireOwner(sig)`) must be routed through the same
            # inlining path as `this.requireOwner(sig)` so downstream stack
            # lowering can inline the body. Keeps .runar.move in sync with
            # .runar.ts across all formats.
            if self._is_private_method(callee.name):
                self.check_private_call_arity(callee.name, arg_refs)
                if self.should_inline_private(callee.name):
                    return self._inline_private_method_call(callee.name, arg_refs)
                this_ref = self.emit(_make_load_const_string("@this"))
                return self.emit(ANFValue(
                    kind="method_call", object=this_ref,
                    method=callee.name, args=arg_refs,
                ))
            return self.emit(_make_call(callee.name, arg_refs))

        # General call
        callee_ref = self.lower_expr_to_ref(callee)
        arg_refs = self._lower_args(e.args)
        return self.emit(ANFValue(
            kind="method_call", object=callee_ref,
            method="call", args=arg_refs,
        ))

    def _lower_args(self, args: list[Expression]) -> list[str]:
        return [self.lower_expr_to_ref(arg) for arg in args]

    def _inline_private_method_call(self, method_name: str, arg_refs: list[str]) -> str:
        """Lower a private method's body directly into this context.

        Used when the private has continuation-relevant side effects
        (state mutation, addOutput, addRawOutput, addDataOutput) so the
        helper's emitted ANF nodes register output refs on the caller.
        Arg refs are mapped onto the private's parameter names via
        push_param_alias. While the private's body lowers, any
        identifier expression matching one of those param names
        resolves to the caller's ref. The aliases are popped afterwards
        so subsequent lowering in the caller's body sees its own scope.

        Recursion across private helpers is forbidden by validation, so
        this always terminates. Nested inlining (private A calls
        private B) works naturally.
        """
        method = self.get_private_method(method_name)
        if method is None:
            # Should not happen — caller checked should_inline_private.
            this_ref = self.emit(_make_load_const_string("@this"))
            return self.emit(ANFValue(
                kind="method_call", object=this_ref,
                method=method_name, args=arg_refs,
            ))

        # N-362: a parameter the body reassigns is not aliased -- a write cannot
        # rebind an alias, so the helper read the caller's argument after it and
        # the write landed on the caller's same-named variable. It is bound as a
        # local of the helper below.
        aliased: list[str] = []
        reassigned: list[int] = []
        for i, param in enumerate(method.params):
            if i >= len(arg_refs):
                break
            if _statements_reassign(method.body, param.name):
                reassigned.append(i)
                continue
            self.push_param_alias(param.name, arg_refs[i])
            aliased.append(param.name)

        # N-047: the helper body is its own lexical scope. Its locals are
        # declared against the caller's (a collision is alpha-renamed by
        # ``declare_local``) and go out of scope when it returns.
        caller_scope = self.enter_inlined_scope()
        # N-362: ``let <param> = <arg>`` for each reassigned parameter (spec 6.3).
        for i in reassigned:
            param = method.params[i]
            binding_name = self.declare_local(param.name)
            self.add_local(binding_name)
            self.emit_named(binding_name, _make_load_const_string("@ref:" + arg_refs[i]))
        start_index = len(self.bindings)
        self.array_plan = _array_plan_of(method.body, [method.params[i].name for i in reassigned])
        self.lower_statements(method.body)
        self.leave_inlined_scope(caller_scope)
        end_index = len(self.bindings)

        for name in reversed(aliased):
            self.pop_param_alias(name)

        if end_index > start_index:
            return self.bindings[end_index - 1].name

        # R-290: the body emitted nothing, so there is no value for the caller
        # to reference.
        #
        # Refuse it. The alternative is what was here before: a `load_const "@void"`
        # sentinel that no tier's stack lowering recognises (unlike `@this`, which IS
        # special-cased). It survived pass 4 and died in pass 6's hex decoder —
        # "invalid byte: U+0040 '@'" in Go, "invalid hex string length: 5" in Rust —
        # messages that name neither the method nor the problem, and that only fire
        # because the string happens to be odd-length and non-hex. An even-length
        # sentinel would decode to zeros in the Rust decoder's
        # `from_str_radix(..).unwrap_or(0)` and reach the script.
        #
        # Reachable from source that parses, validates and type-checks: declare a public
        # method BEFORE two same-named privates. The side-effect summary resolves the
        # name through a last-wins map and caches the OUTPUT-EMITTING one, so
        # `shouldInlinePrivate` says yes; `getPrivateMethod` returns the FIRST match,
        # whose body is empty. Measured pre-fix: `--emit-ir` exit 0 with `@void` in the
        # IR, `--hex` exit 1 with the hex-decoder message.
        raise ValueError(
            f"private method '{method_name}' was inlined but produced no "
            f"bindings, so the call site has no value to reference."
        )

    def _lower_ternary_arm(self, e: Expression) -> None:
        """Lower one arm of a ternary so the arm ENDS with its result binding.

        NEW-016: ``lower_expr_to_ref`` returns an existing ref without emitting
        anything when the arm is a bare identifier -- ``g ? f : c === 0n``
        produced ``then: []``, an ``if`` arm with no bindings at all. Stack
        lowering reads an arm's result off its stack effect, so a +0 arm has no
        result to adopt and the depth reconcile padded the shortfall with an
        EMPTY push. The contract compiled clean, the AST interpreter accepted
        it, and the real engine rejected the spend with "OP_VERIFY requires the
        top stack value to be truthy" over a stack of ``[01, ]`` -- the arm's
        ``true`` replaced by an empty (false) value. An ordinary contract
        deployed to a permanently unspendable UTXO.

        Aliasing through ``load_const "@ref:"`` -- the same idiom ``let x = y``
        and the increment/decrement lowerings already use -- makes the arm's
        stack effect +1 and copies the parent slot instead of trying to move
        it. The alias is only emitted when the result was NOT produced inside
        the arm, so every arm that already ended on its own result keeps its
        exact bytes.
        """
        ref = self.lower_expr_to_ref(e)
        if not self.bindings or self.bindings[-1].name != ref:
            self.emit(_make_load_const_string("@ref:" + ref))

    def _lower_ternary_expr(self, e: TernaryExpr) -> str:
        cond_ref = self.lower_expr_to_ref(e.condition)

        then_ctx = self.sub_context()
        then_ctx._lower_ternary_arm(e.consequent)
        self.sync_counter(then_ctx)

        else_ctx = self.sub_context()
        else_ctx._lower_ternary_arm(e.alternate)
        self.sync_counter(else_ctx)

        # N-049 backstop: an output intrinsic in an arm registered its ref on
        # the arm's sub-context, which is dropped here, so the continuation
        # hash would not commit to that output. ``lower_to_anf`` is public, so
        # this cannot rely on the validator having run.
        for arm_ctx in (then_ctx, else_ctx):
            if arm_ctx.get_add_output_refs() or arm_ctx.get_add_data_output_refs():
                raise ValueError(ternary_output_intrinsic_msg(
                    _first_output_intrinsic(arm_ctx.bindings) or "addOutput"
                ))

        return self.emit(ANFValue(
            kind="if",
            cond=cond_ref,
            then=then_ctx.bindings,
            else_=else_ctx.bindings,
        ))

    def _lower_increment_expr(self, e: IncrementExpr, value_discarded: bool = False) -> str:
        operand_ref = self.lower_expr_to_ref(e.operand)
        # F-0170: for a local, the operand's ref is the local's own name, which
        # the rebind below makes mean the NEW value. A postfix whose value is
        # used copies the old value to a fresh temp first and yields that temp.
        old_ref = operand_ref
        if (not e.prefix and not value_discarded and isinstance(e.operand, Identifier)
                and operand_ref == self.local_target(e.operand.name)):
            old_ref = self.emit(_make_load_const_string("@ref:" + operand_ref))
        one_ref = self.emit(_make_load_const_int(1))
        result = self.emit(ANFValue(kind="bin_op", op="+", left=operand_ref, right=one_ref))

        # If the operand is a named variable, update it
        if isinstance(e.operand, Identifier):
            self.emit_named(self.local_target(e.operand.name), _make_load_const_string("@ref:" + result))
        if isinstance(e.operand, PropertyAccessExpr):
            self.emit(_make_update_prop(e.operand.property, result))

        if e.prefix:
            return result
        return old_ref

    def _lower_decrement_expr(self, e: DecrementExpr, value_discarded: bool = False) -> str:
        operand_ref = self.lower_expr_to_ref(e.operand)
        # F-0170: for a local, the operand's ref is the local's own name, which
        # the rebind below makes mean the NEW value. A postfix whose value is
        # used copies the old value to a fresh temp first and yields that temp.
        old_ref = operand_ref
        if (not e.prefix and not value_discarded and isinstance(e.operand, Identifier)
                and operand_ref == self.local_target(e.operand.name)):
            old_ref = self.emit(_make_load_const_string("@ref:" + operand_ref))
        one_ref = self.emit(_make_load_const_int(1))
        result = self.emit(ANFValue(kind="bin_op", op="-", left=operand_ref, right=one_ref))

        # If the operand is a named variable, update it
        if isinstance(e.operand, Identifier):
            self.emit_named(self.local_target(e.operand.name), _make_load_const_string("@ref:" + result))
        if isinstance(e.operand, PropertyAccessExpr):
            self.emit(_make_update_prop(e.operand.property, result))

        if e.prefix:
            return result
        return old_ref


# ---------------------------------------------------------------------------
# ANFValue constructors
# ---------------------------------------------------------------------------

def _make_load_const_int(val: int) -> ANFValue:
    # JSON numbers in JavaScript are IEEE-754 doubles (~53 bits of integer
    # precision). Cross-tier IR consumers (Go, Rust) round-trip JSON numbers
    # through encoding/json which silently degrades values above 2^53 into
    # scientific notation. Emit values a bare JSON number cannot carry as a
    # quoted decimal string with the canonical JS BigInt `n` suffix so
    # 256-bit constants (e.g. the secp256k1 group order used in
    # schnorr-zkp's s-bound assert) survive the JSON round-trip losslessly
    # AND so consuming IR decoders can distinguish a decimal-encoded big
    # integer from a hex-encoded ByteString literal. ``bigint_json_value``
    # owns the boundary (Number.MAX_SAFE_INTEGER, not int64).
    raw = bigint_json_value(val)
    return ANFValue(
        kind="load_const",
        raw_value=raw,
        const_big_int=val,
        const_int=val,
    )


def _at(loc: object) -> str:
    """``file:line:column: `` prefix for an ANF-stage rejection.

    R-180: the rejections raised during ANF lowering are ordinary input
    rejections — the user wrote something the language does not accept — but
    they arrived with no location, while every validation-stage rejection
    carries one. Same spelling as ``Diagnostic.format_message`` so the two
    stages read identically.
    """
    if loc is None or not getattr(loc, "file", ""):
        return ""
    if getattr(loc, "column", 0) > 0:
        return f"{loc.file}:{loc.line}:{loc.column}: "
    return f"{loc.file}:{loc.line}: "


def _make_load_const_bool(val: bool) -> ANFValue:
    raw = val
    return ANFValue(
        kind="load_const",
        raw_value=raw,
        const_bool=val,
    )


def _make_load_const_string(val: str) -> ANFValue:
    raw = val
    return ANFValue(
        kind="load_const",
        raw_value=raw,
        const_string=val,
    )


def _make_call(func_name: str, args: list[str]) -> ANFValue:
    return ANFValue(
        kind="call",
        func=func_name,
        args=args,
    )


def _append_branch_results(
    branch_ctx, result_names: list[str], props: list[str]
) -> None:
    """Append the canonical result block to one arm of an if-statement: a copy
    of every declared result, in the declared order, rebound under its own
    name. This is what makes the ``if`` node's ``results`` contract true rather
    than hoped-for.

    Two passes on purpose. Pass 1 always COPIES: for a LOCAL, ``@ref:<local>``
    resolves to the arm's own new value if it rebound one, else to the
    enclosing scope's value; for a PROPERTY, ``load_prop`` picks the arm's
    updated slot when the arm wrote it and otherwise the enclosing value.
    Either way stack lowering picks (never rolls) it, because a declared result
    is outer-protected. Pass 2 always CONSUMES, because the temps are bound in
    this arm and this is their last use. The arm's stack effect is therefore
    exactly +N regardless of which of the N results it assigned.

    Semantically a no-op for the off-chain ANF interpreters: every binding is
    an ordinary read-then-write of a value the arm already holds.
    """
    for i, name in enumerate(result_names):
        temp = f"{MERGED_LOCAL_TEMP_PREFIX}{i}"
        if name in props:
            branch_ctx.emit_named(temp, ANFValue(kind="load_prop", name=name))
        else:
            branch_ctx.emit_named(temp, _make_load_const_string(f"@ref:{name}"))
    for i, name in enumerate(result_names):
        temp = f"{MERGED_LOCAL_TEMP_PREFIX}{i}"
        if name in props:
            branch_ctx.emit(_make_update_prop(name, temp))
        else:
            branch_ctx.emit_named(name, _make_load_const_string(f"@ref:{temp}"))


def _append_branch_output_concat(branch_ctx: "_LowerCtx") -> str:
    """Concatenate a branch's output refs (state then data, in
    declaration order) into a single bytes-ref appended to the
    branch's bindings. If the branch has no outputs, emits an empty
    ``load_const`` so the branch still leaves one item on the stack —
    required to balance the if's branch shapes when the OTHER branch
    has outputs. 2026-04-30 audit finding F2 fix."""
    all_refs = list(branch_ctx.get_add_output_refs())
    all_refs.extend(branch_ctx.get_add_data_output_refs())
    if not all_refs:
        return branch_ctx.emit(_make_load_const_string(""))
    if len(all_refs) == 1:
        return all_refs[0]
    accumulated = all_refs[0]
    for ref in all_refs[1:]:
        accumulated = branch_ctx.emit(_make_call("cat", [accumulated, ref]))
    return accumulated


def _reads_after_statement(
    stmts: list[Statement], index: int, reads_after_block: frozenset[str]
) -> frozenset[str]:
    """The identifiers still readable once statement ``index`` of this block has
    run: everything the following statements in this block read, plus whatever
    the enclosing blocks read after this block.

    Used by ``_lower_if_statement`` to tell a branch-merged local that is dead
    after the ``if`` (safe) from one that is still live (not representable
    alongside a branch output -- see ``_branch_output_rejection_reason``).
    """
    reads = set(reads_after_block)
    for stmt in stmts[index + 1:]:
        _collect_statement_reads(stmt, reads)
    return frozenset(reads)


def _collect_statement_reads(stmt: Statement, out: set[str]) -> None:
    """Collect every identifier a statement READS. The ``x`` in ``x = expr`` is
    a write, not a read, so a plain identifier assignment target is skipped;
    every other target form can still read locals.
    """
    if isinstance(stmt, VariableDeclStmt):
        _collect_expression_reads(stmt.init, out)
    elif isinstance(stmt, AssignmentStmt):
        if not isinstance(stmt.target, Identifier):
            _collect_expression_reads(stmt.target, out)
        _collect_expression_reads(stmt.value, out)
    elif isinstance(stmt, IfStmt):
        _collect_expression_reads(stmt.condition, out)
        for inner in stmt.then:
            _collect_statement_reads(inner, out)
        for inner in stmt.else_ or []:
            _collect_statement_reads(inner, out)
    elif isinstance(stmt, ForStmt):
        if stmt.init is not None:
            _collect_statement_reads(stmt.init, out)
        _collect_expression_reads(stmt.condition, out)
        if stmt.update is not None:
            _collect_statement_reads(stmt.update, out)
        for inner in stmt.body:
            _collect_statement_reads(inner, out)
    elif isinstance(stmt, ReturnStmt):
        _collect_expression_reads(stmt.value, out)
    elif isinstance(stmt, ExpressionStmt):
        _collect_expression_reads(stmt.expr, out)


def _statements_reassign(stmts: list[Statement] | None, name: str) -> bool:
    """N-360: whether any statement writes the bare identifier ``name`` -- an
    assignment to it, or a ``++`` / ``--`` of it -- anywhere, nested blocks
    included."""
    return any(_statement_reassigns(s, name) for s in stmts or [])


def _statement_reassigns(stmt: Statement | None, name: str) -> bool:
    if stmt is None:
        return False
    if isinstance(stmt, VariableDeclStmt):
        return _expression_reassigns(stmt.init, name)
    if isinstance(stmt, AssignmentStmt):
        return (
            (isinstance(stmt.target, Identifier) and stmt.target.name == name)
            or _expression_reassigns(stmt.target, name)
            or _expression_reassigns(stmt.value, name)
        )
    if isinstance(stmt, IfStmt):
        return (
            _expression_reassigns(stmt.condition, name)
            or _statements_reassign(stmt.then, name)
            or _statements_reassign(stmt.else_, name)
        )
    if isinstance(stmt, ForStmt):
        return (
            _statement_reassigns(stmt.init, name)
            or _expression_reassigns(stmt.condition, name)
            or _statement_reassigns(stmt.update, name)
            or _statements_reassign(stmt.body, name)
        )
    if isinstance(stmt, ReturnStmt):
        return _expression_reassigns(stmt.value, name)
    if isinstance(stmt, ExpressionStmt):
        return _expression_reassigns(stmt.expr, name)
    return False


def _read_before_increment_diagnostic(name: str) -> str:
    """F-0170: the one diagnostic every tier emits for a local read before a
    later ``++``/``--`` of it in the same expression."""
    return (
        f"Local variable '{name}' is read and then changed by ++/-- later in the same expression; "
        "the read would see the changed value, which is not source order. "
        "Copy it into a separate local in an earlier statement first"
    )


def _expression_reassigns(expr: Expression | None, name: str) -> bool:
    if expr is None:
        return False
    if isinstance(expr, BinaryExpr):
        return _expression_reassigns(expr.left, name) or _expression_reassigns(expr.right, name)
    if isinstance(expr, UnaryExpr):
        return _expression_reassigns(expr.operand, name)
    if isinstance(expr, CallExpr):
        return _expression_reassigns(expr.callee, name) or any(
            _expression_reassigns(a, name) for a in expr.args
        )
    if isinstance(expr, MemberExpr):
        return _expression_reassigns(expr.object, name)
    if isinstance(expr, TernaryExpr):
        return (
            _expression_reassigns(expr.condition, name)
            or _expression_reassigns(expr.consequent, name)
            or _expression_reassigns(expr.alternate, name)
        )
    if isinstance(expr, IndexAccessExpr):
        return _expression_reassigns(expr.object, name) or _expression_reassigns(expr.index, name)
    if isinstance(expr, (IncrementExpr, DecrementExpr)):
        return (
            isinstance(expr.operand, Identifier) and expr.operand.name == name
        ) or _expression_reassigns(expr.operand, name)
    if isinstance(expr, ArrayLiteralExpr):
        return any(_expression_reassigns(e, name) for e in expr.elements)
    return False


def _collect_expression_reads(expr: Expression | None, out: set[str]) -> None:
    """Collect every identifier an expression reads."""
    if expr is None:
        return
    if isinstance(expr, Identifier):
        out.add(expr.name)
    elif isinstance(expr, BinaryExpr):
        _collect_expression_reads(expr.left, out)
        _collect_expression_reads(expr.right, out)
    elif isinstance(expr, UnaryExpr):
        _collect_expression_reads(expr.operand, out)
    elif isinstance(expr, CallExpr):
        _collect_expression_reads(expr.callee, out)
        for a in expr.args:
            _collect_expression_reads(a, out)
    elif isinstance(expr, MemberExpr):
        _collect_expression_reads(expr.object, out)
    elif isinstance(expr, TernaryExpr):
        _collect_expression_reads(expr.condition, out)
        _collect_expression_reads(expr.consequent, out)
        _collect_expression_reads(expr.alternate, out)
    elif isinstance(expr, IndexAccessExpr):
        _collect_expression_reads(expr.object, out)
        _collect_expression_reads(expr.index, out)
    elif isinstance(expr, (IncrementExpr, DecrementExpr)):
        _collect_expression_reads(expr.operand, out)
    elif isinstance(expr, ArrayLiteralExpr):
        for e in expr.elements:
            _collect_expression_reads(e, out)
    # Literals and ``this.x`` property access read no locals.


def _branch_output_rejection_reason(
    then_ctx: "_LowerCtx",
    else_ctx: "_LowerCtx",
    then_output_bytes: str,
    else_output_bytes: str,
    merged_locals: list[str],
    reads_after: frozenset[str],
) -> str | None:
    """Why an ``if`` whose arms declare outputs cannot be represented -- or
    ``None`` when it can. The result is the reason clause the diagnostic embeds.

    An ``if`` expression carries exactly ONE value, and when an arm emits an
    output that value is already spoken for: it is the output bytes the
    continuation hash consumes (``_append_branch_output_concat``). Anything ELSE
    the arm leaves behind breaks one of two invariants nothing downstream
    enforces:

    INV-A
        the parent registers the if-expression's value as the branch's
        contribution to the continuation hash, so "the branch's output bytes"
        really means "whatever the arm's LAST binding is". A binding that lands
        after the output -- a rebound local, a property write -- silently
        replaces the serialized output with an unrelated value, and the residue
        drain then physically drops the real output because it is no longer on
        top.
    INV-B
        an arm that emits an output AND leaves any other slot the parent can
        still name -- a property write anywhere in the arm, or a rebound local
        that is still read after the ``if`` -- leaves 2+ results against the ONE
        stackMap name the stack lowerer registers, desyncing the parent stack by
        a slot from there on. The residue drain cannot save it: it filters BY
        NAME and those names are all pre-``if`` names.

    Neither is visible off-chain, so both shipped as permanently unspendable
    locking scripts. Refuse at compile time rather than emit one. See
    packages/runar-testing/src/__tests__/branch-output-terminal-value-vm.test.ts
    for the real-Script-VM proof of each shape.

    The clauses are checked in a fixed order so all seven tiers report the same
    reason for a source that trips more than one.
    """
    # 1. Two or more merged locals: normalising them would need a multi-result
    #    ``if`` node, and the arms' single value is already the output concat.
    if len(merged_locals) >= 2:
        return (
            f"merges {len(merged_locals)} local variables "
            f"({', '.join(merged_locals)})"
        )

    arms = (("then", then_ctx, then_output_bytes), ("else", else_ctx, else_output_bytes))

    # 2. INV-A: the arm's terminal binding must BE its output bytes.
    for label, branch_ctx, output_bytes in arms:
        if not branch_ctx.bindings or branch_ctx.bindings[-1].name != output_bytes:
            return f"continues past its output in the {label}-branch"

    # 3. INV-B: a property write leaves a slot the parent can still name,
    #    wherever in the arm it sits.
    written_props: list[str] = []
    for _, branch_ctx, _ in arms:
        _collect_updated_props(branch_ctx.bindings, branch_ctx, written_props)
    if written_props:
        return (
            f"assigns contract properties ({', '.join(written_props)}) "
            "inside the branch"
        )

    # 4. INV-B: a rebound local that survives the ``if`` is protected from being
    #    rolled away, so the arm ends one slot deeper than lowerIf accounts for.
    live_merged = [name for name in merged_locals if _source_local_name(name) in reads_after]
    if live_merged:
        return f"reassigns local variables read after it ({', '.join(live_merged)})"

    return None


def _collect_updated_props(bindings: list[ANFBinding], ctx: "_LowerCtx", out: list[str]) -> None:
    """Append every property name an ANF binding list assigns, including the
    ones nested inside an ``if`` arm or a ``loop`` body -- a nested write is just
    as much a named slot the enclosing arm leaves behind -- and the ones a private
    method called from it makes, itself or through the methods it calls. Stack
    lowering inlines that method into the arm, so its writes are slots of the arm
    too: left out of the declared results, the trim to them dropped the new value
    and the continuation committed to the old one.
    """
    for binding in bindings:
        value = binding.value
        if value.kind == "update_prop":
            if value.name not in out:
                out.append(value.name)
        elif value.kind == "if":
            _collect_updated_props(value.then or [], ctx, out)
            _collect_updated_props(value.else_ or [], ctx, out)
        elif value.kind == "loop":
            _collect_updated_props(value.body or [], ctx, out)
        elif value.kind == "method_call":
            out.extend(p for p in ctx.props_written_by(value.method) if p not in out)


# F-024 (R14): the one diagnostic every tier emits for a misplaced continuationAmount().
CONTINUATION_AMOUNT_UNAVAILABLE = (
    "continuationAmount() is only available in a public StatefulSmartContract method whose state "
    "continues through the default single-output continuation (it mutates state or emits a data "
    "output, and does not call addOutput/addRawOutput)"
)

def _make_assert(value_ref: str) -> ANFValue:
    raw = value_ref
    return ANFValue(
        kind="assert",
        raw_value=raw,
        value_ref=value_ref,
    )


def _make_auto_injected_state_check_assert(value_ref: str) -> ANFValue:
    """Build the auto-injected stateful-continuation hash-equality assert.

    Carries ``is_auto_injected_state_check=True`` so off-chain SDK
    interpreters can skip the equality check via a direct marker lookup
    instead of structural / taint heuristics that misfire on developer
    code with identical IR shape (covenant rules, e.g.
    ``examples/rust/covenant-vault``).
    """
    raw = value_ref
    return ANFValue(
        kind="assert",
        raw_value=raw,
        value_ref=value_ref,
        is_auto_injected_state_check=True,
    )


def _make_update_prop(name: str, value_ref: str) -> ANFValue:
    raw = value_ref
    return ANFValue(
        kind="update_prop",
        name=name,
        raw_value=raw,
        value_ref=value_ref,
    )


# ---------------------------------------------------------------------------
# State mutation analysis
# ---------------------------------------------------------------------------

def _method_mutates_state(method, contract: ContractNode) -> bool:
    """Determine whether a method mutates any mutable (non-readonly) property.

    Conservative: if ANY code path can mutate state, returns True.
    """
    mutable_props: set[str] = {
        p.name for p in contract.properties if not p.readonly
    }
    if not mutable_props:
        return False
    return _body_mutates_state(method.body, mutable_props)


def _body_mutates_state(stmts: list[Statement], mutable_props: set[str]) -> bool:
    return any(_stmt_mutates_state(stmt, mutable_props) for stmt in stmts)


def _stmt_mutates_state(stmt: Statement, mutable_props: set[str]) -> bool:
    if isinstance(stmt, AssignmentStmt):
        if isinstance(stmt.target, PropertyAccessExpr):
            return stmt.target.property in mutable_props
        return False

    if isinstance(stmt, ExpressionStmt):
        return _expr_mutates_state(stmt.expr, mutable_props)

    if isinstance(stmt, IfStmt):
        if _body_mutates_state(stmt.then, mutable_props):
            return True
        if stmt.else_ and _body_mutates_state(stmt.else_, mutable_props):
            return True
        return False

    if isinstance(stmt, ForStmt):
        if stmt.update is not None and _stmt_mutates_state(stmt.update, mutable_props):
            return True
        return _body_mutates_state(stmt.body, mutable_props)

    return False


def _expr_mutates_state(expr: Expression | None, mutable_props: set[str]) -> bool:
    if expr is None:
        return False
    if isinstance(expr, IncrementExpr):
        if isinstance(expr.operand, PropertyAccessExpr):
            return expr.operand.property in mutable_props
    if isinstance(expr, DecrementExpr):
        if isinstance(expr.operand, PropertyAccessExpr):
            return expr.operand.property in mutable_props
    return False


# ---------------------------------------------------------------------------
# addOutput detection for determining change output necessity
# ---------------------------------------------------------------------------

def _method_has_add_output(method) -> bool:
    """Check if a method body contains any this.addOutput() calls."""
    return _body_has_add_output(method.body)


def _body_has_add_output(stmts: list[Statement]) -> bool:
    return any(_stmt_has_add_output(stmt) for stmt in stmts)


def _stmt_has_add_output(stmt: Statement) -> bool:
    if isinstance(stmt, ExpressionStmt):
        return _expr_has_add_output(stmt.expr)
    if isinstance(stmt, IfStmt):
        if _body_has_add_output(stmt.then):
            return True
        if stmt.else_ and _body_has_add_output(stmt.else_):
            return True
        return False
    if isinstance(stmt, ForStmt):
        return _body_has_add_output(stmt.body)
    return False


def _expr_has_add_output(expr: Expression | None) -> bool:
    if expr is None:
        return False
    if isinstance(expr, CallExpr):
        callee = expr.callee
        if isinstance(callee, PropertyAccessExpr) and callee.property in ("addOutput", "addRawOutput"):
            return True
        if isinstance(callee, MemberExpr):
            if isinstance(callee.object, Identifier) and callee.object.name == "this" and callee.property in ("addOutput", "addRawOutput"):
                return True
    return False


# ---------------------------------------------------------------------------
# addDataOutput detection (distinct from state outputs)
# ---------------------------------------------------------------------------

def _method_has_add_data_output(method) -> bool:
    """Check if a method body contains any this.addDataOutput() calls."""
    return _body_has_add_data_output(method.body)


def _body_has_add_data_output(stmts: list[Statement]) -> bool:
    return any(_stmt_has_add_data_output(stmt) for stmt in stmts)


def _stmt_has_add_data_output(stmt: Statement) -> bool:
    if isinstance(stmt, ExpressionStmt):
        return _expr_has_add_data_output(stmt.expr)
    if isinstance(stmt, IfStmt):
        if _body_has_add_data_output(stmt.then):
            return True
        if stmt.else_ and _body_has_add_data_output(stmt.else_):
            return True
        return False
    if isinstance(stmt, ForStmt):
        return _body_has_add_data_output(stmt.body)
    return False


def _expr_has_add_data_output(expr: Expression | None) -> bool:
    if expr is None:
        return False
    if isinstance(expr, CallExpr):
        callee = expr.callee
        if isinstance(callee, PropertyAccessExpr) and callee.property == "addDataOutput":
            return True
        if isinstance(callee, MemberExpr):
            if (
                isinstance(callee.object, Identifier)
                and callee.object.name == "this"
                and callee.property == "addDataOutput"
            ):
                return True
    return False


# ---------------------------------------------------------------------------
# Loop count extraction
# ---------------------------------------------------------------------------

def _extract_loop_shape(stmt: ForStmt) -> tuple[int, int, int]:
    """Resolve a for-statement's compile-time loop shape (issue #121).

    Supports counting-up and counting-down loops::

        for (let i = 0n; i < 10n; i++)     -> start 0,  step +1, count 10
        for (let i = 1n; i <= 3n; i++)     -> start 1,  step +1, count 3
        for (let i = 3n; i > 0n; i--)      -> start 3,  step -1, count 3
        for (let i = 3n; i >= 1n; i--)     -> start 3,  step -1, count 3

    The loop is unrolled ``count`` times; on iteration ``i`` the iterator holds
    ``start + i * step``. Start and bound must be compile-time integer literals.

    Returns ``(start, step, count)``.
    """
    start = _extract_bigint_value(stmt.init.init if stmt.init else None)
    if start is None:
        raise ValueError(
            f"{_at(stmt.source_location)}"
            "Cannot determine loop start at compile time. For-loop iterators "
            "must start at an integer literal."
        )

    if not isinstance(stmt.condition, BinaryExpr):
        raise ValueError(
            f"{_at(stmt.source_location)}"
            "Cannot determine loop bound at compile time. For-loop bounds must "
            "be integer literals."
        )
    # W4 backstop. The user-facing refusal lives in the validator, which is
    # where a located diagnostic belongs -- but ANF lowering is reachable
    # without it, and then the count comes from ``bound - start`` while the
    # condition tests something else entirely: ``i + 1n < 2n`` runs once in the
    # source language and twice here.
    _iter_name = stmt.init.name if stmt.init is not None else ""
    if not (
        isinstance(stmt.condition.left, Identifier)
        and stmt.condition.left.name == _iter_name
    ):
        raise ValueError(
            f"{_at(stmt.source_location)}"
            f"For loop condition must compare the loop variable '{_iter_name}' to a "
            "compile-time constant; the left-hand side is not the iterator, so the "
            "unrolled trip count would not be the one the source asks for."
        )

    op = stmt.condition.op
    bound = _extract_bigint_value(stmt.condition.right)
    if bound is None:
        raise ValueError(
            f"{_at(stmt.source_location)}"
            "Cannot determine loop bound at compile time. For-loop bounds must "
            "be integer literals."
        )

    step = _extract_loop_step(stmt)

    # Count = number of iterations before the condition first turns false.
    if step == 1:
        if op == "<":
            count = bound - start
        elif op == "<=":
            count = bound - start + 1
        else:
            raise ValueError(
                f"{_at(stmt.source_location)}"
                f"For loop counting up (i++) must use '<' or '<=' (got '{op}')."
            )
    else:
        if op == ">":
            count = start - bound
        elif op == ">=":
            count = start - bound + 1
        else:
            raise ValueError(
                f"{_at(stmt.source_location)}"
                f"For loop counting down (i--) must use '>' or '>=' (got '{op}')."
            )

    # Bound the arbitrary-precision count BEFORE handing it to the unroller.
    # Python integers do not truncate, so `max(0, count)` faithfully preserves a
    # bound of 10**20 and the unroller then tries to honour it — a hang, not a
    # diagnostic. MAX_LOOP_COUNT already bounded loop counts arriving on the
    # `--ir` path; a loop written in source deserves the same ceiling.
    # CL-BUG-088.
    if count > MAX_LOOP_COUNT:
        raise ValueError(
            f"{_at(stmt.source_location)}"
            f"For loop unrolls to {count} iterations, exceeding the maximum "
            f"loop count of {MAX_LOOP_COUNT}."
        )

    return start, step, max(0, count)


def _extract_loop_step(stmt: ForStmt) -> int:
    """Determine the iterator step direction (+1 / -1) from the for-statement's
    update clause, falling back to the condition direction. Only unit steps are
    supported; a non-unit update (e.g. ``i += 2``) is out of the loop model.
    """
    update = stmt.update
    if isinstance(update, ExpressionStmt):
        e = update.expr
        if isinstance(e, IncrementExpr):
            return 1
        if isinstance(e, DecrementExpr):
            return -1
    # ``i += 1`` / ``i -= 1`` reach the AST as ``i = i + 1`` / ``i = i - 1``
    # (zig, java and go surfaces). Read the direction off the operator rather
    # than guessing it from the comparison: ``while (i < 3) : (i -= 1)`` never
    # terminates in the source, and taking the sign from ``<`` compiled it as
    # an upward three-lap loop. With the operator's sign the count computation
    # refuses the mismatch, as it does for ``i--`` under ``<`` and as the Rust
    # (R-029) and Zig tiers already did (F-0053).
    if isinstance(update, AssignmentStmt) and isinstance(update.value, BinaryExpr):
        if update.value.op == "+":
            return 1
        if update.value.op == "-":
            return -1
    # Fall back to the comparison direction for the effect-free no-op sentinel
    # a while-shaped frontend synthesizes when the source carries no continue
    # expression: ``<``/``<=`` counts up, ``>``/``>=`` counts down.
    if isinstance(stmt.condition, BinaryExpr):
        if stmt.condition.op in (">", ">="):
            return -1
    return 1


def _extract_bigint_value(expr: Expression | None) -> int | None:
    if expr is None:
        return None
    if isinstance(expr, BigIntLiteral):
        return expr.value
    if isinstance(expr, UnaryExpr) and expr.op == "-":
        inner = _extract_bigint_value(expr.operand)
        if inner is not None:
            return -inner
    return None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _branch_ends_with_return(stmts: list[Statement]) -> bool:
    """Check whether a statement list always terminates with a return_statement."""
    if not stmts:
        return False
    last = stmts[-1]
    if isinstance(last, ReturnStmt):
        return True
    # Also handle if-else where both branches return
    if isinstance(last, IfStmt) and last.else_:
        return _branch_ends_with_return(last.then) and _branch_ends_with_return(last.else_)
    return False


def _type_node_to_string(node: TypeNode | None) -> str:
    """Convert a type node to its string representation."""
    if node is None:
        return "<unknown>"
    if isinstance(node, PrimitiveType):
        return node.name
    if isinstance(node, FixedArrayType):
        return _type_node_to_string(node.element) + "[]"
    if isinstance(node, CustomType):
        return node.name
    return "<unknown>"


# ---------------------------------------------------------------------------
# Post-ANF pass: lift update_prop from if-else branches
# ---------------------------------------------------------------------------
#
# Mirrors the TypeScript reference compiler's ``liftBranchUpdateProps`` (see
# packages/runar-compiler/src/passes/04-anf-lower.ts) and the Go port
# (compilers/go/frontend/anf_lower.go).
#
# Transforms if-else chains where each branch ends with ``update_prop`` into
# flat conditional assignments. This prevents phantom stack entries in stack
# lowering for patterns like position dispatch where each branch updates a
# different property.
#
# Before:
#   if (pos === 0) { this.c0 = turn; }
#   else if (pos === 1) { this.c1 = turn; }
#   else { this.c4 = turn; }
#
# After:
#   this.c0 = (pos === 0) ? turn : this.c0;
#   this.c1 = (!cond0 && pos === 1) ? turn : this.c1;
#   this.c4 = (!cond0 && !cond1) ? turn : this.c4;


@dataclass
class _UpdateBranch:
    """A single branch of a flattened if-else update-prop chain."""

    cond_setup_bindings: list[ANFBinding]
    cond_ref: str | None  # None for the final else
    prop_name: str
    value_bindings: list[ANFBinding]
    value_ref: str
    # N-350: location of the branch's original update_prop statement.
    update_loc: SourceLocation | None = None


def _max_temp_index(bindings: list[ANFBinding]) -> int:
    """Find the maximum temp index (e.g. t47 -> 47) in a binding tree."""
    max_idx = -1
    for b in bindings:
        if b.name.startswith("t") and len(b.name) > 1 and b.name[1:].isdigit():
            n = int(b.name[1:])
            if n > max_idx:
                max_idx = n
        if b.value.kind == "if":
            if b.value.then is not None:
                t = _max_temp_index(b.value.then)
                if t > max_idx:
                    max_idx = t
            if b.value.else_ is not None:
                e = _max_temp_index(b.value.else_)
                if e > max_idx:
                    max_idx = e
        elif b.value.kind == "loop":
            if b.value.body is not None:
                l = _max_temp_index(b.value.body)
                if l > max_idx:
                    max_idx = l
    return max_idx


def _is_side_effect_free(v: ANFValue) -> bool:
    return v.kind in ("load_prop", "load_param", "load_const", "bin_op", "unary_op")


def _is_temp_name(name: str) -> bool:
    """Whether *name* is a compiler temp, ``t<digits>`` — the family
    reserved-names refuses as a source identifier."""
    digits = name[1:]
    return (
        name[:1] == "t"
        and digits != ""
        and all("0" <= ch <= "9" for ch in digits)
    )


def _all_bindings_side_effect_free(bindings: list[ANFBinding]) -> bool:
    """Whether an arm prefix (or an else-if's condition setup) can be hoisted
    out of its arm by ``_lift_branch_update_props``: every binding is a pure
    computation AND is bound to a compiler temp.

    The temp-name half is F-0027. The lift copies these bindings under FRESH
    temp names, so a binding named after a local or a parameter slot — a
    reassignment such as ``k = p + 5n`` inside the arm — stopped rebinding that
    name, and the excluded ``if`` declared no results either: code after the
    chain read the pre-branch value on every path (a guard bypass, or an
    unspendable method). Such a chain is not lifted; its ``if`` declares
    results like any other.
    """
    return all(
        _is_temp_name(b.name) and _is_side_effect_free(b.value) for b in bindings
    )


def _extract_branch_update(
    bindings: list[ANFBinding],
) -> tuple[str, list[ANFBinding], str, SourceLocation | None] | None:
    """If *bindings* ends with ``update_prop``, return
    (prop_name, value_bindings, value_ref, update_loc)."""
    if not bindings:
        return None
    last = bindings[-1]
    if last.value.kind != "update_prop":
        return None
    value_bindings = bindings[:-1]
    if not _all_bindings_side_effect_free(value_bindings):
        return None
    return last.value.name or "", value_bindings, last.value.value_ref or "", last.source_loc


def _is_assert_false_else(bindings: list[ANFBinding]) -> bool:
    """Check if an else branch is just ``assert(false)`` -- unreachable dead code."""
    if not bindings:
        return False
    last = bindings[-1]
    if last.value.kind != "assert":
        return False
    assert_ref = last.value.value_ref
    for b in bindings:
        if (
            b.name == assert_ref
            and b.value.kind == "load_const"
            and b.value.const_bool is False
        ):
            return True
    return False


def _strip_declared_results(
    bindings: list[ANFBinding], results: list[str] | None
) -> list[ANFBinding]:
    """An arm with its declared-results block removed.

    ``_append_branch_results`` adds exactly ``2 * len(results)`` trailing
    bindings to each arm of an ``if`` that declares results. They are a
    materialisation mechanism, not program logic, and they hide the arm's real
    shape from this pass. A dispatch chain's deepest ``if`` is nested by
    definition, so it declares results; without this the enclosing chain stops
    being recognised and TicTacToe's position dispatch loses the C20 lift (an
    unspendable ``move`` script).
    """
    n = len(results) if results else 0
    if n == 0:
        return bindings
    return bindings[: max(0, len(bindings) - 2 * n)]


# Binary operators that cannot fail when both operands are minimally encoded
# numbers (or, for ``===`` / ``!==`` with result_type "bytes", any byte
# strings: OP_EQUAL never fails), and whose result is again minimal: OP_ADD /
# OP_SUB / OP_MUL (the number size limit is out of reach of any practical
# spend), the comparisons, OP_BOOLAND / OP_BOOLOR. ``+`` on bytes is OP_CAT and
# is not admitted.
_LIFT_SAFE_BIN_OPS = frozenset({"+", "-", "*", "===", "!==", "<", ">", "<=", ">=", "&&", "||"})

# OP_NOT and OP_NEGATE: cannot fail on a minimal number, and return one.
_LIFT_SAFE_UNARY_OPS = frozenset({"!", "-"})


# A name no identifier can take: in ``written``, it marks EVERY parameter as
# rebound, so _cond_setup_cannot_abort trusts no ``load_param``.
_LIFT_ALL_PARAMS = "*params"


def _lift_seed_written(untrusted: bool, mutable: list[str]) -> set[str]:
    """The ``written`` set a method's prefix starts from.

    A public method's parameters are the spender's own pushes and its
    properties come from the deserialized state, so nothing is seeded. A
    method that is not public (a private helper that stays a method_call, or
    the constructor) receives its parameters and the mutable property values
    from its caller, which may pass a non-minimal number
    (``this.pick(sel, ~d)``, or ``this.b = ~d`` before the call): every
    parameter and every mutable property counts as rebound. Readonly
    properties and literals stay trusted.
    """
    return {_LIFT_ALL_PARAMS, *mutable} if untrusted else set()


def _lift_mutable_props(contract: ContractNode) -> list[str]:
    """The contract's mutable (non-readonly) property names, for _lift_written_names."""
    return [p.name for p in contract.properties if not p.readonly]


def _lift_written_names(bindings: list[ANFBinding], mutable: list[str], into: set[str]) -> set[str]:
    """Add the names a method prefix may have rebound to *into*.

    Every binding that is not a compiler temp (locals, reassigned parameters,
    merge temps) and every property an ``update_prop`` writes, at any depth. A
    ``load_param`` or ``load_prop`` of such a name reads whatever was stored
    there, which need not be a minimal number (``d = ~d``, ``this.b = ~d``).
    A ``method_call`` (a private helper that stays a call) can write any
    mutable property, so it counts as writing all of *mutable*.
    """
    for b in bindings:
        if not _is_temp_name(b.name):
            into.add(b.name)
        v = b.value
        if v.kind == "update_prop":
            into.add(v.name or "")
        elif v.kind == "method_call":
            into.update(mutable)
        elif v.kind == "if":
            _lift_written_names(v.then or [], mutable, into)
            _lift_written_names(v.else_ or [], mutable, into)
        elif v.kind == "loop":
            _lift_written_names(v.body or [], mutable, into)
    return into


def _cond_setup_cannot_abort(bindings: list[ANFBinding], written: set[str]) -> bool:
    """Whether an else-if's condition setup provably cannot abort (F-0169).

    The lift hoists that setup in front of the whole chain, so it runs on
    paths where an earlier condition held and the source never evaluates it:
    ``if (d == 0) {...} else if (100 / d > 5) {...}`` divided by zero for
    d = 0, and ``const x = ~d; ... else if (x > 5)`` fed a non-minimal number
    to OP_GREATERTHAN. Fail-closed: every binding must be a literal, a read of
    a parameter or property that *written* shows was not rebound before the
    chain, or a _LIFT_SAFE operator over operands bound earlier in this same
    setup. Anything else (``/``, ``%``, shifts, bitwise ops, ``~``, a ``@ref``
    alias, a local, an outer temp, a call) keeps the chain un-lifted: it lowers
    as a nested ``if`` with declared results, which keeps the condition inside
    its arm.
    """
    own: set[str] = set()
    for b in bindings:
        v = b.value
        if v.kind == "load_const":
            raw = v.const_string if v.const_string is not None else v.raw_value
            ok = not (isinstance(raw, str) and raw.startswith("@ref:"))
        elif v.kind == "load_param":
            ok = (v.name or "") not in written and _LIFT_ALL_PARAMS not in written
        elif v.kind == "load_prop":
            ok = (v.name or "") not in written
        elif v.kind == "bin_op":
            ok = (
                v.op in _LIFT_SAFE_BIN_OPS
                and not (v.op == "+" and v.result_type == "bytes")
                and v.left in own
                and v.right in own
            )
        elif v.kind == "unary_op":
            ok = v.op in _LIFT_SAFE_UNARY_OPS and v.operand in own
        else:
            ok = False
        if not ok:
            return False
        own.add(b.name)
    return True


def _collect_update_branches(
    if_cond: str,
    then_bindings: list[ANFBinding],
    else_bindings: list[ANFBinding],
    written: set[str],
) -> list[_UpdateBranch] | None:
    """Recursively collect branches from a nested if-else chain where every
    branch ends with exactly one ``update_prop``."""
    then_update = _extract_branch_update(then_bindings)
    if then_update is None:
        return None
    prop_name, val_bindings, val_ref, update_loc = then_update

    branches: list[_UpdateBranch] = [
        _UpdateBranch(
            cond_setup_bindings=[],
            cond_ref=if_cond,
            prop_name=prop_name,
            value_bindings=val_bindings,
            value_ref=val_ref,
            update_loc=update_loc,
        )
    ]

    if not else_bindings:
        return None

    # Check if else is another if (else-if chain)
    last_else = else_bindings[-1]
    if last_else.value.kind == "if":
        cond_setup = else_bindings[:-1]
        if not _all_bindings_side_effect_free(cond_setup) or not _cond_setup_cannot_abort(cond_setup, written):
            return None

        inner_branches = _collect_update_branches(
            last_else.value.cond or "",
            _strip_declared_results(last_else.value.then or [], last_else.value.results),
            _strip_declared_results(last_else.value.else_ or [], last_else.value.results),
            written,
        )
        if inner_branches is None:
            return None

        # Prepend condition setup to first inner branch
        inner_branches[0].cond_setup_bindings = (
            list(cond_setup) + inner_branches[0].cond_setup_bindings
        )
        branches.extend(inner_branches)
        return branches

    # Otherwise, else branch should end with update_prop (final else)
    else_update = _extract_branch_update(else_bindings)
    if else_update is not None:
        e_prop_name, e_val_bindings, e_val_ref, e_update_loc = else_update
        branches.append(
            _UpdateBranch(
                cond_setup_bindings=[],
                cond_ref=None,
                prop_name=e_prop_name,
                value_bindings=e_val_bindings,
                value_ref=e_val_ref,
                update_loc=e_update_loc,
            )
        )
        return branches

    # Handle unreachable else: assert(false) as the final else is dead code.
    # Each preceding branch's condition fully guards its update; the else
    # path never executes.
    if _is_assert_false_else(else_bindings):
        return branches

    return None


def _remap_value_refs(value: ANFValue, name_map: dict[str, str]) -> ANFValue:
    """Return a copy of *value* with temp references remapped via *name_map*."""
    def r(s: str | None) -> str | None:
        if s is None:
            return None
        return name_map.get(s, s)

    new_v = ANFValue(kind=value.kind)
    new_v.name = value.name
    new_v.raw_value = value.raw_value
    new_v.const_string = value.const_string
    new_v.const_big_int = value.const_big_int
    new_v.const_bool = value.const_bool
    new_v.const_int = value.const_int
    new_v.op = value.op
    new_v.left = r(value.left)
    new_v.right = r(value.right)
    new_v.result_type = value.result_type
    new_v.operand = r(value.operand)
    new_v.func = value.func
    new_v.args = [r(a) or "" for a in value.args] if value.args is not None else None
    new_v.object = r(value.object)
    new_v.method = value.method
    new_v.cond = r(value.cond)
    new_v.then = value.then
    new_v.else_ = value.else_
    new_v.count = value.count
    new_v.iter_var = value.iter_var
    new_v.start = value.start
    new_v.step = value.step
    new_v.body = value.body
    new_v.value_ref = r(value.value_ref)
    new_v.preimage = r(value.preimage)
    new_v.satoshis = r(value.satoshis)
    new_v.state_values = (
        [r(s) or "" for s in value.state_values] if value.state_values is not None else None
    )
    new_v.script_bytes = r(value.script_bytes)
    new_v.elements = (
        [r(e) or "" for e in value.elements] if value.elements is not None else None
    )

    # Special-case load_const "@ref:..." strings: also remap and refresh raw_value
    if value.kind == "load_const" and value.const_string is not None:
        s = value.const_string
        if s.startswith("@ref:"):
            target = s[5:]
            mapped = name_map.get(target)
            if mapped is not None:
                new_ref = "@ref:" + mapped
                new_v.const_string = new_ref
                new_v.raw_value = new_ref

    # Refresh raw_value for kinds that store the value reference there
    if value.kind in ("assert", "update_prop") and new_v.value_ref is not None:
        new_v.raw_value = new_v.value_ref

    return new_v


def _drop_terminal_if_results(bindings: list[ANFBinding]) -> None:
    """N-261: mirrors the TS reference's ``dropTerminalIfResults``.

    A TERMINAL ``if`` (the last binding of a public method body, or
    recursively of an arm of a terminal ``if`` -- the rule stack lowering uses
    for ``terminal_assert``) carries no results. Its arms' final asserts are
    the script's verdict, so nothing reads a merged local afterwards, but the
    ``_append_branch_results`` block sat AFTER the assert and every tier
    refused the legal
    ``let k = 0n; if (c) { k = 1n; assert(a); } else { k = 2n; assert(b); }``.
    Strips exactly that block (N ``__merge$i`` copies then N rebinds of LOCAL
    results) and the results list; any other shape is left alone. In place.
    """
    if not bindings:
        return
    node = bindings[-1].value
    if node.kind != "if":
        return
    then_arm = node.then if node.then is not None else []
    else_arm = node.else_ if node.else_ is not None else []
    results = node.results or []
    n = len(results)
    if n > 0:
        def const_ref(v: ANFValue, want: str) -> bool:
            return v.kind == "load_const" and isinstance(v.raw_value, str) and v.raw_value == want

        def is_block(arm: list[ANFBinding]) -> bool:
            if len(arm) < 2 * n:
                return False
            block = arm[len(arm) - 2 * n:]
            for i, name in enumerate(results):
                temp = f"{MERGED_LOCAL_TEMP_PREFIX}{i}"
                if (block[i].name != temp or not const_ref(block[i].value, f"@ref:{name}")
                        or block[n + i].name != name
                        or not const_ref(block[n + i].value, f"@ref:{temp}")):
                    return False
            return True

        if is_block(then_arm) and is_block(else_arm):
            del then_arm[len(then_arm) - 2 * n:]
            del else_arm[len(else_arm) - 2 * n:]
            node.results = None
    _drop_terminal_if_results(then_arm)
    _drop_terminal_if_results(else_arm)


def _lift_branch_update_props(
    bindings: list[ANFBinding], mutable: list[str], untrusted: bool
) -> list[ANFBinding]:
    """Transform if-bindings whose branches all end with ``update_prop`` into
    flat conditional assignments."""
    next_idx = _max_temp_index(bindings) + 1

    def fresh() -> str:
        nonlocal next_idx
        name = f"t{next_idx}"
        next_idx += 1
        return name

    result: list[ANFBinding] = []
    # F-0169: names rebound by the bindings before the current one.
    written: set[str] = _lift_seed_written(untrusted, mutable)

    for binding in bindings:
        if binding.value.kind != "if":
            # Recurse into nested if-bindings (loops etc. are not transformed)
            _lift_written_names([binding], mutable, written)
            result.append(binding)
            continue

        if_val = binding.value
        # N-350: the rewrite replaces this located `if`; keep its location on
        # the shared condition temporaries, and each branch's own update
        # statement location on that branch's synthesized bindings (Java F-188).
        if_loc = binding.source_loc
        branches = _collect_update_branches(
            if_val.cond or "",
            _strip_declared_results(if_val.then or [], if_val.results),
            _strip_declared_results(if_val.else_ or [], if_val.results),
            written,
        )
        # Only now: the chain's own names are not part of its prefix.
        _lift_written_names([binding], mutable, written)

        if branches is None or len(branches) < 2:
            result.append(binding)
            continue

        # --- Transform: flatten into conditional assignments ---

        # 1. Hoist condition setup bindings with fresh names
        name_map: dict[str, str] = {}
        cond_refs: list[str | None] = []

        for branch in branches:
            for csb in branch.cond_setup_bindings:
                new_name = fresh()
                name_map[csb.name] = new_name
                result.append(ANFBinding(
                    name=new_name,
                    value=_remap_value_refs(csb.value, name_map),
                    source_loc=csb.source_loc or if_loc,
                ))
            if branch.cond_ref is not None:
                cond_refs.append(name_map.get(branch.cond_ref, branch.cond_ref))
            else:
                cond_refs.append(None)

        # 2. Compute effective condition for each branch
        #    Branch 0: cond0
        #    Branch k>0: !cond0 && !cond1 && ... && !cond(k-1) && cond_k
        #    Final else: !cond0 && !cond1 && ... && !cond(N-2)
        effective_conds: list[str] = []
        negated_conds: list[str] = []

        for i in range(len(branches)):
            if i == 0:
                assert cond_refs[0] is not None
                effective_conds.append(cond_refs[0])
                continue

            # Negate any prior conditions not yet negated
            for j in range(len(negated_conds), i):
                if cond_refs[j] is None:
                    continue
                neg_name = fresh()
                result.append(ANFBinding(
                    name=neg_name,
                    value=ANFValue(
                        kind="unary_op",
                        op="!",
                        operand=cond_refs[j],
                    ),
                    source_loc=if_loc,
                ))
                negated_conds.append(neg_name)

            # AND all negated conditions together
            and_ref = negated_conds[0]
            limit = min(i, len(negated_conds))
            for j in range(1, limit):
                and_name = fresh()
                result.append(ANFBinding(
                    name=and_name,
                    value=ANFValue(
                        kind="bin_op",
                        op="&&",
                        left=and_ref,
                        right=negated_conds[j],
                    ),
                    source_loc=if_loc,
                ))
                and_ref = and_name

            if cond_refs[i] is not None:
                # Middle branch: AND with own condition
                final_name = fresh()
                result.append(ANFBinding(
                    name=final_name,
                    value=ANFValue(
                        kind="bin_op",
                        op="&&",
                        left=and_ref,
                        right=cond_refs[i],
                    ),
                    source_loc=if_loc,
                ))
                effective_conds.append(final_name)
            else:
                # Final else: just the AND of negations
                effective_conds.append(and_ref)

        # 2b. C20 — preserve a dropped terminal `assert(false)` else.
        #
        # `_collect_update_branches` transforms a dispatch chain whose branches
        # each end in a single `update_prop` into this flat conditional-assignment
        # form. When the chain's terminal else is `assert(false)` it returns the
        # branches WITHOUT a catch-all final branch (every branch keeps a non-null
        # cond_ref), dropping the abort. But that assert(false) is the ONLY thing
        # rejecting a selector value that matches no branch: without it, an
        # unmatched selector leaves every property at its old value — a spendable
        # NO-OP state continuation instead of a failed script (a funds-safety bug).
        #
        # A real final else (`else { prop = ... }`) instead yields a catch-all
        # branch with cond_ref is None, and needs no guard because every selector
        # value maps to some branch. So the presence of a None-cond_ref terminal
        # branch exactly distinguishes the two cases.
        #
        # Re-introduce the abort as `assert(cond0 || cond1 || ... || cond_{N-1})`:
        # if no branch condition held, the OR is false and the script aborts —
        # byte-identical to the original `assert(false)` semantics for the
        # unmatched position, and a no-op (`assert(true)`) whenever a branch runs.
        has_catch_all_else = branches[-1].cond_ref is None
        if not has_catch_all_else:
            # Every branch here has a non-null cond_ref (only a catch-all final
            # else is None, and there is none), so the OR fully covers the
            # selector space.
            or_ref = cond_refs[0]
            for i in range(1, len(cond_refs)):
                or_name = fresh()
                result.append(ANFBinding(
                    name=or_name,
                    value=ANFValue(
                        kind="bin_op",
                        op="||",
                        left=or_ref,
                        right=cond_refs[i],
                    ),
                    source_loc=if_loc,
                ))
                or_ref = or_name
            result.append(ANFBinding(
                name=fresh(),
                value=_make_assert(or_ref),
                source_loc=if_loc,
            ))

        # 3. For each branch, emit: load_old, conditional if-expression, update_prop
        for i, branch in enumerate(branches):
            branch_loc = branch.update_loc or if_loc

            # Load old property value
            old_prop_ref = fresh()
            result.append(ANFBinding(
                name=old_prop_ref,
                value=ANFValue(kind="load_prop", name=branch.prop_name),
                source_loc=branch_loc,
            ))

            # Remap value bindings for the then-branch
            branch_map = dict(name_map)
            then_bindings: list[ANFBinding] = []
            for vb in branch.value_bindings:
                new_name = fresh()
                branch_map[vb.name] = new_name
                then_bindings.append(ANFBinding(
                    name=new_name,
                    value=_remap_value_refs(vb.value, branch_map),
                    source_loc=vb.source_loc or branch_loc,
                ))

            # An arm's VALUE is its LAST binding. value_bindings is everything
            # before the original update_prop, which ends on the assigned value
            # only when that value was computed INSIDE the arm. When the arm
            # assigns something bound outside it — a local, or anything hoisted
            # before the chain — value_bindings does not contain it and is
            # usually empty, so the arm was emitted EMPTY and stack lowering
            # padded it with a zero push: `if (p == 0n) { this.c0 = someLocal }`
            # compiled to `this.c0 = 0`, silently corrupting state on the
            # MATCHED branch. (TicTacToe's `this.cN = this.turn` escapes only
            # because its load_prop lands inside the arm.)
            #
            # Materialise the value explicitly whenever the arm does not
            # already end on it. When it does — every shape that compiled
            # correctly before — this is a no-op and no bytes move.
            mapped_value_ref = branch_map.get(branch.value_ref, branch.value_ref)
            if not then_bindings or then_bindings[-1].name != mapped_value_ref:
                value_name = fresh()
                value_ref_str = "@ref:" + mapped_value_ref
                then_bindings.append(ANFBinding(
                    name=value_name,
                    value=ANFValue(
                        kind="load_const",
                        raw_value=value_ref_str,
                        const_string=value_ref_str,
                    ),
                    source_loc=branch_loc,
                ))

            # Else branch: keep old property value
            keep_name = fresh()
            ref_str = "@ref:" + old_prop_ref
            else_bindings: list[ANFBinding] = [
                ANFBinding(
                    name=keep_name,
                    value=ANFValue(
                        kind="load_const",
                        raw_value=ref_str,
                        const_string=ref_str,
                    ),
                    source_loc=branch_loc,
                ),
            ]

            # Emit conditional if-expression
            cond_if_ref = fresh()
            result.append(ANFBinding(
                name=cond_if_ref,
                value=ANFValue(
                    kind="if",
                    cond=effective_conds[i],
                    then=then_bindings,
                    else_=else_bindings,
                ),
                source_loc=branch_loc,
            ))

            # Emit update_prop pointing at the if-expression
            update_name = fresh()
            result.append(ANFBinding(
                name=update_name,
                value=ANFValue(
                    kind="update_prop",
                    name=branch.prop_name,
                    raw_value=cond_if_ref,
                    value_ref=cond_if_ref,
                ),
                source_loc=branch_loc,
            ))

    return result
