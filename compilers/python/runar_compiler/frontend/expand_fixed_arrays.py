"""Pass 3b: Expand fixed-size array properties into scalar sibling fields.

Runs after typecheck and before ANF lowering. Takes a :class:`ContractNode`
whose properties may contain :class:`FixedArrayType` declarations like
``board: FixedArray[bigint, 9]`` and rewrites the AST so that every downstream
pass sees an equivalent contract with 9 scalar siblings ``board__0 .. board__8``
and all ``self.board[i]`` reads/writes replaced by direct member access (literal
index) or if/else dispatch (runtime index).

Scope & rules:

* Only properties on the contract may have :class:`FixedArrayType`. Array
  types are not allowed as method parameters or local variables; the
  validator rejects those, and this pass does not attempt to rewrite
  anything but top-level property declarations.
* Nested arrays (``FixedArray[FixedArray[bigint, 3], 3]``) expand
  recursively. Names use double underscore to avoid colliding with
  user-written ``board_0`` identifiers: ``board__0``, ``board__0__0`` etc.
* Literal index access (``self.board[3]`` where 3 is a :class:`BigIntLiteral`,
  possibly wrapped in unary ``-``) is rewritten to a direct ``self.board__3``
  property access. Out-of-range literal indices produce a hard compile error.
* Runtime index read in an expression context becomes a nested ternary
  chain: ``(idx == 0) ? board__0 : ((idx == 1) ? board__1 : ... : board__{N-1})``.
  The terminal branch reads the last slot without any bounds check — this
  matches the TS spike semantics by design.
* Runtime index read at statement level (``v = self.board[i]``) emits a
  fallback ``v = board__{N-1}`` initializer followed by an if/else-if chain
  assigning in-range slots. Out-of-range indices fall through to the
  fallback.
* Runtime index write (``self.board[i] = v``) emits a full if/else-if chain
  with an explicit final ``assert(False)`` out-of-range guard.
* ``self.board[idx]++`` / ``--`` in statement position is desugared to
  ``self.board[idx] = self.board[idx] +/- 1`` before the index rewrite, so the
  write goes through the dispatch chain above. Downstream, both ``anf_lower``
  and ``side_effect_summary`` only recognise an increment as a state mutation
  when its operand is a bare property access, so without this the mutation is
  silently discarded AND the method is classified terminal (no continuation
  assertion at all). The same shape in expression position is a compile error.
* Nested runtime indexing is rejected with a diagnostic — only literal
  index chains (``self.grid[0][1]``) are supported on nested arrays.
* Side-effectful index or value expressions are hoisted to fresh synthetic
  ``__idx_K`` / ``__val_K`` bindings before the containing statement.
* Array literal initializers are distributed pairwise; length mismatches
  are compile errors.
* ``FixedArray[void, N]`` is rejected.

Field preservation (R-025/R-026). Every node this pass produces from an
existing node is built with :func:`dataclasses.replace`, never field-by-field.
Reconstructing a node by naming its fields silently reverts any field the
reconstruction forgot to its dataclass default, and two such fields were lost
here before: ``MethodNode.sighash_type`` (a declared ``@sighash SINGLE|FORKID``
compiled as the default ``ALL|FORKID`` — a different signature-hash commitment
than the author wrote, with no diagnostic, because validation had already
accepted the directive), ``CallExpr.asm_return_type`` (an expression-form
``asm<ByteString>()`` lost its byte tag, so ``+`` emitted OP_ADD instead of
OP_CAT). ``replace`` cannot drop a field that is added later; explicit field
lists can. Freshly minted nodes (dispatch chains, the
out-of-range ``assert(False)``) have no source node and are constructed
directly.

This is a direct port of ``packages/runar-compiler/src/passes/03b-expand-fixed-arrays.ts``.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Optional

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
    MethodNode,
    PrimitiveType,
    PropertyAccessExpr,
    PropertyNode,
    ReturnStmt,
    SourceLocation,
    Statement,
    SyntheticArrayChainEntry,
    TernaryExpr,
    TypeNode,
    UnaryExpr,
    VariableDeclStmt,
)
from runar_compiler.frontend.diagnostic import Diagnostic, Severity
from runar_compiler.frontend.typecheck import is_bigint_family, is_byte_family
from runar_compiler.frontend.validator import is_to_byte_string_literal


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def _family_of_element_type(type_node: TypeNode) -> Optional[str]:
    """Which literal family a FixedArray element type demands.

    Returns ``"bigint"``, ``"boolean"``, ``"ByteString"``, or ``None`` when the
    type is not one this pass can judge (it then declines to complain). N-133.

    The two predicates are typecheck's, not copies -- a second list is how the
    ByteString family drifted once already (see the N-076 note there).
    """
    if not isinstance(type_node, PrimitiveType):
        return None
    if type_node.name == "boolean":
        return "boolean"
    if is_bigint_family(type_node.name):
        return "bigint"
    if is_byte_family(type_node.name):
        return "ByteString"
    return None


def _family_of_literal(expr: Expression) -> Optional[str]:
    """The literal family of an initializer element, or None. N-133.

    N-234: ``toByteString('<hex>')`` IS the ByteStringLiteral production (see
    validator's ``is_to_byte_string_literal`` and spec/grammar.md section
    11). Checking only the bare ``ByteStringLiteral`` AST node let a
    call-wrapped ByteString element (``FixedArray[bigint, 2] =
    [toByteString('ab'), 0]``) slip past this family check.
    """
    if is_to_byte_string_literal(expr):
        return "ByteString"
    if isinstance(expr, BigIntLiteral):
        return "bigint"
    # F-0405: ``-<bigint literal>`` is a literal initializer too (validator's
    # ``_is_literal_expression``); without this it had no family and a negated
    # element in a boolean or ByteString slot was never judged.
    if (
        isinstance(expr, UnaryExpr)
        and expr.op == "-"
        and isinstance(expr.operand, BigIntLiteral)
    ):
        return "bigint"
    if isinstance(expr, BoolLiteral):
        return "boolean"
    if isinstance(expr, ByteStringLiteral):
        return "ByteString"
    return None


@dataclass
class ExpandFixedArraysResult:
    """Output of :func:`expand_fixed_arrays`."""

    contract: ContractNode
    errors: list[Diagnostic] = field(default_factory=list)


def expand_fixed_arrays(contract: ContractNode) -> ExpandFixedArraysResult:
    """Expand FixedArray properties into scalar siblings and rewrite indexing.

    Pure AST-to-AST. On any error, returns the original contract unchanged
    with the accumulated diagnostics.
    """
    ctx = _ExpandContext(contract=contract)
    if not ctx.collect_arrays():
        return ExpandFixedArraysResult(contract=contract, errors=ctx.errors)

    if ctx.errors:
        return ExpandFixedArraysResult(contract=contract, errors=ctx.errors)

    if not ctx.array_map:
        # No FixedArray properties — return unchanged.
        return ExpandFixedArraysResult(contract=contract, errors=[])

    new_properties = ctx.rewrite_properties()
    if ctx.errors:
        return ExpandFixedArraysResult(contract=contract, errors=ctx.errors)

    ctx.in_constructor = True
    new_constructor = ctx.rewrite_method(contract.constructor)
    ctx.in_constructor = False
    new_methods = [ctx.rewrite_method(m) for m in contract.methods]

    if ctx.errors:
        return ExpandFixedArraysResult(contract=contract, errors=ctx.errors)

    rewritten = replace(
        contract,
        properties=new_properties,
        constructor=new_constructor,
        methods=new_methods,
    )
    return ExpandFixedArraysResult(contract=rewritten, errors=[])


# ---------------------------------------------------------------------------
# Internal state
# ---------------------------------------------------------------------------


@dataclass
class _ArrayMeta:
    """Metadata for one level of an expanded FixedArray tree."""

    root_name: str
    type: FixedArrayType
    slot_names: list[str]
    slot_is_array: bool
    element_type: TypeNode
    nested: dict[str, "_ArrayMeta"] = field(default_factory=dict)


@dataclass
class _ExpandContext:
    contract: ContractNode
    errors: list[Diagnostic] = field(default_factory=list)
    array_map: dict[str, _ArrayMeta] = field(default_factory=dict)
    synthetic_scalars: dict[str, TypeNode] = field(default_factory=dict)
    synthetic_arrays: dict[str, _ArrayMeta] = field(default_factory=dict)
    _temp_counter: int = 0
    # True while the constructor body is being rewritten.
    in_constructor: bool = False
    # N-048: evaluation-order state for the statement being rewritten. A
    # computed index is hoisted to a ``const __idx_K`` in front of its whole
    # statement, which is only sound when nothing the statement evaluates
    # earlier can observe or be observed by the move. _order_effect: a side
    # effect (``++``/``--``, a non-builtin call) was already evaluated;
    # _order_read: a non-literal value was already read; _order_cond: inside an
    # operand that is only conditionally evaluated (right of &&/||, a ternary
    # arm).
    _order_effect: bool = False
    _order_read: bool = False
    _order_cond: int = 0

    def _private_methods(self) -> frozenset[str]:
        """Names of the contract's private methods. ANF lowering resolves a
        bare-identifier call ``name(...)`` to the private method ``name`` when
        one exists, so for the N-048 order guard it may write state. F-0412."""
        return frozenset(
            m.name
            for m in self.contract.methods
            if m.name != "constructor" and m.visibility != "public"
        )

    def _reset_order(self) -> None:
        self._order_effect = False
        self._order_read = False
        self._order_cond = 0

    def _add_error(self, msg: str, loc: SourceLocation) -> None:
        self.errors.append(
            Diagnostic(message=msg, severity=Severity.ERROR, loc=loc)
        )

    def fresh_idx_name(self) -> str:
        n = self._temp_counter
        self._temp_counter += 1
        return f"__idx_{n}"

    def fresh_val_name(self) -> str:
        n = self._temp_counter
        self._temp_counter += 1
        return f"__val_{n}"

    # ------------------------------------------------------------------
    # Collect phase
    # ------------------------------------------------------------------

    def collect_arrays(self) -> bool:
        for prop in self.contract.properties:
            if not isinstance(prop.type, FixedArrayType):
                continue
            meta = self._build_array_meta(
                prop.name, prop.type, prop.source_location
            )
            if meta is None:
                return False
            self.array_map[prop.name] = meta
        return True

    def _build_array_meta(
        self,
        root_name: str,
        ty: FixedArrayType,
        loc: SourceLocation,
    ) -> Optional[_ArrayMeta]:
        # Reject FixedArray[void, N]
        if isinstance(ty.element, PrimitiveType) and ty.element.name == "void":
            self._add_error(
                f"FixedArray element type cannot be 'void' (property '{root_name}')",
                loc,
            )
            return None
        if ty.length <= 0:
            self._add_error(
                f"FixedArray length must be a positive integer (property '{root_name}')",
                loc,
            )
            return None

        slot_names = [f"{root_name}__{i}" for i in range(ty.length)]
        elem_is_array = isinstance(ty.element, FixedArrayType)
        meta = _ArrayMeta(
            root_name=root_name,
            type=ty,
            slot_names=slot_names,
            slot_is_array=elem_is_array,
            element_type=ty.element,
        )

        if elem_is_array:
            elem_type: FixedArrayType = ty.element  # type: ignore[assignment]
            for slot in slot_names:
                nested_meta = self._build_array_meta(slot, elem_type, loc)
                if nested_meta is None:
                    return None
                meta.nested[slot] = nested_meta
                self.synthetic_arrays[slot] = nested_meta
        else:
            for slot in slot_names:
                self.synthetic_scalars[slot] = ty.element

        return meta

    # ------------------------------------------------------------------
    # Property rewriting
    # ------------------------------------------------------------------

    def rewrite_properties(self) -> list[PropertyNode]:
        out: list[PropertyNode] = []
        for prop in self.contract.properties:
            if not isinstance(prop.type, FixedArrayType):
                out.append(prop)
                continue
            meta = self.array_map.get(prop.name)
            if meta is None:
                continue
            expanded = self._expand_property_root(prop, meta)
            out.extend(expanded)
        return out

    def _expand_property_root(
        self, prop: PropertyNode, meta: _ArrayMeta
    ) -> list[PropertyNode]:
        initializer_elements = self._extract_array_literal_elements(prop, meta)
        if initializer_elements == "error":
            return []
        # F-098 (R35): `@embedAlways` on a FixedArray propagates to every slot.
        return self._expand_array_meta(
            meta,
            prop.readonly,
            prop.source_location,
            initializer_elements,
            [],
            prop.embed_always,
        )

    def _extract_array_literal_elements(
        self, prop: PropertyNode, meta: _ArrayMeta
    ):
        """Return element list, None if no initializer, or sentinel 'error'."""
        if prop.initializer is None:
            return None
        if not isinstance(prop.initializer, ArrayLiteralExpr):
            self._add_error(
                f"Property '{prop.name}' of type FixedArray must use an array literal initializer",
                prop.source_location,
            )
            return "error"
        elements = prop.initializer.elements
        if len(elements) != meta.type.length:
            self._add_error(
                f"Initializer length {len(elements)} does not match FixedArray length {meta.type.length} for property '{prop.name}'",
                prop.source_location,
            )
            return "error"
        return elements

    def _expand_array_meta(
        self,
        meta: _ArrayMeta,
        readonly: bool,
        loc: SourceLocation,
        initializer,
        parent_chain: list[SyntheticArrayChainEntry],
        embed_always: bool,
    ) -> list[PropertyNode]:
        out: list[PropertyNode] = []
        for i, slot in enumerate(meta.slot_names):
            slot_init = None
            if initializer is not None:
                slot_init = initializer[i]
            chain_here = list(parent_chain) + [
                SyntheticArrayChainEntry(
                    base=meta.root_name, index=i, length=len(meta.slot_names)
                )
            ]
            if meta.slot_is_array:
                nested_meta = meta.nested[slot]
                nested_init = None
                if slot_init is not None:
                    if not isinstance(slot_init, ArrayLiteralExpr):
                        self._add_error(
                            "Nested FixedArray element must be an array literal",
                            loc,
                        )
                        continue
                    if len(slot_init.elements) != nested_meta.type.length:
                        self._add_error(
                            f"Nested FixedArray initializer length {len(slot_init.elements)} does not match expected length {nested_meta.type.length}",
                            loc,
                        )
                        continue
                    nested_init = slot_init.elements
                out.extend(
                    self._expand_array_meta(
                        nested_meta, readonly, loc, nested_init, chain_here, embed_always
                    )
                )
            else:
                # N-133: the element-type check. typecheck's array-literal
                # branch never sees a property initializer -- it is consumed
                # here -- so before this every tier accepted
                # `FixedArray<bigint, 2> = [1n, true]` and emitted a DIFFERENT
                # program (the boolean became the number 1, a hex literal
                # became a byte string under OP_ADD).
                # F-0406: an array literal has no literal family, so the check
                # below never judged one in a scalar slot; the slot kept it as
                # an initializer ANF lowering cannot read, and silently became
                # a constructor parameter.
                if isinstance(slot_init, ArrayLiteralExpr):
                    declared = (
                        meta.element_type.name
                        if isinstance(meta.element_type, PrimitiveType)
                        else "FixedArray"
                    )
                    self._add_error(
                        f"Property '{meta.root_name}' initializer element {i} is an "
                        f"array literal, but the FixedArray element type is '{declared}'",
                        loc,
                    )
                    continue
                if slot_init is not None:
                    want = _family_of_element_type(meta.element_type)
                    got = _family_of_literal(slot_init)
                    if want is not None and got is not None and want != got:
                        declared = (
                            meta.element_type.name
                            if isinstance(meta.element_type, PrimitiveType)
                            else "FixedArray"
                        )
                        self._add_error(
                            f"Property '{meta.root_name}' initializer element {i} is a "
                            f"{got} literal, but the FixedArray element type is '{declared}'",
                            loc,
                        )

                out.append(
                    PropertyNode(
                        name=slot,
                        type=meta.element_type,
                        readonly=readonly,
                        initializer=slot_init,
                        source_location=loc,
                        synthetic_array_chain=chain_here,
                        embed_always=embed_always,
                    )
                )
        return out

    # ------------------------------------------------------------------
    # Method rewriting
    # ------------------------------------------------------------------

    def rewrite_method(self, method: MethodNode) -> MethodNode:
        new_body = self._rewrite_statements(method.body)
        return replace(method, body=new_body)

    def _rewrite_statements(self, stmts: list[Statement]) -> list[Statement]:
        out: list[Statement] = []
        for stmt in stmts:
            out.extend(self._rewrite_statement(stmt))
        return out

    def _rewrite_statement(self, stmt: Statement) -> list[Statement]:
        self._reset_order()
        if isinstance(stmt, VariableDeclStmt):
            return self._rewrite_variable_decl(stmt)
        if isinstance(stmt, AssignmentStmt):
            return self._rewrite_assignment(stmt)
        if isinstance(stmt, IfStmt):
            return self._rewrite_if_statement(stmt)
        if isinstance(stmt, ForStmt):
            return self._rewrite_for_statement(stmt)
        if isinstance(stmt, ReturnStmt):
            return self._rewrite_return_statement(stmt)
        if isinstance(stmt, ExpressionStmt):
            return self._rewrite_expression_statement(stmt)
        return [stmt]

    def _rewrite_variable_decl(self, stmt: VariableDeclStmt) -> list[Statement]:
        # Statement-form dispatch: `v = self.board[i]` where `i` is a runtime
        # index. Produces a shorter Script because each branch only
        # materialises one field.
        target: Expression = Identifier(name=stmt.name)
        stmt_form = self._try_rewrite_read_as_statements(
            stmt.init, target, stmt.source_location
        )
        if stmt_form is not None:
            prelude, fallback_init, dispatch = stmt_form
            # Replace original with [prelude..., let v = fallback, if-chain...]
            new_decl = replace(stmt, mutable=True, init=fallback_init)
            return [*prelude, new_decl, *dispatch]

        prelude: list[Statement] = []
        new_init = self._rewrite_expression(stmt.init, prelude) if stmt.init is not None else None
        new_decl = replace(stmt, init=new_init)
        return [*prelude, new_decl]

    def _rewrite_assignment(self, stmt: AssignmentStmt) -> list[Statement]:
        prelude: list[Statement] = []

        if isinstance(stmt.target, IndexAccessExpr):
            # Try to resolve a fully literal chain (nested or flat).
            resolved = self._try_resolve_literal_index_chain(stmt.target)
            if resolved == "error":
                return list(prelude)
            if resolved is not None:
                rewritten_value = self._rewrite_expression(stmt.value, prelude)
                return [
                    *prelude,
                    replace(
                        stmt,
                        target=PropertyAccessExpr(property=resolved),
                        value=rewritten_value,
                    ),
                ]

            target_object = stmt.target.object
            if (
                isinstance(target_object, PropertyAccessExpr)
                and target_object.property in self.array_map
            ):
                return self._rewrite_array_write(stmt, prelude)

            # Non-fixed-array index target — rewrite subexprs only.
            new_index = self._rewrite_expression(stmt.target.index, prelude)
            new_obj = self._rewrite_expression(target_object, prelude)
            new_value = self._rewrite_expression(stmt.value, prelude)
            # `self.grid[1][i] = v`: see the matching check in _rewrite_index_access (N-036).
            if (
                isinstance(new_obj, PropertyAccessExpr)
                and new_obj.property in self.synthetic_arrays
            ):
                self._add_error(
                    "Runtime index assignment on a nested FixedArray is not supported",
                    stmt.source_location,
                )
                return list(prelude)
            return [
                *prelude,
                replace(
                    stmt,
                    target=IndexAccessExpr(object=new_obj, index=new_index),
                    value=new_value,
                ),
            ]

        # A write to the array itself (`this.a = <array>`) names a property that no
        # longer exists after this pass. Out of a conditional it reached codegen and
        # was dropped, together with the continuation when it was the method's only
        # state write. The constructor body is not compiled, so it is left alone.
        if (
            not self.in_constructor
            and isinstance(stmt.target, PropertyAccessExpr)
            and stmt.target.property in self.array_map
        ):
            self._add_error(
                f"cannot reassign entire FixedArray property '{stmt.target.property}' "
                "(only element writes are supported)",
                stmt.source_location,
            )
            return [stmt]

        # Statement-form dispatch for `target = self.board[i]`.
        if isinstance(stmt.target, (Identifier, PropertyAccessExpr)):
            stmt_form = self._try_rewrite_read_as_statements(
                stmt.value, stmt.target, stmt.source_location
            )
            if stmt_form is not None:
                prelude_local, fallback_init, dispatch = stmt_form
                fallback_assign = replace(stmt, value=fallback_init)
                return [*prelude_local, fallback_assign, *dispatch]

        new_target = self._rewrite_expression(stmt.target, prelude)
        new_value = self._rewrite_expression(stmt.value, prelude)
        return [
            *prelude,
            replace(stmt, target=new_target, value=new_value),
        ]

    def _rewrite_if_statement(self, stmt: IfStmt) -> list[Statement]:
        prelude: list[Statement] = []
        new_cond = self._rewrite_expression(stmt.condition, prelude)
        new_then = self._rewrite_statements(stmt.then)
        new_else = self._rewrite_statements(stmt.else_) if stmt.else_ else []
        return [
            *prelude,
            replace(stmt, condition=new_cond, then=new_then, else_=new_else),
        ]

    def _rewrite_for_statement(self, stmt: ForStmt) -> list[Statement]:
        prelude: list[Statement] = []
        new_cond = self._rewrite_expression(stmt.condition, prelude)

        self._reset_order()
        init_prelude: list[Statement] = []
        new_init_init = None
        if stmt.init is not None:
            new_init_init = self._rewrite_expression(stmt.init.init, init_prelude) if stmt.init.init is not None else None
        if init_prelude:
            prelude.extend(init_prelude)

        new_update_list = self._rewrite_statement(stmt.update) if stmt.update is not None else []
        new_body = self._rewrite_statements(stmt.body)
        new_update: Statement | None = None
        if len(new_update_list) == 1:
            new_update = new_update_list[0]
        elif new_update_list:
            new_update = new_update_list[-1]
            new_body.extend(new_update_list[:-1])

        new_init_stmt: VariableDeclStmt | None = None
        if stmt.init is not None:
            new_init_stmt = replace(stmt.init, init=new_init_init)

        return [
            *prelude,
            replace(
                stmt,
                init=new_init_stmt,
                condition=new_cond,
                update=new_update,
                body=new_body,
            ),
        ]

    def _rewrite_return_statement(self, stmt: ReturnStmt) -> list[Statement]:
        if stmt.value is None:
            return [stmt]
        prelude: list[Statement] = []
        new_value = self._rewrite_expression(stmt.value, prelude)
        return [*prelude, replace(stmt, value=new_value)]

    def _rewrite_expression_statement(
        self, stmt: ExpressionStmt
    ) -> list[Statement]:
        prelude: list[Statement] = []

        # `this.board[idx]++` / `--` in statement position. The generic
        # expression rewrite below turns `this.board[idx]` into a read dispatch
        # ternary, and both ANF lowering and the side-effect summary only
        # recognise an increment as a state mutation when its operand is a bare
        # PropertyAccessExpr. Left alone, the new value is computed and
        # DISCARDED: no update_prop, mutates_state stays False, and
        # continuation_shape_for calls the method terminal, so NO continuation
        # assertion is injected for a method that does mutate state. Desugar to
        # the assignment form, which already routes through
        # `_rewrite_array_write`. Statement position discards the expression's
        # value, so prefix and postfix are equivalent here.
        if isinstance(stmt.expr, (IncrementExpr, DecrementExpr)) and isinstance(
            stmt.expr.operand, IndexAccessExpr
        ):
            op = "+" if isinstance(stmt.expr, IncrementExpr) else "-"
            # Bind every impure index to a `const` first: the desugar names the
            # element twice (read + write) and each index must be evaluated once.
            target = self._stabilize_index_chain(
                stmt.expr.operand, prelude, stmt.source_location
            )
            assignment = AssignmentStmt(
                target=target,
                value=BinaryExpr(
                    op=op,
                    left=_clone_expr(target),
                    right=BigIntLiteral(value=1),
                    # D12 FE-F1: typecheck already required a bigint operand for ++/--.
                    operand_type="numeric",
                ),
                source_location=stmt.source_location,
            )
            return [*prelude, *self._rewrite_assignment(assignment)]

        new_expr = self._rewrite_expression(stmt.expr, prelude) if stmt.expr is not None else None
        return [*prelude, replace(stmt, expr=new_expr)]

    def _reject_array_element_mutation_in_expression(
        self, operand: Expression, op: str
    ) -> None:
        """Reject ``this.board[idx]++`` used for its VALUE.

        It cannot be desugared to an assignment, and the increment lowering has
        no way to write back through a dispatch chain. Silently dropping the
        write is the dangerous outcome.
        """
        if not isinstance(operand, IndexAccessExpr):
            return
        base: Expression = operand
        while isinstance(base, IndexAccessExpr):
            base = base.object
        if self._try_resolve_array_base(base) is not None:
            self._add_error(
                f"`{op}` on a FixedArray element is only supported as a "
                "statement; assign the result explicitly instead",
                SourceLocation(),
            )

    def _stabilize_index_chain(
        self,
        expr: Expression,
        prelude: list[Statement],
        loc: SourceLocation,
    ) -> Expression:
        """Make an index-access chain safe to duplicate.

        Impure indices are hoisted to a fresh ``__idx_K`` binding, pure ones are
        left in place. The base object is returned untouched —
        ``_rewrite_assignment`` resolves it.
        """
        if not isinstance(expr, IndexAccessExpr):
            return _clone_expr(expr)
        new_object = self._stabilize_index_chain(expr.object, prelude, loc)
        if _is_pure_reference(expr.index):
            new_index = _clone_expr(expr.index)
        else:
            new_index = self._hoist_if_impure(
                self._rewrite_expression(expr.index, prelude), prelude, loc, "idx"
            )
        return replace(expr, object=new_object, index=new_index)

    # ------------------------------------------------------------------
    # Expression rewriting
    # ------------------------------------------------------------------

    def _rewrite_expression(
        self, expr: Expression, prelude: list[Statement]
    ) -> Expression:
        if isinstance(expr, IndexAccessExpr):
            return self._rewrite_index_access(expr, prelude)
        if isinstance(expr, BinaryExpr):
            left = self._rewrite_expression(expr.left, prelude)
            # spec §3.7: the right operand of && / || is conditional.
            short_circuit = expr.op in ("&&", "||")
            if short_circuit:
                self._order_cond += 1
            right = self._rewrite_expression(expr.right, prelude)
            if short_circuit:
                self._order_cond -= 1
            return replace(expr, left=left, right=right)
        if isinstance(expr, UnaryExpr):
            operand = self._rewrite_expression(expr.operand, prelude)
            return replace(expr, operand=operand)
        if isinstance(expr, CallExpr):
            # The callee names a function; it is not a value read.
            read_before_callee = self._order_read
            callee = self._rewrite_expression(expr.callee, prelude)
            self._order_read = read_before_callee
            args = [self._rewrite_expression(a, prelude) for a in expr.args]
            if _is_effectful_call(expr, self._private_methods()):
                self._order_effect = True
            return replace(expr, callee=callee, args=args)
        if isinstance(expr, MemberExpr):
            obj = self._rewrite_expression(expr.object, prelude)
            return replace(expr, object=obj)
        if isinstance(expr, TernaryExpr):
            cond = self._rewrite_expression(expr.condition, prelude)
            self._order_cond += 1
            cons = self._rewrite_expression(expr.consequent, prelude)
            alt = self._rewrite_expression(expr.alternate, prelude)
            self._order_cond -= 1
            return replace(expr, condition=cond, consequent=cons, alternate=alt)
        if isinstance(expr, IncrementExpr):
            self._reject_array_element_mutation_in_expression(expr.operand, "++")
            operand = self._rewrite_expression(expr.operand, prelude)
            self._order_effect = True
            return replace(expr, operand=operand)
        if isinstance(expr, DecrementExpr):
            self._reject_array_element_mutation_in_expression(expr.operand, "--")
            operand = self._rewrite_expression(expr.operand, prelude)
            self._order_effect = True
            return replace(expr, operand=operand)
        if isinstance(expr, ArrayLiteralExpr):
            elements = [
                self._rewrite_expression(e, prelude) for e in expr.elements
            ]
            return replace(expr, elements=elements)
        # Leaf expressions: Identifier, BigIntLiteral, BoolLiteral,
        # ByteStringLiteral, PropertyAccessExpr — no rewriting needed.
        if isinstance(expr, (Identifier, PropertyAccessExpr)):
            self._order_read = True
        return expr

    def _rewrite_and_hoist_index(
        self, index: Expression, prelude: list[Statement], loc: SourceLocation
    ) -> Expression:
        """Rewrite a runtime FixedArray index and hoist it if impure, refusing
        the hoist when it would change evaluation order (N-048).

        The binding lands in front of the whole statement, so it is refused
        when the read sits in a conditionally-evaluated operand, when an
        earlier part of the statement already had a side effect, or when the
        index's own side effect would move ahead of an earlier read. The AST
        has no let-expression, so binding the index at the read's own position
        is not expressible here.
        """
        effect_before = self._order_effect
        read_before = self._order_read
        rewritten = self._rewrite_expression(index, prelude)
        if not _is_pure_reference(rewritten):
            effect_in_index = self._order_effect and not effect_before
            if self._order_cond > 0 or effect_before or (effect_in_index and read_before):
                self._add_error(HOIST_ORDER_DIAGNOSTIC, loc)
        return self._hoist_if_impure(rewritten, prelude, loc, "idx")

    def _rewrite_index_access(
        self, expr: IndexAccessExpr, prelude: list[Statement]
    ) -> Expression:
        # Nested fully literal chains collapse in a single hop.
        nested = self._try_resolve_literal_index_chain(expr)
        if nested == "error":
            return BigIntLiteral(value=0)
        if nested is not None:
            self._order_read = True
            return PropertyAccessExpr(property=nested)

        base_name = self._try_resolve_array_base(expr.object)
        if base_name is None:
            # Not a fixed-array property — recurse into sub-expressions.
            obj = self._rewrite_expression(expr.object, prelude)
            idx = self._rewrite_expression(expr.index, prelude)
            # `self.grid[1][i]`: the literal outer hop has become the synthetic
            # sub-array `grid__1`, and indexing it at runtime has no slot to
            # address. Refuse here rather than in stack lowering (N-036).
            if (
                isinstance(obj, PropertyAccessExpr)
                and obj.property in self.synthetic_arrays
            ):
                self._add_error(
                    "Runtime index access on a nested FixedArray is not supported",
                    SourceLocation(),
                )
                return BigIntLiteral(value=0)
            return replace(expr, object=obj, index=idx)

        meta = self.array_map.get(base_name) or self.synthetic_arrays.get(base_name)
        if meta is None:
            obj = self._rewrite_expression(expr.object, prelude)
            idx = self._rewrite_expression(expr.index, prelude)
            return replace(expr, object=obj, index=idx)

        loc = SourceLocation()  # expression source loc unavailable in Python AST
        literal = self._as_literal_index(expr.index)
        if literal is not None:
            self._order_read = True
            if literal < 0 or literal >= meta.type.length:
                self._add_error(
                    f"Index {literal} is out of range for FixedArray of length {meta.type.length}",
                    loc,
                )
                return BigIntLiteral(value=0)
            slot = meta.slot_names[literal]
            return PropertyAccessExpr(property=slot)

        # Runtime index — nested arrays rejected.
        if meta.slot_is_array:
            self._add_error(
                "Runtime index access on a nested FixedArray is not supported",
                loc,
            )
            return BigIntLiteral(value=0)

        index_ref = self._rewrite_and_hoist_index(expr.index, prelude, loc)
        self._order_read = True
        return self._build_read_dispatch_ternary(meta, index_ref, loc)

    # ------------------------------------------------------------------
    # Statement-form read rewriter
    # ------------------------------------------------------------------

    def _try_rewrite_read_as_statements(
        self,
        init_expr: Expression | None,
        target: Expression,
        loc: SourceLocation,
    ):
        """Return (prelude, fallback_init, dispatch) or None.

        Matches the TS ``tryRewriteReadAsStatements``. Runtime reads do NOT
        bounds-check — the fallback is the last slot, and out-of-range
        indices fall through, matching the ternary form.
        """
        if not isinstance(init_expr, IndexAccessExpr):
            return None
        base_name = self._try_resolve_array_base(init_expr.object)
        if base_name is None:
            return None
        meta = self.array_map.get(base_name) or self.synthetic_arrays.get(base_name)
        if meta is None:
            return None
        if self._as_literal_index(init_expr.index) is not None:
            return None
        if meta.slot_is_array:
            return None

        prelude: list[Statement] = []
        index_ref = self._rewrite_and_hoist_index(init_expr.index, prelude, loc)

        n = len(meta.slot_names)
        if n < 2:
            fallback_init = PropertyAccessExpr(property=meta.slot_names[0])
            return prelude, fallback_init, []

        # F-0168: only a dispatch compares the index, so the copy is made
        # only past the length-1 return above.
        index_ref = self._hoist_if_names_target(index_ref, target, prelude, loc)

        fallback_init = PropertyAccessExpr(property=meta.slot_names[n - 1])

        dispatch: list[Statement] = []
        tail_else: list[Statement] | None = None
        for i in range(n - 2, -1, -1):
            slot = meta.slot_names[i]
            cond = BinaryExpr(
                op="===",
                left=_clone_expr(index_ref),
                right=BigIntLiteral(value=i),
                operand_type="numeric",  # D12 FE-F1: index vs a bigint literal
            )
            assign = AssignmentStmt(
                target=_clone_expr(target),
                value=PropertyAccessExpr(property=slot),
                source_location=loc,
            )
            if_stmt = IfStmt(
                condition=cond,
                then=[assign],
                else_=tail_else if tail_else is not None else [],
                source_location=loc,
            )
            tail_else = [if_stmt]
        if tail_else:
            dispatch.extend(tail_else)

        return prelude, fallback_init, dispatch

    # ------------------------------------------------------------------
    # Dispatch builders
    # ------------------------------------------------------------------

    def _build_read_dispatch_ternary(
        self,
        meta: _ArrayMeta,
        index_ref: Expression,
        loc: SourceLocation,
    ) -> Expression:
        # Terminal = last legal slot (runtime reads do NOT bounds-check).
        chain: Expression = PropertyAccessExpr(
            property=meta.slot_names[-1]
        )
        for i in range(len(meta.slot_names) - 2, -1, -1):
            slot = meta.slot_names[i]
            cond = BinaryExpr(
                op="===",
                left=_clone_expr(index_ref),
                right=BigIntLiteral(value=i),
                operand_type="numeric",  # D12 FE-F1: index vs a bigint literal
            )
            chain = TernaryExpr(
                condition=cond,
                consequent=PropertyAccessExpr(property=slot),
                alternate=chain,
            )
        return chain

    def _rewrite_array_write(
        self, stmt: AssignmentStmt, prelude: list[Statement]
    ) -> list[Statement]:
        index_access = stmt.target
        assert isinstance(index_access, IndexAccessExpr)
        obj = index_access.object
        assert isinstance(obj, PropertyAccessExpr)
        base_name = obj.property
        meta = self.array_map.get(base_name)
        if meta is None:
            return [stmt]

        # Source order is index THEN value, but the value is rewritten first
        # so hoisted names are allocated as before; for the N-048 order checks
        # the value's nested reads are judged as if the target index had
        # already been evaluated. The target index itself is evaluated first.
        self._order_effect = _expr_has_effect(index_access.index, self._private_methods())
        self._order_read = _expr_has_read(index_access.index)
        rewritten_value = self._rewrite_expression(stmt.value, prelude)
        self._reset_order()
        rewritten_index = self._rewrite_expression(index_access.index, prelude)
        loc = stmt.source_location

        literal = self._as_literal_index(rewritten_index)
        if literal is not None:
            if literal < 0 or literal >= meta.type.length:
                self._add_error(
                    f"Index {literal} is out of range for FixedArray of length {meta.type.length}",
                    loc,
                )
                return list(prelude)
            if meta.slot_is_array:
                self._add_error(
                    "Cannot assign to a nested FixedArray sub-array as a whole",
                    loc,
                )
                return list(prelude)
            slot = meta.slot_names[literal]
            return [
                *prelude,
                replace(
                    stmt,
                    target=PropertyAccessExpr(property=slot),
                    value=rewritten_value,
                ),
            ]

        if meta.slot_is_array:
            self._add_error(
                "Runtime index assignment on a nested FixedArray is not supported",
                loc,
            )
            return list(prelude)

        # A side-effecting value is hoisted to ``__val_K`` in front of the
        # dispatch, which reads a pure (unhoisted) index only afterwards: that
        # would move the value's effect ahead of the index read (N-048).
        if _is_pure_reference(rewritten_index) and _expr_has_effect(
            stmt.value, self._private_methods()
        ):
            self._add_error(HOIST_ORDER_DIAGNOSTIC, loc)

        index_ref = self._hoist_if_impure(rewritten_index, prelude, loc, "idx")
        value_ref = self._hoist_if_impure(rewritten_value, prelude, loc, "val")
        branches = self._build_write_dispatch_if(meta, index_ref, value_ref, loc)
        return [*prelude, branches]

    def _build_write_dispatch_if(
        self,
        meta: _ArrayMeta,
        index_ref: Expression,
        value_ref: Expression,
        loc: SourceLocation,
    ) -> IfStmt:
        # Final fallthrough = assert(False)
        assert_false = ExpressionStmt(
            expr=CallExpr(
                callee=Identifier(name="assert"),
                args=[BoolLiteral(value=False)],
            ),
            source_location=loc,
        )
        tail: list[Statement] = [assert_false]
        for i in range(len(meta.slot_names) - 1, -1, -1):
            slot = meta.slot_names[i]
            cond = BinaryExpr(
                op="===",
                left=_clone_expr(index_ref),
                right=BigIntLiteral(value=i),
                operand_type="numeric",  # D12 FE-F1: index vs a bigint literal
            )
            branch_assign = AssignmentStmt(
                target=PropertyAccessExpr(property=slot),
                value=_clone_expr(value_ref),
                source_location=loc,
            )
            if_stmt = IfStmt(
                condition=cond,
                then=[branch_assign],
                else_=tail,
                source_location=loc,
            )
            tail = [if_stmt]
        assert isinstance(tail[0], IfStmt)
        return tail[0]

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _try_resolve_literal_index_chain(self, expr: IndexAccessExpr):
        """Resolve a fully literal nested index chain to a leaf name.

        Returns the leaf name on success, ``'error'`` with diagnostic on a
        known out-of-range literal, or ``None`` if the chain doesn't match.
        """
        literal_indices: list[int] = []
        cursor: Expression = expr
        while isinstance(cursor, IndexAccessExpr):
            lit = self._as_literal_index(cursor.index)
            if lit is None:
                return None
            literal_indices.append(lit)
            cursor = cursor.object
        if not isinstance(cursor, PropertyAccessExpr):
            return None
        root_name = cursor.property
        root_meta = self.array_map.get(root_name)
        if root_meta is None:
            return None

        literal_indices.reverse()
        meta = root_meta
        for level, idx in enumerate(literal_indices):
            if idx < 0 or idx >= meta.type.length:
                self._add_error(
                    f"Index {idx} is out of range for FixedArray of length {meta.type.length}",
                    SourceLocation(),
                )
                return "error"
            slot = meta.slot_names[idx]
            if level == len(literal_indices) - 1:
                if meta.slot_is_array:
                    return None
                return slot
            if not meta.slot_is_array:
                return None
            meta = meta.nested[slot]
        return None

    def _try_resolve_array_base(self, obj: Expression) -> str | None:
        if isinstance(obj, PropertyAccessExpr):
            if obj.property in self.array_map:
                return obj.property
            if obj.property in self.synthetic_arrays:
                return obj.property
        return None

    def _as_literal_index(self, index: Expression) -> int | None:
        if isinstance(index, BigIntLiteral):
            return index.value
        if (
            isinstance(index, UnaryExpr)
            and index.op == "-"
            and isinstance(index.operand, BigIntLiteral)
        ):
            return -index.operand.value
        return None

    def _hoist_if_names_target(
        self,
        index_ref: Expression,
        target: Expression,
        prelude: list[Statement],
        loc: SourceLocation,
    ) -> Expression:
        """F-0168: copy a bare identifier or property index into a fresh
        ``__idx_K`` when it names the target of a statement-form read.

        The fallback assignment writes the target before the dispatch compares
        the index, so ``x = this.arr[x]`` and ``this.st = this.next[this.st]``
        would compare the overwritten value, and a shadowing
        ``const x = this.arr[x]`` the new binding. Mirrors the TS reference.
        """
        same = (
            isinstance(index_ref, Identifier)
            and isinstance(target, Identifier)
            and index_ref.name == target.name
        ) or (
            isinstance(index_ref, PropertyAccessExpr)
            and isinstance(target, PropertyAccessExpr)
            and index_ref.property == target.property
        )
        if not same:
            return index_ref
        name = self.fresh_idx_name()
        prelude.append(
            VariableDeclStmt(
                name=name,
                type=None,
                mutable=False,
                init=index_ref,
                source_location=loc,
            )
        )
        return Identifier(name=name)

    def _hoist_if_impure(
        self,
        expr: Expression,
        prelude: list[Statement],
        loc: SourceLocation,
        tag: str,
    ) -> Expression:
        if _is_pure_reference(expr):
            return expr
        name = self.fresh_idx_name() if tag == "idx" else self.fresh_val_name()
        decl = VariableDeclStmt(
            name=name,
            type=None,
            mutable=False,
            init=expr,
            source_location=loc,
        )
        prelude.append(decl)
        return Identifier(name=name)


# ---------------------------------------------------------------------------
# Stateless helpers
# ---------------------------------------------------------------------------


# N-048: the one diagnostic every tier emits when hoisting a computed
# FixedArray index would reorder evaluation. Shared verbatim with the TS
# reference.
HOIST_ORDER_DIAGNOSTIC = (
    "FixedArray index would be evaluated out of source order: hoisting it "
    "would move it past an earlier side effect in the same statement, move "
    "its own side effect past an earlier read, or lift it out of a "
    "conditionally-evaluated operand of &&, || or ?:. Compute the index into "
    "a local variable in a separate statement first"
)


def _is_effectful_call(expr: CallExpr, private_methods: frozenset[str]) -> bool:
    """A call is side-effecting unless its callee is a bare identifier naming
    a built-in function. Method calls — output intrinsics and inlined private
    methods, which may write state — count as effects.

    F-0412: a bare identifier that names a private method is such a method
    call (ANF lowering resolves it to the method before any builtin), so it
    counts as an effect too, exactly like ``this.name(...)``."""
    if not isinstance(expr.callee, Identifier):
        return True
    return expr.callee.name in private_methods


def _expr_has_effect(expr: Expression, private_methods: frozenset[str]) -> bool:
    """Syntactic: does evaluating ``expr`` perform a side effect?"""
    if isinstance(expr, (IncrementExpr, DecrementExpr)):
        return True
    if isinstance(expr, CallExpr):
        return _is_effectful_call(expr, private_methods) or any(_expr_has_effect(a, private_methods) for a in expr.args)
    if isinstance(expr, BinaryExpr):
        return _expr_has_effect(expr.left, private_methods) or _expr_has_effect(expr.right, private_methods)
    if isinstance(expr, UnaryExpr):
        return _expr_has_effect(expr.operand, private_methods)
    if isinstance(expr, MemberExpr):
        return _expr_has_effect(expr.object, private_methods)
    if isinstance(expr, TernaryExpr):
        return (_expr_has_effect(expr.condition, private_methods) or _expr_has_effect(expr.consequent, private_methods)
                or _expr_has_effect(expr.alternate, private_methods))
    if isinstance(expr, IndexAccessExpr):
        return _expr_has_effect(expr.object, private_methods) or _expr_has_effect(expr.index, private_methods)
    if isinstance(expr, ArrayLiteralExpr):
        return any(_expr_has_effect(e, private_methods) for e in expr.elements)
    return False


def _expr_has_read(expr: Expression) -> bool:
    """Syntactic: does evaluating ``expr`` read a non-literal value?"""
    if isinstance(expr, (Identifier, PropertyAccessExpr)):
        return True
    if isinstance(expr, CallExpr):
        return any(_expr_has_read(a) for a in expr.args)
    if isinstance(expr, BinaryExpr):
        return _expr_has_read(expr.left) or _expr_has_read(expr.right)
    if isinstance(expr, (UnaryExpr, IncrementExpr, DecrementExpr)):
        return _expr_has_read(expr.operand)
    if isinstance(expr, MemberExpr):
        return _expr_has_read(expr.object)
    if isinstance(expr, TernaryExpr):
        return (_expr_has_read(expr.condition) or _expr_has_read(expr.consequent)
                or _expr_has_read(expr.alternate))
    if isinstance(expr, IndexAccessExpr):
        return _expr_has_read(expr.object) or _expr_has_read(expr.index)
    if isinstance(expr, ArrayLiteralExpr):
        return any(_expr_has_read(e) for e in expr.elements)
    return False


def _is_pure_reference(expr: Expression) -> bool:
    if isinstance(
        expr,
        (
            Identifier,
            BigIntLiteral,
            BoolLiteral,
            ByteStringLiteral,
            PropertyAccessExpr,
        ),
    ):
        return True
    if (
        isinstance(expr, UnaryExpr)
        and expr.op == "-"
        and isinstance(expr.operand, BigIntLiteral)
    ):
        return True
    return False


def _clone_expr(expr: Expression) -> Expression:
    if isinstance(expr, (BigIntLiteral, BoolLiteral, ByteStringLiteral, Identifier,
                         PropertyAccessExpr)):
        return replace(expr)
    if isinstance(expr, BinaryExpr):
        return replace(
            expr, left=_clone_expr(expr.left), right=_clone_expr(expr.right)
        )
    if isinstance(expr, (UnaryExpr, IncrementExpr, DecrementExpr)):
        return replace(expr, operand=_clone_expr(expr.operand))
    if isinstance(expr, CallExpr):
        return replace(
            expr,
            callee=_clone_expr(expr.callee),
            args=[_clone_expr(a) for a in expr.args],
        )
    if isinstance(expr, MemberExpr):
        return replace(expr, object=_clone_expr(expr.object))
    if isinstance(expr, TernaryExpr):
        return replace(
            expr,
            condition=_clone_expr(expr.condition),
            consequent=_clone_expr(expr.consequent),
            alternate=_clone_expr(expr.alternate),
        )
    if isinstance(expr, IndexAccessExpr):
        return replace(
            expr, object=_clone_expr(expr.object), index=_clone_expr(expr.index)
        )
    if isinstance(expr, ArrayLiteralExpr):
        return replace(expr, elements=[_clone_expr(e) for e in expr.elements])
    return expr
