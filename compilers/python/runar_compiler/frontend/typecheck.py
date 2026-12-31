"""Type checking pass for the Runar compiler.

Verifies type consistency of a validated Runar AST.
Direct port of ``compilers/go/frontend/typecheck.go``.
"""

from __future__ import annotations

import itertools

from dataclasses import dataclass, field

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
    ReturnStmt,
    SourceLocation,
    Statement,
    TernaryExpr,
    TypeNode,
    UnaryExpr,
    VariableDeclStmt,
)
from runar_compiler.frontend.diagnostic import Diagnostic, Severity
from runar_compiler.frontend.side_effect_summary import (
    MethodEffects,
    compute_side_effect_summary,
)
from runar_compiler.frontend.continuation_rules import (
    continuation_verdict,
    dead_state_write_message,
    dropped_continuation_message,
    unbound_output_message,
)
from runar_compiler.frontend.locktime_domain import (
    _lowers_as_intrinsic,
    compares_current_block_height_to_timestamp,
    contract_reads_locktime,
    current_block_height_timestamp_message,
    has_unpinned_locktime_gate,
    locktime_domain_message,
)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

@dataclass
class TypeCheckResult:
    """Output of the type checking pass."""

    contract: ContractNode | None = None
    errors: list[Diagnostic] = field(default_factory=list)

    def error_strings(self) -> list[str]:
        """Return formatted error messages as plain strings."""
        return [d.format_message() for d in self.errors]


# N-321: cap on a typecheck message; mirrored in every tier.
MAX_DIAGNOSTIC_CHARS = 1024


def type_check(contract: ContractNode) -> TypeCheckResult:
    """Type-check a Runar AST. Returns the same AST plus any errors."""
    checker = _TypeChecker(contract)

    checker.check_property_initializers()
    checker.check_constructor()
    for method in contract.methods:
        checker.check_method(method)
    checker.errors.extend(check_preimage_checked_on_every_path(contract))
    checker.errors.extend(check_extractors_read_checked_preimages(contract))

    return TypeCheckResult(contract=contract, errors=checker.errors)


# ---------------------------------------------------------------------------
# GK-GAP-010: a public method's SigHashPreimage parameter must reach
# checkPreimage on every path
# ---------------------------------------------------------------------------

def _is_preimage_type(t: TypeNode | None) -> bool:
    return isinstance(t, PrimitiveType) and t.name == "SigHashPreimage"


def preimage_not_checked_message(method: str, param: str) -> str:
    return (
        f"public method '{method}' must assert checkPreimage({param}) on every path"
    )


def _conjuncts(e: Expression) -> list[Expression]:
    """The operands of a top-level ``&&`` chain (``e`` itself if it is not one)."""
    if isinstance(e, BinaryExpr) and e.op == "&&":
        return _conjuncts(e.left) + _conjuncts(e.right)
    return [e]


def check_preimage_checked_on_every_path(contract: ContractNode) -> list[Diagnostic]:
    """spec/type-system.md section 4.2: a SigHashPreimage parameter of a public
    method is checked exactly once. The affine checker refuses a second
    consumption; this refuses none. Every field an extractor reads from an
    unchecked preimage is chosen by the spender.

    A must-analysis over the AST. A parameter counts as checked by a statement
    list when ``checkPreimage(p)`` is the asserted condition of ``assert(...)``
    -- the whole condition or any conjunct of its top-level ``&&`` chain -- with
    ``p`` the parameter or a local alias of it, or when it is passed to a
    private method that itself checks that parameter on every path, at a point
    every execution of the list reaches (R2-GK010-ASSERT: a discarded, bound,
    negated, ``||``-ed, compared or ternary-wrapped call, or one used as an
    ``if`` / ternary condition or returned from a helper, checks nothing):
      - an ``if`` checks it only if both arms do (a missing else checks nothing);
      - a ternary checks it only if both arms do;
      - the right operand of ``&&`` / ``||`` checks nothing (short-circuit);
      - a ``for`` loop body checks nothing (the bound may be zero);
      - a ``return`` ends its path: a private method checks a parameter only
        if every ``return`` (and the fall-through end) is reached after the
        check, and an arm that returns drops out of the join after its ``if``.
    A name that is assigned anywhere in the method body (the parameter
    itself or a local) never stands for a parameter: after ``a = other`` the
    name no longer holds the parameter's value on every path.
    """
    privates = {m.name: m for m in contract.methods if m.visibility != "public"}
    memo: dict[str, set[int]] = {}

    reassigned: set[str] = set()

    def collect_reassigned(stmts: list[Statement]) -> set[str]:
        out: set[str] = set()
        for st in stmts or []:
            if isinstance(st, AssignmentStmt) and isinstance(st.target, Identifier):
                out.add(st.target.name)
            elif isinstance(st, IfStmt):
                out |= collect_reassigned(st.then) | collect_reassigned(st.else_ or [])
            elif isinstance(st, ForStmt):
                out |= collect_reassigned(st.body)
        return out

    def resolve(expr: Expression, aliases: dict[str, str]) -> str | None:
        if isinstance(expr, Identifier) and expr.name not in reassigned:
            return aliases.get(expr.name)
        return None

    def private_target(callee: Expression) -> MethodNode | None:
        if isinstance(callee, (PropertyAccessExpr, MemberExpr)):
            return privates.get(callee.property)
        if isinstance(callee, Identifier):
            return privates.get(callee.name)
        return None

    def must_params(m: MethodNode, stack: frozenset[str]) -> set[int]:
        if m.name in memo:
            return memo[m.name]
        if m.name in stack:
            return set()
        nonlocal reassigned
        aliases = {p.name: p.name for p in m.params if _is_preimage_type(p.type)}
        outer, reassigned = reassigned, collect_reassigned(m.body)
        done = walk_method(m.body, dict(aliases), stack | {m.name})
        reassigned = outer
        result = {i for i, p in enumerate(m.params) if p.name in aliases and p.name in done}
        memo[m.name] = result
        return result

    def expr_must(e: Expression | None, aliases: dict[str, str], stack: frozenset[str]) -> set[str]:
        if e is None:
            return set()
        if isinstance(e, CallExpr):
            out: set[str] = set()
            for a in e.args:
                out |= expr_must(a, aliases, stack)
            if isinstance(e.callee, MemberExpr):
                out |= expr_must(e.callee.object, aliases, stack)
            if isinstance(e.callee, Identifier) and e.callee.name == "checkPreimage":
                # R2-GK010-ASSERT: the call alone checks nothing; only an
                # asserted conjunct does (the ``assert`` branch below).
                return out
            if isinstance(e.callee, Identifier) and e.callee.name == "assert":
                for c in (_conjuncts(e.args[0]) if e.args else []):
                    if (isinstance(c, CallExpr) and isinstance(c.callee, Identifier)
                            and c.callee.name == "checkPreimage" and c.args):
                        origin = resolve(c.args[0], aliases)
                        if origin is not None:
                            out.add(origin)
                return out
            target = private_target(e.callee)
            if target is not None:
                for i in must_params(target, stack):
                    if i < len(e.args):
                        origin = resolve(e.args[i], aliases)
                        if origin is not None:
                            out.add(origin)
            return out
        if isinstance(e, BinaryExpr):
            if e.op in ("&&", "||"):
                return expr_must(e.left, aliases, stack)
            return expr_must(e.left, aliases, stack) | expr_must(e.right, aliases, stack)
        if isinstance(e, TernaryExpr):
            return expr_must(e.condition, aliases, stack) | (
                expr_must(e.consequent, aliases, stack) & expr_must(e.alternate, aliases, stack)
            )
        if isinstance(e, UnaryExpr):
            return expr_must(e.operand, aliases, stack)
        if isinstance(e, IndexAccessExpr):
            return expr_must(e.object, aliases, stack) | expr_must(e.index, aliases, stack)
        if isinstance(e, MemberExpr):
            return expr_must(e.object, aliases, stack)
        if isinstance(e, ArrayLiteralExpr):
            out = set()
            for el in e.elements:
                out |= expr_must(el, aliases, stack)
            return out
        return set()

    def walk_method(body: list[Statement], aliases: dict[str, str], stack: frozenset[str]) -> set[str]:
        """Intersect the checked sets of every ``return`` and of the
        fall-through end of a method body."""
        exits: list[set[str]] = []
        fall = walk(body, set(), aliases, stack, exits)
        if fall is not None:
            exits.append(fall)
        return set.intersection(*exits) if exits else set()

    def walk(
        stmts: list[Statement],
        done: set[str],
        aliases: dict[str, str],
        stack: frozenset[str],
        exits: list[set[str]],
    ) -> set[str] | None:
        """The parameters checked at the end of ``stmts``, or ``None`` when
        every path through ``stmts`` returns first. Each ``return`` records its
        own checked set in ``exits``."""
        done = set(done)
        for st in stmts or []:
            if isinstance(st, VariableDeclStmt):
                done |= expr_must(st.init, aliases, stack)
                origin = resolve(st.init, aliases) if st.init is not None else None
                if origin is not None:
                    aliases[st.name] = origin
                else:
                    aliases.pop(st.name, None)
            elif isinstance(st, AssignmentStmt):
                done |= expr_must(st.value, aliases, stack)
            elif isinstance(st, (ExpressionStmt,)):
                done |= expr_must(st.expr, aliases, stack)
            elif isinstance(st, ReturnStmt):
                exits.append(done | expr_must(st.value, aliases, stack))
                return None
            elif isinstance(st, IfStmt):
                done |= expr_must(st.condition, aliases, stack)
                then_done = walk(st.then, done, dict(aliases), stack, exits)
                else_done = walk(st.else_ or [], done, dict(aliases), stack, exits)
                if then_done is None and else_done is None:
                    return None
                if then_done is None:
                    done = else_done
                elif else_done is None:
                    done = then_done
                else:
                    done = then_done & else_done
            elif isinstance(st, ForStmt):
                # The body checks nothing for the code after the loop, but a
                # ``return`` inside it still ends a path.
                walk(st.body, done, dict(aliases), stack, exits)
        return done

    errors: list[Diagnostic] = []
    for m in contract.methods:
        if m.visibility != "public":
            continue
        tracked = [p.name for p in m.params if _is_preimage_type(p.type)]
        if not tracked:
            continue
        reassigned = collect_reassigned(m.body)
        done = walk_method(m.body, {n: n for n in tracked}, frozenset({m.name}))
        for name in tracked:
            if name not in done:
                errors.append(Diagnostic(
                    message=preimage_not_checked_message(m.name, name),
                    severity=Severity.ERROR,
                    loc=m.source_location,
                ))
    return errors


# ---------------------------------------------------------------------------
# D14: a preimage extractor reads only a CHECKED preimage
# ---------------------------------------------------------------------------

# The builtins that read a field out of a sighash preimage (argument 1).
PREIMAGE_EXTRACTORS = frozenset({
    "extractVersion", "extractHashPrevouts", "extractHashSequence", "extractOutpoint",
    "extractInputIndex", "extractScriptCode", "extractAmount", "extractSequence",
    "extractOutputHash", "extractOutputs", "extractLocktime", "extractSigHashType",
})


def unchecked_preimage_arg_message(fn: str) -> str:
    """The diagnostic every tier shares; ``fn`` is the extractor or private method."""
    return (
        f"{fn}() needs a checked SigHashPreimage: its argument must be a SigHashPreimage parameter "
        "(one a public method must assert with checkPreimage()) or the implicit txPreimage of a "
        "StatefulSmartContract; any other value is not bound to the spending transaction, so every "
        "field an extractor reads from it is unverified"
    )


def _collect_reassigned_names(stmts: list[Statement] | None) -> set[str]:
    out: set[str] = set()
    for st in stmts or []:
        if isinstance(st, AssignmentStmt) and isinstance(st.target, Identifier):
            out.add(st.target.name)
        elif isinstance(st, IfStmt):
            out |= _collect_reassigned_names(st.then) | _collect_reassigned_names(st.else_ or [])
        elif isinstance(st, ForStmt):
            out |= _collect_reassigned_names(st.body)
    return out


def check_extractors_read_checked_preimages(contract: ContractNode) -> list[Diagnostic]:
    """D14 (spec/type-system.md 4.3): a provenance rule on top of GK-GAP-010
    (the subtype rules let any ByteString stand where a SigHashPreimage is
    expected, so typing the extractor's parameter proves nothing). Inside a
    method a "checked preimage" is a SigHashPreimage parameter of that method
    (a public method's is asserted on every path by
    check_preimage_checked_on_every_path; a private method's is covered by the
    call-site rule), a local declared from one (GK-010's alias rule), or, in a
    StatefulSmartContract, the implicit txPreimage (``this.txPreimage`` /
    ``ctx.txPreimage``). A name assigned anywhere in the method never counts,
    and nothing in a constructor does. Every extractor's argument, and every
    argument passed to a private method's SigHashPreimage parameter, must be a
    checked preimage."""
    privates = {m.name: m for m in contract.methods if m.visibility != "public"}
    implicit = contract.parent_class == "StatefulSmartContract" and not any(
        p.name == "txPreimage" for p in contract.properties
    )
    errors: list[Diagnostic] = []

    for m in contract.methods:
        reassigned = _collect_reassigned_names(m.body)
        ctx_params = {
            p.name for p in m.params
            if isinstance(p.type, CustomType) and p.type.name == "StatefulContext"
        }

        def is_checked(e: Expression | None, checked: set[str]) -> bool:
            if isinstance(e, Identifier):
                return e.name in checked and e.name not in reassigned
            # The implicit preimage only where no parameter of this method
            # takes its name (reserved-name rules refuse one; never rely on that).
            if not implicit or any(p.name == "txPreimage" for p in m.params):
                return False
            if isinstance(e, PropertyAccessExpr):
                return e.property == "txPreimage"
            return (
                isinstance(e, MemberExpr) and e.property == "txPreimage"
                and isinstance(e.object, Identifier) and e.object.name in ctx_params
            )

        def report(fn: str) -> None:
            errors.append(Diagnostic(
                message=unchecked_preimage_arg_message(fn),
                severity=Severity.ERROR,
                loc=m.source_location,
            ))

        def visit_expr(e: Expression | None, checked: set[str]) -> None:
            if e is None:
                return
            if isinstance(e, CallExpr):
                callee = e.callee
                if isinstance(callee, Identifier) and callee.name in PREIMAGE_EXTRACTORS:
                    if not e.args or not is_checked(e.args[0], checked):
                        report(callee.name)
                else:
                    target = None
                    if isinstance(callee, (PropertyAccessExpr, MemberExpr)):
                        target = privates.get(callee.property)
                    elif isinstance(callee, Identifier):
                        target = privates.get(callee.name)
                    if target is not None and any(
                        _is_preimage_type(p.type) and (i >= len(e.args) or not is_checked(e.args[i], checked))
                        for i, p in enumerate(target.params)
                    ):
                        report(target.name)
                visit_expr(callee, checked)
                for a in e.args:
                    visit_expr(a, checked)
            elif isinstance(e, BinaryExpr):
                visit_expr(e.left, checked)
                visit_expr(e.right, checked)
            elif isinstance(e, (UnaryExpr, IncrementExpr, DecrementExpr)):
                visit_expr(e.operand, checked)
            elif isinstance(e, TernaryExpr):
                visit_expr(e.condition, checked)
                visit_expr(e.consequent, checked)
                visit_expr(e.alternate, checked)
            elif isinstance(e, MemberExpr):
                visit_expr(e.object, checked)
            elif isinstance(e, IndexAccessExpr):
                visit_expr(e.object, checked)
                visit_expr(e.index, checked)
            elif isinstance(e, ArrayLiteralExpr):
                for el in e.elements:
                    visit_expr(el, checked)

        def visit_stmts(stmts: list[Statement] | None, checked_in: set[str]) -> None:
            checked = set(checked_in)
            for st in stmts or []:
                if isinstance(st, VariableDeclStmt):
                    visit_expr(st.init, checked)
                    if st.init is not None and is_checked(st.init, checked) and st.name not in reassigned:
                        checked.add(st.name)
                    else:
                        checked.discard(st.name)
                elif isinstance(st, AssignmentStmt):
                    visit_expr(st.target, checked)
                    visit_expr(st.value, checked)
                elif isinstance(st, ExpressionStmt):
                    visit_expr(st.expr, checked)
                elif isinstance(st, ReturnStmt):
                    visit_expr(st.value, checked)
                elif isinstance(st, IfStmt):
                    visit_expr(st.condition, checked)
                    visit_stmts(st.then, checked)
                    visit_stmts(st.else_ or [], checked)
                elif isinstance(st, ForStmt):
                    loop = set(checked)
                    if st.init is not None:
                        visit_expr(st.init.init, loop)
                        loop.discard(st.init.name)
                    visit_expr(st.condition, loop)
                    if st.update is not None:
                        visit_stmts([st.update], loop)
                    visit_stmts(st.body, loop)

        visit_stmts(m.body, {p.name for p in m.params if _is_preimage_type(p.type)})
    return errors


# ---------------------------------------------------------------------------
# Built-in function signatures
# ---------------------------------------------------------------------------

@dataclass
class FuncSig:
    """Signature of a function: parameter types and return type."""

    params: list[str]
    return_type: str


# Builtins the Go tier implements and this one deliberately does not (R-258 /
# R-259). They belong to the proof-system families root CLAUDE.md scopes to the
# Go reference compiler, so their absence here is policy rather than a gap — but
# reporting them as "unknown function" told the author a real Runar builtin does
# not exist, which sends them looking for a typo or a missing import. The Java
# tier already names the policy for the families it skips; this is the same
# sentence.
#
# Keyed by builtin name, valued by the family to name in the diagnostic.
GO_ONLY_BUILTINS: dict[str, str] = {
    "assertGroth16WitnessAssisted": "BN254 + Groth16",
    "assertGroth16WitnessAssistedWithMSM": "BN254 + Groth16",
    "groth16PublicInput": "BN254 + Groth16",
    "bn254Pairing": "BN254 pairing",
    "bn254MultiPairing3": "BN254 pairing",
    "bn254MultiPairing4": "BN254 pairing",
    "merkleRootPoseidon2KB": "Poseidon2 Merkle",
    "verifySP1FRI": "SP1 FRI",
}

BUILTIN_FUNCTIONS: dict[str, FuncSig] = {
    "sha256":            FuncSig(params=["ByteString"], return_type="Sha256"),
    "ripemd160":         FuncSig(params=["ByteString"], return_type="Ripemd160"),
    "hash160":           FuncSig(params=["ByteString"], return_type="Ripemd160"),
    "hash256":           FuncSig(params=["ByteString"], return_type="Sha256"),
    "checkSig":          FuncSig(params=["Sig", "PubKey"], return_type="boolean"),
    "checkMultiSig":     FuncSig(params=["Sig[]", "PubKey[]"], return_type="boolean"),
    "assert":            FuncSig(params=["boolean"], return_type="void"),
    "len":               FuncSig(params=["ByteString"], return_type="bigint"),
    "cat":               FuncSig(params=["ByteString", "ByteString"], return_type="ByteString"),
    "substr":            FuncSig(params=["ByteString", "bigint", "bigint"], return_type="ByteString"),
    "num2bin":           FuncSig(params=["bigint", "bigint"], return_type="ByteString"),
    "bin2num":           FuncSig(params=["ByteString"], return_type="bigint"),
    "checkPreimage":     FuncSig(params=["SigHashPreimage"], return_type="boolean"),
    "verifyRabinSig":    FuncSig(params=["ByteString", "RabinSig", "ByteString", "RabinPubKey"], return_type="boolean"),
    "verifyWOTS":        FuncSig(params=["ByteString", "ByteString", "ByteString"], return_type="boolean"),
    "verifyWOTSPlus":    FuncSig(params=["ByteString", "ByteString", "ByteString"], return_type="boolean"),
    "verifySLHDSA_SHA2_128s": FuncSig(params=["ByteString", "ByteString", "ByteString"], return_type="boolean"),
    "verifySLHDSA_SHA2_128f": FuncSig(params=["ByteString", "ByteString", "ByteString"], return_type="boolean"),
    "verifySLHDSA_SHA2_192s": FuncSig(params=["ByteString", "ByteString", "ByteString"], return_type="boolean"),
    "verifySLHDSA_SHA2_192f": FuncSig(params=["ByteString", "ByteString", "ByteString"], return_type="boolean"),
    "verifySLHDSA_SHA2_256s": FuncSig(params=["ByteString", "ByteString", "ByteString"], return_type="boolean"),
    "verifySLHDSA_SHA2_256f": FuncSig(params=["ByteString", "ByteString", "ByteString"], return_type="boolean"),
    "ecAdd":              FuncSig(params=["Point", "Point"], return_type="Point"),
    "ecMul":              FuncSig(params=["Point", "bigint"], return_type="Point"),
    "ecMulGen":           FuncSig(params=["bigint"], return_type="Point"),
    "ecNegate":           FuncSig(params=["Point"], return_type="Point"),
    "ecOnCurve":          FuncSig(params=["Point"], return_type="boolean"),
    "ecModReduce":        FuncSig(params=["bigint", "bigint"], return_type="bigint"),
    "ecEncodeCompressed": FuncSig(params=["Point"], return_type="ByteString"),
    "ecMakePoint":        FuncSig(params=["bigint", "bigint"], return_type="Point"),
    "ecPointX":           FuncSig(params=["Point"], return_type="bigint"),
    "ecPointY":           FuncSig(params=["Point"], return_type="bigint"),
    # Elliptic curve operations (P-256 / NIST P-256 / secp256r1)
    "p256Add":              FuncSig(params=["P256Point", "P256Point"], return_type="P256Point"),
    "p256Mul":              FuncSig(params=["P256Point", "bigint"], return_type="P256Point"),
    "p256MulGen":           FuncSig(params=["bigint"], return_type="P256Point"),
    "p256Negate":           FuncSig(params=["P256Point"], return_type="P256Point"),
    "p256OnCurve":          FuncSig(params=["P256Point"], return_type="boolean"),
    "p256EncodeCompressed": FuncSig(params=["P256Point"], return_type="ByteString"),
    "verifyECDSA_P256":     FuncSig(params=["ByteString", "ByteString", "ByteString"], return_type="boolean"),
    # Elliptic curve operations (P-384 / NIST P-384 / secp384r1)
    "p384Add":              FuncSig(params=["P384Point", "P384Point"], return_type="P384Point"),
    "p384Mul":              FuncSig(params=["P384Point", "bigint"], return_type="P384Point"),
    "p384MulGen":           FuncSig(params=["bigint"], return_type="P384Point"),
    "p384Negate":           FuncSig(params=["P384Point"], return_type="P384Point"),
    "p384OnCurve":          FuncSig(params=["P384Point"], return_type="boolean"),
    "p384EncodeCompressed": FuncSig(params=["P384Point"], return_type="ByteString"),
    "verifyECDSA_P384":     FuncSig(params=["ByteString", "ByteString", "ByteString"], return_type="boolean"),
    "sha256Compress":    FuncSig(params=["ByteString", "ByteString"], return_type="ByteString"),
    "sha256Finalize":    FuncSig(params=["ByteString", "ByteString", "bigint"], return_type="ByteString"),
    "blake3Compress":    FuncSig(params=["ByteString", "ByteString"], return_type="ByteString"),
    "blake3Hash":        FuncSig(params=["ByteString"], return_type="ByteString"),
    "bbFieldAdd":        FuncSig(params=["bigint", "bigint"], return_type="bigint"),
    "bbFieldSub":        FuncSig(params=["bigint", "bigint"], return_type="bigint"),
    "bbFieldMul":        FuncSig(params=["bigint", "bigint"], return_type="bigint"),
    "bbFieldInv":        FuncSig(params=["bigint"], return_type="bigint"),
    "bbExt4Mul0":        FuncSig(params=["bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint"], return_type="bigint"),
    "bbExt4Mul1":        FuncSig(params=["bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint"], return_type="bigint"),
    "bbExt4Mul2":        FuncSig(params=["bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint"], return_type="bigint"),
    "bbExt4Mul3":        FuncSig(params=["bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint"], return_type="bigint"),
    "bbExt4Inv0":        FuncSig(params=["bigint", "bigint", "bigint", "bigint"], return_type="bigint"),
    "bbExt4Inv1":        FuncSig(params=["bigint", "bigint", "bigint", "bigint"], return_type="bigint"),
    "bbExt4Inv2":        FuncSig(params=["bigint", "bigint", "bigint", "bigint"], return_type="bigint"),
    "bbExt4Inv3":        FuncSig(params=["bigint", "bigint", "bigint", "bigint"], return_type="bigint"),
    # KoalaBear field arithmetic (p = 2130706433)
    "kbFieldAdd":        FuncSig(params=["bigint", "bigint"], return_type="bigint"),
    "kbFieldSub":        FuncSig(params=["bigint", "bigint"], return_type="bigint"),
    "kbFieldMul":        FuncSig(params=["bigint", "bigint"], return_type="bigint"),
    "kbFieldInv":        FuncSig(params=["bigint"], return_type="bigint"),
    # KoalaBear quartic extension field (W = 3)
    "kbExt4Mul0":        FuncSig(params=["bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint"], return_type="bigint"),
    "kbExt4Mul1":        FuncSig(params=["bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint"], return_type="bigint"),
    "kbExt4Mul2":        FuncSig(params=["bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint"], return_type="bigint"),
    "kbExt4Mul3":        FuncSig(params=["bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint"], return_type="bigint"),
    "kbExt4Inv0":        FuncSig(params=["bigint", "bigint", "bigint", "bigint"], return_type="bigint"),
    "kbExt4Inv1":        FuncSig(params=["bigint", "bigint", "bigint", "bigint"], return_type="bigint"),
    "kbExt4Inv2":        FuncSig(params=["bigint", "bigint", "bigint", "bigint"], return_type="bigint"),
    "kbExt4Inv3":        FuncSig(params=["bigint", "bigint", "bigint", "bigint"], return_type="bigint"),
    # BN254 field arithmetic
    "bn254FieldAdd":     FuncSig(params=["bigint", "bigint"], return_type="bigint"),
    "bn254FieldSub":     FuncSig(params=["bigint", "bigint"], return_type="bigint"),
    "bn254FieldMul":     FuncSig(params=["bigint", "bigint"], return_type="bigint"),
    "bn254FieldInv":     FuncSig(params=["bigint"], return_type="bigint"),
    "bn254FieldNeg":     FuncSig(params=["bigint"], return_type="bigint"),
    # BN254 G1 curve operations
    "bn254G1Add":        FuncSig(params=["Point", "Point"], return_type="Point"),
    "bn254G1ScalarMul":  FuncSig(params=["Point", "bigint"], return_type="Point"),
    "bn254G1Negate":     FuncSig(params=["Point"], return_type="Point"),
    "bn254G1OnCurve":    FuncSig(params=["Point"], return_type="boolean"),
    "merkleRootSha256":  FuncSig(params=["ByteString", "ByteString", "bigint", "bigint"], return_type="ByteString"),
    "merkleRootHash256": FuncSig(params=["ByteString", "ByteString", "bigint", "bigint"], return_type="ByteString"),
    "abs":               FuncSig(params=["bigint"], return_type="bigint"),
    "min":               FuncSig(params=["bigint", "bigint"], return_type="bigint"),
    "max":               FuncSig(params=["bigint", "bigint"], return_type="bigint"),
    "within":            FuncSig(params=["bigint", "bigint", "bigint"], return_type="boolean"),
    "safediv":           FuncSig(params=["bigint", "bigint"], return_type="bigint"),
    "safemod":           FuncSig(params=["bigint", "bigint"], return_type="bigint"),
    "clamp":             FuncSig(params=["bigint", "bigint", "bigint"], return_type="bigint"),
    "sign":              FuncSig(params=["bigint"], return_type="bigint"),
    "pow":               FuncSig(params=["bigint", "bigint"], return_type="bigint"),
    "mulDiv":            FuncSig(params=["bigint", "bigint", "bigint"], return_type="bigint"),
    "percentOf":         FuncSig(params=["bigint", "bigint"], return_type="bigint"),
    "sqrt":              FuncSig(params=["bigint"], return_type="bigint"),
    "gcd":               FuncSig(params=["bigint", "bigint"], return_type="bigint"),
    "divmod":            FuncSig(params=["bigint", "bigint"], return_type="bigint"),
    "log2":              FuncSig(params=["bigint"], return_type="bigint"),
    "bool":              FuncSig(params=["bigint"], return_type="boolean"),
    "reverseBytes":      FuncSig(params=["ByteString"], return_type="ByteString"),
    "left":              FuncSig(params=["ByteString", "bigint"], return_type="ByteString"),
    "right":             FuncSig(params=["ByteString", "bigint"], return_type="ByteString"),
    "int2str":           FuncSig(params=["bigint", "bigint"], return_type="ByteString"),
    "toByteString":      FuncSig(params=["ByteString"], return_type="ByteString"),
    "exit":              FuncSig(params=["boolean"], return_type="void"),
    "pack":              FuncSig(params=["bigint"], return_type="ByteString"),
    "unpack":            FuncSig(params=["ByteString"], return_type="bigint"),
    "extractVersion":       FuncSig(params=["SigHashPreimage"], return_type="bigint"),
    "extractHashPrevouts":  FuncSig(params=["SigHashPreimage"], return_type="Sha256"),
    "extractHashSequence":  FuncSig(params=["SigHashPreimage"], return_type="Sha256"),
    "extractOutpoint":      FuncSig(params=["SigHashPreimage"], return_type="ByteString"),
    "extractInputIndex":    FuncSig(params=["SigHashPreimage"], return_type="bigint"),
    "extractScriptCode":    FuncSig(params=["SigHashPreimage"], return_type="ByteString"),
    "extractAmount":        FuncSig(params=["SigHashPreimage"], return_type="bigint"),
    "extractSequence":      FuncSig(params=["SigHashPreimage"], return_type="bigint"),
    "extractOutputHash":    FuncSig(params=["SigHashPreimage"], return_type="Sha256"),
    "extractOutputs":       FuncSig(params=["SigHashPreimage"], return_type="Sha256"),
    "extractLocktime":      FuncSig(params=["SigHashPreimage"], return_type="bigint"),
    "extractSigHashType":   FuncSig(params=["SigHashPreimage"], return_type="bigint"),
    "split":                FuncSig(params=["ByteString", "bigint"], return_type="ByteString"),
    "buildChangeOutput":    FuncSig(params=["ByteString", "bigint"], return_type="ByteString"),
    # Intent sub-covenant intrinsics (BSVM Phase 13). Witness-bridge wrappers
    # that compile down to standard primitives + auto-injected method params.
    # See docs/cross-covenant-pattern.md.
    #
    # First arg of extractPrevOutputScript / requireOutputP2PKH MUST be an
    # integer literal — enforced as a special case in _check_call_args.
    "extractPrevOutputScript": FuncSig(params=["bigint", "ByteString"], return_type="ByteString"),
    "requireOutputP2PKH":      FuncSig(params=["bigint", "ByteString", "bigint"], return_type="void"),
    "currentBlockHeight":      FuncSig(params=[], return_type="bigint"),
    # F-024 (R14): read-only view of the auto-injected ``_newAmount`` -- the
    # satoshis of the default single-output state continuation.
    "continuationAmount":      FuncSig(params=[], return_type="bigint"),
}

# F-024 (R14): the one diagnostic every tier emits for a write to continuationAmount().
CONTINUATION_AMOUNT_READ_ONLY = "continuationAmount() is read-only and cannot be assigned"

# F-0034: the one diagnostic every tier emits for a write to a non-lvalue.
INVALID_ASSIGNMENT_TARGET = (
    "Invalid assignment target: only a local variable, a parameter, a contract property "
    "or an element of a FixedArray property can be assigned."
)


# ---------------------------------------------------------------------------
# Subtyping
# ---------------------------------------------------------------------------

_BYTESTRING_SUBTYPES: frozenset[str] = frozenset({
    "ByteString",
    "PubKey",
    "Sig",
    "Sha256",
    "Ripemd160",
    "Addr",
    "SigHashPreimage",
    "Point",
    "P256Point",
    "P384Point",
})

# Names that are legal without being a local, a builtin or a property: the
# `SigHash` namespace object and the three secp256k1 constants from runar-lang.
# Every frontend hands them to the typechecker as bare identifiers. They used to
# be carried by the "<unknown>" fall-through; once that fall-through raises they
# have to be listed, exactly as the TS reference tier lists them in
# KNOWN_GLOBALS.
KNOWN_GLOBALS: dict[str, str] = {
    "SigHash": "<namespace>",
    "EC_P": "bigint",
    "EC_N": "bigint",
    "EC_G": "Point",
}

_BIGINT_SUBTYPES: frozenset[str] = frozenset({
    "bigint",
    "RabinSig",
    "RabinPubKey",
})


def is_subtype(actual: str, expected: str) -> bool:
    """Return True if a value of type *actual* may be used where *expected* is
    required.

    The port of ``isSubtype`` in
    ``packages/runar-compiler/src/passes/03-typecheck.ts``; it must stay
    clause-for-clause identical to it.

    N-104: this tier used to carry only the ``subtype -> base`` direction of
    each family, so assignment inside a family worked one way and not the
    other -- ``const b: ByteString = pkh`` compiled and ``const h: Sha256 =
    pkh`` did not, while the reference tier accepted both. Measured as a full
    bidirectional matrix over every ordered pair of family members in all seven
    tiers, 85 of 196 cells disagreed. The asymmetry was already known to be
    wrong at the callsites that tripped over it -- this module used to carry a
    private ``_output_state_value_matches`` that re-added the missing clauses
    just for ``addOutput``'s state values, and four tiers had independently
    grown the same patch. The general predicate carries them now, and the
    patches are gone.

    Cross-family moves (a ByteString into a bigint slot or the reverse) are
    still refused, in every tier; that is what ``conformance/negatives``
    N02/N16/N17/N19/N21 pin.
    """
    if actual == expected:
        return True
    # <inferred> and <unknown> are compatible with anything
    if actual in ("<inferred>", "<unknown>"):
        return True
    if expected in ("<inferred>", "<unknown>"):
        return True
    # ByteString subtypes. BIDIRECTIONAL, and both-in-family -- an Addr value
    # satisfies a Ripemd160 slot and vice versa.
    if expected == "ByteString" and actual in _BYTESTRING_SUBTYPES:
        return True
    if actual == "ByteString" and expected in _BYTESTRING_SUBTYPES:
        return True
    if actual in _BYTESTRING_SUBTYPES and expected in _BYTESTRING_SUBTYPES:
        return True
    # bigint subtypes -- same shape.
    if expected == "bigint" and actual in _BIGINT_SUBTYPES:
        return True
    if actual == "bigint" and expected in _BIGINT_SUBTYPES:
        return True
    if actual in _BIGINT_SUBTYPES and expected in _BIGINT_SUBTYPES:
        return True
    if expected.endswith("[]") and actual.endswith("[]"):
        return is_subtype(actual[:-2], expected[:-2])
    return False


def _expanded_state_slots(properties) -> list[tuple[str, object]]:
    """The mutable state as ``addOutput`` sees it: one ``(name, type)`` entry per
    value the state continuation carries.

    N-107: ``expand_fixed_arrays`` (pass 3b) runs after the typechecker and
    splits a FixedArray property into one scalar sibling per element, so the
    DECLARED property list is not the emitted state. The flattening mirrors that
    pass's own naming (``<root>__<i>``, recursing through nested arrays) so a
    diagnostic names the synthetic property the next pass will create.

    A non-positive length is already a parse/validate error; the property is
    kept whole in that case so this rule never fires on a contract that is going
    to be rejected for a better reason.
    """
    slots: list[tuple[str, object]] = []

    def push(name: str, t) -> None:
        if isinstance(t, FixedArrayType) and t.length > 0:
            for i in range(t.length):
                push(f"{name}__{i}", t.element)
            return
        slots.append((name, t))

    for p in properties:
        if not p.readonly:
            push(p.name, p.type)
    return slots


def is_bigint_family(t: str) -> bool:
    """Return True if *t* belongs to the bigint type family."""
    return t in _BIGINT_SUBTYPES


def is_byte_family(t: str) -> bool:
    """Return True if *t* belongs to the ByteString type family.

    Public (no leading underscore) because ``expand_fixed_arrays`` needs the
    question answered for N-133 and must not keep a second copy of the list.
    """
    return t in _BYTESTRING_SUBTYPES


# ---------------------------------------------------------------------------
# Type environment
# ---------------------------------------------------------------------------

# A pass types the locals assigned so far, so only a copy that comes before
# the assignment costs another. The cap keeps checking linear in source size.
_MAX_TYPING_PASSES = 16


class _TypeEnv:
    """Scoped type environment with push/pop semantics."""

    def __init__(self, learned: dict[int, str] | None = None) -> None:
        self._scopes: list[dict[str, str]] = [{}]
        # Per scope: the empty-array declarations, by ordinal in the body.
        self._ordinals: list[dict[str, int]] = [{}]
        self._next_ordinal = 0
        # The type a later assignment gave each ordinal.
        self.learned: dict[int, str] = {} if learned is None else learned

    def declare(self, name: str, init_type: str) -> None:
        """A declaration with no annotation. An empty array takes the type an
        earlier pass saw assigned to it. Every declaration takes an ordinal, so
        that what one initializer types as does not renumber the others."""
        ordinal = self._next_ordinal
        self._next_ordinal += 1
        if init_type != "<unknown>[]":
            self.define(name, init_type)
            return
        self.define(name, self.learned.get(ordinal, init_type))
        self._ordinals[-1][name] = ordinal

    def push_scope(self) -> None:
        self._scopes.append({})
        self._ordinals.append({})

    def pop_scope(self) -> None:
        if self._scopes:
            self._scopes.pop()
            self._ordinals.pop()

    def define(self, name: str, typ: str) -> None:
        self._scopes[-1][name] = typ
        self._ordinals[-1].pop(name, None)

    def lookup(self, name: str) -> tuple[str, bool]:
        for scope in reversed(self._scopes):
            if name in scope:
                return scope[name], True
        return "", False

    def update(self, name: str, typ: str) -> None:
        """Retype ``name`` in the scope that binds it."""
        i = self.scope_index_of(name)
        if i >= 0:
            self._scopes[i][name] = typ
            if name in self._ordinals[i]:
                self.learned[self._ordinals[i][name]] = typ

    def scope_index_of(self, name: str) -> int:
        """Index of the innermost scope binding ``name``, or -1 if none does."""
        for i in range(len(self._scopes) - 1, -1, -1):
            if name in self._scopes[i]:
                return i
        return -1

    @property
    def depth(self) -> int:
        """Index the next ``push_scope()`` will occupy."""
        return len(self._scopes)


def _loop_may_run_twice(stmt: ForStmt) -> bool:
    """F-110: whether a for-statement may execute its body two or more times.
    Mirrors the trip count ``_extract_loop_shape`` (anf_lower) unrolls; a shape
    it cannot resolve is refused elsewhere and is treated as repeating here."""
    def literal(e) -> int | None:
        if isinstance(e, BigIntLiteral):
            return e.value
        if isinstance(e, UnaryExpr) and e.op == "-":
            inner = literal(e.operand)
            return None if inner is None else -inner
        return None

    init = stmt.init.init if isinstance(stmt.init, VariableDeclStmt) else None
    start = literal(init) if init is not None else None
    cond = stmt.condition
    if start is None or not isinstance(cond, BinaryExpr):
        return True
    bound = literal(cond.right)
    if bound is None:
        return True
    if cond.op == "<":
        count = bound - start
    elif cond.op == "<=":
        count = bound - start + 1
    elif cond.op == ">":
        count = start - bound
    elif cond.op == ">=":
        count = start - bound + 1
    else:
        return True
    return count >= 2


# ---------------------------------------------------------------------------
# Affine types
# ---------------------------------------------------------------------------

_AFFINE_TYPES: frozenset[str] = frozenset({"Sig", "SigHashPreimage"})

_CONSUMING_FUNCTIONS: dict[str, list[int]] = {
    "checkSig":      [0],
    "checkMultiSig": [0],
    "checkPreimage": [0],
}


# ---------------------------------------------------------------------------
# Type checker
# ---------------------------------------------------------------------------

def _consumed_param_summary(
    contract: ContractNode,
    inferred_returns: dict | None = None,
) -> dict[str, tuple[list[int], list[str]]]:
    """N-109: run the affine checker over each method body with throwaway
    diagnostics and record which parameters (and, N-288, which ``prop:<name>``
    property origins) end up consumed. Reusing the
    checker inherits alias, if-arm and loop handling. Consumption only grows as
    summaries grow, so iterating until no entry changes terminates, also for
    recursive call graphs (refused separately by the validator). Mirrors
    ``consumedParamSummary`` in the TS reference 03-typecheck.ts."""
    summary: dict[str, tuple[list[int], list[str]]] = {
        m.name: ([], []) for m in contract.methods
    }
    changed = True
    while changed:
        changed = False
        for method in contract.methods:
            scratch = _TypeChecker(contract)
            if inferred_returns is not None:
                # D12 FE-F4: share the return-type memo (else every scratch
                # re-infers each helper chain: polynomial in its length).
                scratch._inferred_returns = inferred_returns
            scratch._consumed_params = summary
            consumed = scratch._consumed_param_indices(method)
            prev = summary[method.name]
            if len(consumed[0]) != len(prev[0]) or len(consumed[1]) != len(prev[1]):
                summary[method.name] = consumed
                changed = True
    return summary


def _bare_this_as_property(expr: Expression) -> Expression:
    """F-0254: a member read of the name ``this`` as the property access it
    denotes. On surfaces whose receiver is spelled differently, a scalar
    ``this.x`` is a MemberExpr, yet lowering reads the same property, so the
    affine rule must see one origin for both spellings."""
    if (
        isinstance(expr, MemberExpr)
        and isinstance(expr.object, Identifier)
        and expr.object.name == "this"
    ):
        return PropertyAccessExpr(property=expr.property)
    return expr


class _TypeChecker:
    def __init__(self, contract: ContractNode) -> None:
        self.contract = contract
        self.errors: list[Diagnostic] = []
        self.prop_types: dict[str, str] = {}
        self.method_sigs: dict[str, FuncSig] = {}
        # Origin keys of affine values consumed in the current scope.
        # 2026-04-30 audit finding F6.
        self.consumed_values: dict[str, bool] = {}
        # Maps a local variable name to the canonical affine origins
        # it aliases. Populated when a VariableDeclStmt of affine
        # type is initialized from another affine origin, and (F-0129)
        # when any local's initializer carries affine origins:
        # `const b: ByteString = sig`, `c ? sig : sig2`, `[sig, sig2]`.
        # A key may repeat (an array literal naming one Sig twice).
        self.affine_aliases: dict[str, list[str]] = {}
        # F-110: for every enclosing loop that may run two or more times, the
        # env scope index its init/body bindings live at (innermost last). A
        # bounded loop is unrolled ``count`` times, so consuming an affine
        # value bound below the innermost index happens once per iteration.
        self._repeating_loop_scopes: list[int] = []
        self._current_method_loc: SourceLocation | None = None
        self._current_stmt_loc: SourceLocation | None = None
        # Lazily computed side-effect summary (F-075).
        self._side_effects: dict[str, MethodEffects] | None = None
        # N-109: for every contract method, the indices of the parameters it
        # consumes (directly or through further helper calls). Private helpers
        # are inlined, so a call consumes the arguments at those positions.
        # N-288: each entry also carries the ``prop:<name>`` origins the
        # method consumes, which a call consumes in the caller.
        # Computed lazily by _consumed_param_summary.
        self._consumed_params: dict[str, tuple[list[int], list[str]]] | None = None

        for prop in contract.properties:
            self.prop_types[prop.name] = _type_node_to_string(prop.type)

        # For StatefulSmartContract, add the implicit txPreimage property
        if contract.parent_class == "StatefulSmartContract":
            self.prop_types["txPreimage"] = "SigHashPreimage"

        # D12 FE-F4: inferred return types of undeclared private methods,
        # shared with every scratch checker spawned for this contract.
        self._inferred_returns: dict[str, str] = {}
        # Types of the ``return`` values seen while checking (FE-F4 inference).
        self._return_type_sink: list[str] | None = None
        # Types of the ``return`` values of the method being checked (FE-F4).
        self._current_return_types: list[str] = []
        # The method being checked (its declared return type is enforced).
        self._current_method: MethodNode | None = None

        for method in contract.methods:
            params = [_type_node_to_string(p.type) for p in method.params]
            if method.visibility == "public":
                self.method_sigs[method.name] = FuncSig(params=params, return_type="void")
            else:
                # D12 FE-F4: resolved on first use (the declared type, else
                # inferred from the body with the full environment), so a
                # helper defined after its caller is still typed.
                self.method_sigs[method.name] = _MethodSig(self, method, params)

    def method_return_type(self, method: MethodNode) -> str:
        """D12 FE-F4: what a call of private method *method* evaluates to.

        A declared return type is authoritative (``_check_statement`` enforces
        it on every ``return``). Without one (Ruby has no syntax for it; other
        surfaces may omit it) the body is type-checked by a scratch checker with
        the real parameter environment and the types of its ``return`` values
        are unified. Values that do not unify, and a helper reached again while
        its own type is being inferred, are ``<unknown>``: every operator whose
        lowering depends on the type then refuses to compile instead of
        guessing. Mirrors ``methodReturnType`` in 03-typecheck.ts.
        """
        if method.return_type is not None:
            return _type_node_to_string(method.return_type)
        memo = self._inferred_returns
        known = memo.get(method.name)
        if known is not None:
            return known
        memo[method.name] = "<unknown>"  # recursion guard; the validator refuses recursion
        scratch = _TypeChecker(self.contract)
        scratch._inferred_returns = memo
        scratch._side_effects = self._side_effects
        # D12 FE-F4: an inference scratch checker's diagnostics are discarded, so it does no affine-consumption bookkeeping (an empty summary): computing the consumption summary from inside an inference would read the in-progress recursion guard of the helper being inferred and memoize '<unknown>' for its callers.
        scratch._consumed_params = {}
        scratch._return_type_sink = []
        scratch.check_method(method)
        inferred = _unify_return_types(scratch._return_type_sink)
        memo[method.name] = inferred
        return inferred

    def _refuse_bare_property_write(self, target, env) -> None:
        """F-0030: a write whose target is a bare identifier that names no local
        and no parameter but does name a contract property (``count =
        this.count + 1n``, a forgotten ``this.``). Reading such a name resolves
        to the property, so the statement used to type as a property write,
        while ANF lowering bound a fresh local and emitted no update_prop: the
        write and, when it was the method's only one, the whole state
        continuation were dropped. A name that is not a property either is
        refused by the identifier arm ("Undefined variable"). ``_`` is the
        discard target."""
        if not isinstance(target, Identifier) or target.name == "_":
            return
        _, declared = env.lookup(target.name)
        if declared or target.name not in self.prop_types:
            return
        self._add_error(
            f"Assignment to undeclared variable '{target.name}': it is a contract property, "
            f"not a local variable or parameter. Write the property with its qualified name "
            f"(this.{target.name})."
        )

    def _refuse_non_lvalue_write(self, target) -> None:
        """F-0034: a write (``=``, ``op=``, ``++``, ``--``) whose target is not
        something that can be written. ANF lowering writes exactly three target
        kinds: a local or parameter (Identifier), a contract property
        (PropertyAccessExpr) and a FixedArray property element
        (IndexAccessExpr, whose root the validator checks). Every other target
        -- a ternary, an array pattern, a call, an arithmetic expression, a
        literal, a member chain -- was lowered as a READ of the target, so the
        write and, when it was the method's only one, the whole state
        continuation were dropped. A write to continuationAmount() keeps its
        own F-024 diagnostic.

        An index chain is an element only while it stays inside the root
        property's declared FixedArray nesting: ``this.arr[i][0n] = v`` on a
        1-D ``arr`` indexes a bigint, which is not an lvalue, and was lowered
        as a read the same way. A byte ``b[i]`` of a ByteString is not an
        lvalue either (F-1420). For ``=`` and ``op=`` the validator refuses
        every root that is not a FixedArray property first (N-002); ``++`` and
        ``--`` are refused here."""
        if isinstance(target, IndexAccessExpr):
            depth = 0
            root = target
            while isinstance(root, IndexAccessExpr):
                depth += 1
                root = root.object
            typ = self.prop_types.get(root.property, "") if isinstance(root, PropertyAccessExpr) else ""
            nesting = 0
            while typ.endswith("[]"):
                nesting += 1
                typ = typ[:-2]
            if nesting == 0 or depth > nesting:
                self._add_error(INVALID_ASSIGNMENT_TARGET)
            return
        if isinstance(target, (Identifier, PropertyAccessExpr)):
            return
        if (isinstance(target, CallExpr) and isinstance(target.callee, Identifier)
                and target.callee.name == "continuationAmount"):
            return
        self._add_error(INVALID_ASSIGNMENT_TARGET)

    def _refuse_continuation_amount_write(self, target) -> None:
        """F-024 (R14): ``continuationAmount()`` is a read-only view of the
        auto-injected ``_newAmount``. Without this check an assignment to it
        would lower as a plain read and silently drop the write."""
        if (isinstance(target, CallExpr) and isinstance(target.callee, Identifier)
                and target.callee.name == "continuationAmount"):
            self._add_error(CONTINUATION_AMOUNT_READ_ONLY)

    def _add_error(self, msg: str, at: Expression | None = None) -> None:
        # N-321: a message may echo user-written type text of any length; cap it.
        if len(msg) > MAX_DIAGNOSTIC_CHARS:
            msg = f"{msg[:MAX_DIAGNOSTIC_CHARS]}...({len(msg) - MAX_DIAGNOSTIC_CHARS} more bytes elided)"
        # N-463: an error about an expression is anchored at that expression,
        # as in TS, when its position is known (every surface parser records
        # it); otherwise at the statement, then the method, as before.
        loc = _expr_loc(at) if at is not None else None
        if loc is None:
            loc = self._current_stmt_loc if self._current_stmt_loc is not None else self._current_method_loc
        self.errors.append(Diagnostic(message=msg, severity=Severity.ERROR, loc=loc))

    def _add_operand_error(self, msg: str, operand: Expression) -> None:
        # N-472: an operand type error is anchored at the operand with no
        # fallback, as TS does with ``operand.sourceLocation``. A bigint or
        # boolean literal carries no location in any TS parser, so the
        # diagnostic prints none rather than the statement. Any other operand
        # without a recorded position (a surface that does not record it)
        # keeps ``_add_error``'s statement anchor.
        if _expr_loc(operand) is None and isinstance(operand, (BigIntLiteral, BoolLiteral)):
            if len(msg) > MAX_DIAGNOSTIC_CHARS:
                msg = f"{msg[:MAX_DIAGNOSTIC_CHARS]}...({len(msg) - MAX_DIAGNOSTIC_CHARS} more bytes elided)"
            self.errors.append(Diagnostic(message=msg, severity=Severity.ERROR, loc=None))
            return
        self._add_error(msg, operand)

    def check_property_initializers(self) -> None:
        """N-234: a scalar property initializer whose literal type does not
        match the declared property type compiled without complaint on
        every tier (``readonly x: bigint = toByteString('ab')`` emitted a
        locking script that pushes a byte string where the contract's own
        arithmetic expects a script NUMBER). The validator only checks that
        an initializer IS a literal of one of the three families, never
        that it is a literal OF THE DECLARED TYPE. FixedArray properties
        are skipped here: their element-type check already lives in
        expand_fixed_arrays.py (N-133), which runs on the expanded array
        elements, not the whole-array initializer this pass sees. Mirrors
        the TS reference's method of the same name in 03-typecheck.ts.
        """
        for prop in self.contract.properties:
            if prop.initializer is None:
                continue
            if isinstance(prop.type, FixedArrayType):
                continue
            init_type = _infer_expr_type_static(prop.initializer)
            if init_type == "<unknown>":
                continue
            declared_type = _type_node_to_string(prop.type)
            if not is_subtype(init_type, declared_type):
                self._current_method_loc = prop.source_location
                self._add_error(
                    f"type '{init_type}' is not assignable to type '{declared_type}'"
                )

    def check_constructor(self) -> None:
        ctor = self.contract.constructor
        env = _TypeEnv()

        # Set current method location for diagnostics
        self._current_method_loc = ctor.source_location

        # Reset affine tracking
        self.consumed_values = {}
        self.affine_aliases = {}

        for param in ctor.params:
            env.define(param.name, _type_node_to_string(param.type))
        for prop in self.contract.properties:
            env.define(prop.name, _type_node_to_string(prop.type))

        self._current_method = None
        self._check_statements(ctor.body, env)

    def _method_effects(self, name: str) -> MethodEffects:
        """The named method's effects, following private helpers (F-075)."""
        if self._side_effects is None:
            self._side_effects = compute_side_effect_summary(self.contract)
        return self._side_effects.get(name) or MethodEffects()

    def check_method(self, method: MethodNode) -> None:
        self._current_method = method

        # Set current method location for diagnostics
        self._current_method_loc = method.source_location

        # `let p = []` takes its element type from a later assignment. A use may
        # come before that assignment in the text and after it at run time (a loop),
        # so the body is checked again with the types the pass learned, until it
        # learns none. Loops are not re-checked on their own: that is exponential
        # in their nesting depth.
        learned: dict[int, str] = {}
        error_count = len(self.errors)
        sink_count = len(self._return_type_sink or [])
        for typing_pass in itertools.count(1):
            known = len(learned)
            env = _TypeEnv(learned)

            # Reset affine tracking
            self.consumed_values = {}
            self.affine_aliases = {}

            for param in method.params:
                env.define(param.name, _type_node_to_string(param.type))

            self._current_return_types = []
            self._check_statements(method.body, env)
            if len(learned) == known:
                break
            if typing_pass == _MAX_TYPING_PASSES:
                self.errors.append(Diagnostic(
                    message=f"Method '{method.name}': too many empty arrays are copied before they are assigned; assign each before it is copied",
                    severity=Severity.ERROR,
                    loc=method.source_location,
                ))
                break
            del self.errors[error_count:]
            if self._return_type_sink is not None:
                del self._return_type_sink[sink_count:]

        # D12 FE-F4: an undeclared private return type is inferred by unifying
        # the returned values. Values that do not unify used to be typed by
        # the FIRST return; now the call would be "<unknown>", which assert /
        # if still accept. Refuse it here.
        if method.visibility == "private" and method.return_type is None:
            seen = self._current_return_types
            if seen and "<unknown>" not in seen and _unify_return_types(seen) == "<unknown>":
                self.errors.append(Diagnostic(
                    message=incompatible_return_types_message(method.name, list(dict.fromkeys(seen))),
                    severity=Severity.ERROR,
                    loc=method.source_location,
                ))

        # N-511: a private method that declares a non-void return type, or that
        # declares none but returns a non-void value on some path, must return
        # a value on every path (rule: _returns_on_every_path).
        if method.visibility == "private":
            missing = _has_bare_return(method.body) or not _returns_on_every_path(method.body)
            if method.return_type is not None:
                declared = _type_node_to_string(method.return_type)
                if declared != "void" and missing:
                    self.errors.append(Diagnostic(
                        message=missing_return_message(method.name, declared),
                        severity=Severity.ERROR,
                        loc=method.source_location,
                    ))
            elif missing and any(t != "void" for t in self._current_return_types):
                self.errors.append(Diagnostic(
                    message=undeclared_missing_return_message(method.name),
                    severity=Severity.ERROR,
                    loc=method.source_location,
                ))

        # F-0040: in a private method, a `return` must be in tail position.
        if method.visibility == "private":
            for ret in _non_tail_returns(method.body):
                self.errors.append(Diagnostic(
                    message=non_tail_return_message(method.name),
                    severity=Severity.ERROR,
                    loc=ret.source_location,
                ))

        # Crit-3 — reject mixing requireOutputP2PKH with addDataOutput in the
        # same method body. The intrinsic's compile-time output-offset
        # computation assumes a fixed 34-byte stride per output, which is
        # silently wrong when an OP_RETURN output (variable length) precedes
        # the indexed P2PKH output. Caller would get a runtime
        # OP_EQUALVERIFY failure only if the specific output index is
        # exercised — attackers could route the bond P2PKH through an
        # unmatched index. v1 forbids the mix; v2 may relax with a
        # variable-stride decoder.
        #
        # F-075: all three guards here read the method's effects from
        # compute_side_effect_summary, which follows the private-helper call
        # graph — the same analysis ANF lowering injects the continuation from,
        # and ANF lowering inlines private helpers. A body-local walk let a
        # developer disable every guard by moving the triggering call into a
        # helper.
        effects = self._method_effects(method.name)
        has_require_p2pkh = effects.calls_require_output_p2pkh
        has_add_data_output = effects.has_data_output
        if has_require_p2pkh and has_add_data_output:
            self._add_error(
                f"method '{method.name}' mixes requireOutputP2PKH() with addDataOutput() — "
                "v1 of the intrinsic assumes a fixed 34-byte output stride and "
                "variable-length OP_RETURN outputs break the offset computation; "
                "split the addDataOutput call into a separate method"
            )

        # Reject requireOutputP2PKH(0) in a method whose implicit single-output
        # state continuation ALSO claims output 0. A StatefulSmartContract
        # method that mutates state but uses no this.addOutput()/addRawOutput()
        # re-creates the contract's own (large codePart) script at output 0;
        # requiring output 0 to also be a 34-byte P2PKH is impossible
        # (codePart >= 253 bytes forces a 3-byte CompactSize length prefix,
        # never the P2PKH template's 0x19), so the contract is PERMANENTLY
        # unspendable. The terminal case (no state mutation -> no continuation)
        # stays valid.
        #
        # R-300: "addOutput/addRawOutput layouts are left to the developer" used
        # to finish that sentence, and it was wrong -- no layout the developer
        # can pick makes the offsets work. this.addOutput(...) writes the
        # continuation (codePart plus serialised state, hundreds of bytes) at
        # output 0, so outputIndex*34 lands INSIDE that script for every index.
        # addRawOutput's length is a runtime value, so the stride cannot be
        # proven there either. See
        # conformance/negatives/N34-p2pkh-index-with-state-output.runar.ts.
        if self.contract.parent_class == "StatefulSmartContract":
            if has_require_p2pkh and effects.has_state_output:
                self._add_error(
                    f"method '{method.name}' mixes requireOutputP2PKH() with "
                    "this.addOutput()/addRawOutput() — the intrinsic reads output i at byte "
                    "offset i*34, which is only correct when every earlier output is exactly "
                    "34 bytes, and a state-continuation output never is (codePart plus "
                    "serialised state). The assertion would read bytes from the middle of the "
                    "contract's own locking script, so the contract would be permanently "
                    "unspendable. Assert the payment from a separate method that emits no "
                    "output of its own"
                )
            if (
                effects.requires_output_p2pkh_zero
                and effects.mutates_state
                and not effects.has_state_output
            ):
                self._add_error(
                    f"method '{method.name}' calls requireOutputP2PKH(0, ...) but also mutates state "
                    "without this.addOutput()/addRawOutput() — the auto-injected single-output state "
                    "continuation already claims output 0 (the contract's codePart), so output 0 cannot "
                    "simultaneously be the required 34-byte P2PKH. This contract would be permanently "
                    "unspendable. Assert the bond on a non-continuation output index, or make the method "
                    "terminal (no state mutation)"
                )
            # D18: in a method that declares its own outputs, a path that
            # writes state and reaches no addOutput drops its write (see
            # continuation_rules.py).
            continuation = (
                continuation_verdict(self.contract, method, effects)
                if method.visibility == "public"
                else None
            )
            if continuation == "dropped":
                self._add_error(dropped_continuation_message(method.name))
            # D27: a write after a path's last addOutput is dead on chain (see
            # continuation_rules.py).
            if continuation == "dead-write":
                self._add_error(dead_state_write_message(method.name))
            # F-0163: an output that names no input (see continuation_rules.py).
            if continuation == "unbound-output":
                self._add_error(unbound_output_message(method.name))

        # D26: a lower-bound locktime gate needs an asserted domain pin on its
        # path (locktime_domain.py), in stateless and stateful contracts alike.
        # Beside D18 / D27, so the contract's other typecheck errors (D14's
        # unchecked-preimage extractor among them) are still reported with it.
        if (
            method.visibility == "public"
            and contract_reads_locktime(self.contract)
            and has_unpinned_locktime_gate(self.contract, method)
        ):
            self._add_error(locktime_domain_message(method.name))
        # A bare super(...) is the base-constructor call in every lowerer, so a
        # method of that name never ran and its assert was dropped. Refused here,
        # not in the validator, so that D26 above is still reported with it.
        if method.name == "super":
            self._add_error(
                "a method cannot be named 'super': a bare super(...) call means the base constructor and would never run "
                "the method, so the checks in it would be dropped. Rename the method"
            )
        # currentBlockHeight() pins itself below 500000000, so a timestamp-
        # domain lower bound on it can never pass (locktime_domain.py).
        if compares_current_block_height_to_timestamp(method):
            self._add_error(current_block_height_timestamp_message(method.name))

    def _check_statements(self, stmts: list[Statement], env: _TypeEnv) -> None:
        for stmt in stmts:
            self._check_statement(stmt, env)

    def _check_statement(self, stmt: Statement, env: _TypeEnv) -> None:
        # Set statement-level source location for diagnostics
        prev_stmt_loc = self._current_stmt_loc
        stmt_loc = _stmt_source_location(stmt)
        if stmt_loc is not None:
            self._current_stmt_loc = stmt_loc

        if isinstance(stmt, VariableDeclStmt):
            init_type = self._infer_expr_type(stmt.init, env)
            if stmt.type is not None:
                declared_type = _type_node_to_string(stmt.type)
                if not is_subtype(init_type, declared_type):
                    self._add_error(
                        f"type '{init_type}' is not assignable to type '{declared_type}'"
                    )
                env.define(stmt.name, declared_type)
                decl_type = declared_type
            else:
                env.declare(stmt.name, init_type)
                decl_type = init_type
            # Record affine alias when the new local is affine-typed
            # and its initializer is itself an affine origin
            # (parameter or contract property). 2026-04-30 audit
            # finding F6.
            # F-0129: also when the local is NOT affine-typed but its
            # initializer carries affine origins (an upcast to ByteString,
            # a ternary, an array literal), so the lineage survives the
            # binding.
            origins: list[str] = []
            if stmt.init is not None:
                origins = self._affine_origins_of_expr(stmt.init, env)
                if not origins and decl_type in _AFFINE_TYPES:
                    origin = self._affine_origin_of_expr(stmt.init)
                    if origin is not None:
                        origins = [origin]
            # A local with no origins shadows any alias of the same name for
            # the rest of its scope; the enclosing scope's alias comes back
            # when the scope ends (aliases are saved and restored per block).
            if origins:
                self.affine_aliases[stmt.name] = origins
            else:
                self.affine_aliases.pop(stmt.name, None)

        elif isinstance(stmt, AssignmentStmt):
            self._refuse_continuation_amount_write(stmt.target)
            self._refuse_bare_property_write(stmt.target, env)
            self._refuse_non_lvalue_write(stmt.target)
            target_type = self._infer_expr_type(stmt.target, env)
            value_type = self._infer_expr_type(stmt.value, env)
            if not is_subtype(value_type, target_type):
                self._add_error(
                    f"type '{value_type}' is not assignable to type '{target_type}'"
                )
            # `let p = []` has no element type until an array is assigned to it.
            if (isinstance(stmt.target, Identifier) and target_type == "<unknown>[]"
                    and value_type != "<unknown>[]" and value_type.endswith("[]")):
                env.update(stmt.target.name, value_type)

        elif isinstance(stmt, IfStmt):
            cond_type = self._infer_expr_type(stmt.condition, env)
            if cond_type != "boolean":
                self._add_error(f"if condition must be boolean, got '{cond_type}'")
            # F-222: the arms are mutually exclusive, so each is checked
            # against the consumed set as it stood before the if; afterwards a
            # value consumed in either arm counts as consumed.
            consumed_before = dict(self.consumed_values)
            # F-0129: aliases follow lexical scope; each arm's declarations
            # are dropped when the arm ends.
            aliases_before = dict(self.affine_aliases)
            env.push_scope()
            self._check_statements(stmt.then, env)
            env.pop_scope()
            self.affine_aliases = aliases_before
            consumed_after_then = self.consumed_values
            self.consumed_values = consumed_before
            if stmt.else_:
                aliases_before_else = dict(self.affine_aliases)
                env.push_scope()
                self._check_statements(stmt.else_, env)
                env.pop_scope()
                self.affine_aliases = aliases_before_else
            self.consumed_values.update(consumed_after_then)

        elif isinstance(stmt, ForStmt):
            loop_scope = env.depth
            repeats = _loop_may_run_twice(stmt)
            aliases_before_loop = dict(self.affine_aliases)
            env.push_scope()
            self._check_statement(stmt.init, env)
            cond_type = self._infer_expr_type(stmt.condition, env)
            if cond_type != "boolean":
                self._add_error(
                    f"for loop condition must be boolean, got '{cond_type}'"
                )
            # R-065: the update clause used to be skipped entirely, so
            # ``for (let i = 0n; i < 3n; undefinedFn())`` compiled clean -- a
            # hole in the rule that only Rúnar builtins and contract methods
            # are callable (CLAUDE.md names ``console.log`` explicitly).
            # validator.py separately restricts the clause to a unit-step
            # advance; this is the type-level half of the same guard.
            self._check_statement(stmt.update, env)
            # F-110: the body runs once per iteration; see
            # ``_repeating_loop_scopes``.
            if repeats:
                self._repeating_loop_scopes.append(loop_scope)
            self._check_statements(stmt.body, env)
            if repeats:
                self._repeating_loop_scopes.pop()
            env.pop_scope()
            self.affine_aliases = aliases_before_loop

        elif isinstance(stmt, ExpressionStmt):
            self._infer_expr_type(stmt.expr, env)

        elif isinstance(stmt, ReturnStmt):
            if stmt.value is not None:
                value_type = self._infer_expr_type(stmt.value, env)
                if self._return_type_sink is not None:
                    self._return_type_sink.append(value_type)
                self._current_return_types.append(value_type)
                # D12 FE-F4: the declared return type is enforced, strictly --
                # an unresolved value is not assignable to anything here.
                cur = self._current_method
                if cur is not None and cur.return_type is not None:
                    declared_type = _type_node_to_string(cur.return_type)
                    if value_type == "<unknown>" or not is_subtype(value_type, declared_type):
                        self._add_error(
                            declared_return_mismatch_message(cur.name, value_type, declared_type)
                        )

        # Restore previous statement location
        self._current_stmt_loc = prev_stmt_loc

    # -------------------------------------------------------------------
    # Type inference
    # -------------------------------------------------------------------

    def _infer_expr_type(self, expr: Expression | None, env: _TypeEnv) -> str:
        if expr is None:
            return "<unknown>"

        if isinstance(expr, BigIntLiteral):
            return "bigint"
        if isinstance(expr, BoolLiteral):
            return "boolean"
        if isinstance(expr, ByteStringLiteral):
            return "ByteString"

        if isinstance(expr, Identifier):
            if expr.name == "this":
                return "<this>"
            if expr.name == "super":
                return "<super>"
            if expr.name in ("true", "false"):
                return "boolean"
            # The blank identifier. `_ = x` is the Go / Rust / Zig discard idiom and
            # the Go DSL frontend emits it as an assignment TARGET, so it reaches the
            # identifier arm as a name to be typed. It is a discard, not a reference:
            # nothing is being looked up, so `undefined` is the wrong word for it.
            # Measured at the parent commit, go/rust/python/zig/ruby/java all compiled
            # `_ = doubled` to the same 7652957c009c77 while TS alone refused it with
            # "Undefined variable '_'" — invariant 1 (all seven parse all nine
            # surfaces) already broken for this shape. Listing it here rather than
            # letting the new fall-through reject it keeps the six tiers' bytes and
            # brings the seventh into line.
            if expr.name == "_":
                return "<unknown>"
            t, found = env.lookup(expr.name)
            if found:
                return t
            if expr.name in BUILTIN_FUNCTIONS:
                return "<builtin>"
            # A contract property named without a receiver. Java lets a method say
            # `strikePrice` for `this.strikePrice`, and the Solidity frontend emits the
            # same shape; the TS reference tier has resolved it here since that frontend
            # landed. Without this the identifier types as `<unknown>` and any operator
            # that demands a type rejects valid source — a frontend parity break the
            # `--parse-only` matrix cannot see, because the identifier PARSES fine and
            # only fails to RESOLVE.
            if expr.name in self.prop_types:
                return self.prop_types[expr.name]
            if expr.name in KNOWN_GLOBALS:
                return KNOWN_GLOBALS[expr.name]
            # GK-BUG-009 -- a name that resolves to nothing is an error HERE, at
            # the only pass that can see the binding environment. It used to
            # return "<unknown>" silently, and "<unknown>" is compatible with
            # everything under is_subtype by design (R-092), so
            # `notAThing === 1n` raised nothing. `notAThing > 1n` did raise --
            # is_bigint_family does not admit "<unknown>" -- which is why
            # R-085's `>` pin read as closed while the `===` path was wide open.
            # Where the reference is reachable from codegen, stack lowering
            # later refuses to emit an OP_0 placeholder and the compile still
            # fails, but for the wrong reason and with a message that calls the
            # name a "method parameter"; where it is NOT reachable (an uncalled
            # private helper, a zero-iteration loop) nothing fired at all and
            # the contract compiled to a locking script.
            self._add_error(f"Undefined variable '{expr.name}'")
            return "<unknown>"

        if isinstance(expr, PropertyAccessExpr):
            if expr.property in self.prop_types:
                return self.prop_types[expr.property]
            if expr.property in self.method_sigs or expr.property == "getStateScript":
                return "<method>"
            # D12 FE-F2: an undeclared property (a typo such as this.cnt for
            # this.count) must be an error here, or a write to it reaches no
            # state field and the method silently loses its continuation.
            self._add_error(f"Property '{expr.property}' does not exist on the contract")
            return "<unknown>"

        if isinstance(expr, MemberExpr):
            obj_type = self._infer_expr_type(expr.object, env)
            if obj_type == "<this>":
                if expr.property in self.prop_types:
                    return self.prop_types[expr.property]
                if expr.property in self.method_sigs:
                    return "<method>"
                if expr.property == "getStateScript":
                    return "<method>"
                return "<unknown>"
            if isinstance(expr.object, Identifier) and expr.object.name == "SigHash":
                return "bigint"
            return "<unknown>"

        if isinstance(expr, BinaryExpr):
            return self._check_binary_expr(expr, env)

        if isinstance(expr, UnaryExpr):
            return self._check_unary_expr(expr, env)

        if isinstance(expr, CallExpr):
            return self._check_call_expr(expr, env)

        if isinstance(expr, TernaryExpr):
            cond_type = self._infer_expr_type(expr.condition, env)
            if cond_type != "boolean":
                self._add_error(
                    f"ternary condition must be boolean, got '{cond_type}'"
                )
            cons_type = self._infer_expr_type(expr.consequent, env)
            alt_type = self._infer_expr_type(expr.alternate, env)
            if cons_type != alt_type:
                if is_subtype(alt_type, cons_type):
                    return cons_type
                if is_subtype(cons_type, alt_type):
                    return alt_type
                # N-099: arms related in NEITHER direction used to fall through
                # to ``return cons_type``, silently retyping the alternate. A
                # ByteString and a bigint do not share a stack representation --
                # one is a byte string, the other a script number -- so the
                # retyped arm leaves the wrong kind of value on the stack and
                # everything downstream reads a type the author never wrote.
                # ts / rust / java already refused this; go / python / zig /
                # ruby accepted it.
                #
                # Ported from the TypeScript reference (Rust carries it
                # verbatim), wording included -- hence the capital T, which
                # differs from the lowercase house style of the condition
                # message above. That casing divergence is pre-existing and left
                # alone; the new message matches TS so the seven tiers agree.
                #
                # ``<unknown>`` never reaches here: is_subtype treats it as top
                # of the lattice, so a private helper's return type is related to
                # everything, exactly as in TS.
                self._add_error(
                    f"Ternary branches have incompatible types: "
                    f"'{cons_type}' and '{alt_type}'",
                    expr,
                )
            return cons_type

        if isinstance(expr, IndexAccessExpr):
            obj_type = self._infer_expr_type(expr.object, env)
            index_type = self._infer_expr_type(expr.index, env)
            if not is_bigint_family(index_type):
                self._add_error(f"array index must be bigint, got '{index_type}'")
            if obj_type.endswith("[]"):
                return obj_type[:-2]
            # F-1420: `b[i]` is the unsigned value of the byte at `i`.
            if is_byte_family(obj_type):
                return "bigint"
            # Only a ByteString and a FixedArray have elements: `n[0n]` split
            # the bytes of a number, and `this[0]` those of an empty placeholder.
            if obj_type != "<unknown>":
                self._add_error(f"Cannot index a value of type '{obj_type}'")
            return "<unknown>"

        if isinstance(expr, IncrementExpr):
            self._refuse_continuation_amount_write(expr.operand)
            self._refuse_bare_property_write(expr.operand, env)
            self._refuse_non_lvalue_write(expr.operand)
            operand_type = self._infer_expr_type(expr.operand, env)
            if not is_bigint_family(operand_type):
                self._add_error(f"++ operator requires bigint, got '{operand_type}'")
            return "bigint"

        if isinstance(expr, DecrementExpr):
            self._refuse_continuation_amount_write(expr.operand)
            self._refuse_bare_property_write(expr.operand, env)
            self._refuse_non_lvalue_write(expr.operand)
            operand_type = self._infer_expr_type(expr.operand, env)
            if not is_bigint_family(operand_type):
                self._add_error(f"-- operator requires bigint, got '{operand_type}'")
            return "bigint"

        if isinstance(expr, ArrayLiteralExpr):
            # F-063: without this arm every array literal typed as "<unknown>"
            # -- which is_subtype accepts against anything, making
            # checkMultiSig's argument check vacuous -- and its elements were
            # never visited, so a call nested in one never reached the
            # unknown-function rule. Ported from the TS reference, wording
            # included.
            if not expr.elements:
                return "<unknown>[]"
            elem_type = self._infer_expr_type(expr.elements[0], env)
            for el in expr.elements[1:]:
                et = self._infer_expr_type(el, env)
                if not is_subtype(et, elem_type) and et != "<unknown>":
                    self._add_error(
                        f"Array element type mismatch: expected '{elem_type}', got '{et}'"
                    )
            return elem_type + "[]"

        return "<unknown>"

    # -------------------------------------------------------------------
    # Binary expression type checking
    # -------------------------------------------------------------------

    def _check_binary_expr(self, e: BinaryExpr, env: _TypeEnv) -> str:
        left_type = self._infer_expr_type(e.left, env)
        right_type = self._infer_expr_type(e.right, env)

        # D12 FE-F1: the operators whose opcode depends on the operand family
        # record the family the TYPE CHECKER resolved; ANF lowering reads it
        # and nothing else. `+` and `& | ^` already refuse an operand that is
        # neither a byte string nor a number (below); equality accepted
        # `<unknown>`, so it is refused here rather than lowered as a guess.
        if e.op in _TYPED_BINARY_OPS:
            lf = _operand_family(left_type)
            rf = _operand_family(right_type)
            if lf is not None and lf == rf:
                e.operand_type = lf
            elif (lf is None or rf is None) and e.op in ("===", "!=="):
                self._add_error(
                    unresolved_operand_types_message(e.op, left_type, right_type), e
                )

        # ByteString concatenation: ByteString + ByteString -> ByteString (via OP_CAT)
        if e.op == "+" and is_byte_family(left_type) and is_byte_family(right_type):
            return "ByteString"

        # Arithmetic: bigint x bigint -> bigint
        if e.op in ("+", "-", "*", "/", "%"):
            if not is_bigint_family(left_type):
                self._add_operand_error(
                    f"left operand of '{e.op}' must be bigint, got '{left_type}'",
                    e.left,
                )
            if not is_bigint_family(right_type):
                self._add_operand_error(
                    f"right operand of '{e.op}' must be bigint, got '{right_type}'",
                    e.right,
                )
            return "bigint"

        if e.op in ("<", "<=", ">", ">="):
            if not is_bigint_family(left_type):
                self._add_operand_error(
                    f"left operand of '{e.op}' must be bigint, got '{left_type}'",
                    e.left,
                )
            if not is_bigint_family(right_type):
                self._add_operand_error(
                    f"right operand of '{e.op}' must be bigint, got '{right_type}'",
                    e.right,
                )
            return "boolean"

        if e.op in ("===", "!=="):
            # Exactly the reference tier's rule: each side is tried as a
            # subtype of the other, and nothing else. The both-in-family
            # clauses that used to sit here were this tier's local patch for an
            # is_subtype that lacked them (N-104); is_subtype carries them now,
            # so repeating them here would be a second copy of the lattice to
            # drift out of sync.
            compatible = is_subtype(left_type, right_type) or is_subtype(
                right_type, left_type
            )
            if not compatible:
                if left_type != "<unknown>" and right_type != "<unknown>":
                    self._add_error(
                        f"cannot compare '{left_type}' and '{right_type}' with '{e.op}'",
                        e,
                    )
            return "boolean"

        if e.op in ("&&", "||"):
            if left_type != "boolean" and left_type != "<unknown>":
                self._add_operand_error(
                    f"left operand of '{e.op}' must be boolean, got '{left_type}'",
                    e.left,
                )
            if right_type != "boolean" and right_type != "<unknown>":
                self._add_operand_error(
                    f"right operand of '{e.op}' must be boolean, got '{right_type}'",
                    e.right,
                )
            return "boolean"

        if e.op in ("<<", ">>"):
            if not is_bigint_family(left_type):
                self._add_operand_error(
                    f"left operand of '{e.op}' must be bigint, got '{left_type}'",
                    e.left,
                )
            if not is_bigint_family(right_type):
                self._add_operand_error(
                    f"right operand of '{e.op}' must be bigint, got '{right_type}'",
                    e.right,
                )
            return "bigint"

        # Bitwise operators: bigint x bigint -> bigint, or ByteString x ByteString -> ByteString
        if e.op in ("&", "|", "^"):
            if is_byte_family(left_type) and is_byte_family(right_type):
                return "ByteString"
            if not is_bigint_family(left_type):
                self._add_operand_error(
                    f"left operand of '{e.op}' must be bigint or ByteString, got '{left_type}'",
                    e.left,
                )
            if not is_bigint_family(right_type):
                self._add_operand_error(
                    f"right operand of '{e.op}' must be bigint or ByteString, got '{right_type}'",
                    e.right,
                )
            return "bigint"

        return "<unknown>"

    # -------------------------------------------------------------------
    # Unary expression type checking
    # -------------------------------------------------------------------

    def _check_unary_expr(self, e: UnaryExpr, env: _TypeEnv) -> str:
        operand_type = self._infer_expr_type(e.operand, env)

        if e.op == "!":
            if operand_type != "boolean" and operand_type != "<unknown>":
                self._add_error(
                    f"operand of '!' must be boolean, got '{operand_type}'",
                    e,
                )
            return "boolean"

        if e.op == "-":
            if not is_bigint_family(operand_type):
                self._add_error(
                    f"operand of unary '-' must be bigint, got '{operand_type}'",
                    e,
                )
            return "bigint"

        if e.op == "~":
            # D12 FE-F1: see _check_binary_expr.
            if is_byte_family(operand_type):
                e.operand_type = "bytes"
                return "ByteString"
            if is_bigint_family(operand_type):
                e.operand_type = "numeric"
            if not is_bigint_family(operand_type):
                self._add_error(
                    f"operand of '~' must be bigint or ByteString, got '{operand_type}'",
                    e,
                )
            return "bigint"

        return "<unknown>"

    # -------------------------------------------------------------------
    # Call expression type checking
    # -------------------------------------------------------------------

    def _check_call_expr(self, e: CallExpr, env: _TypeEnv) -> str:
        # super() call
        if isinstance(e.callee, Identifier) and e.callee.name == "super":
            if self._current_method is not None:
                self._add_error(
                    f"super() is only valid in a constructor; method '{self._current_method.name}' calls it. In a method its "
                    "arguments would be evaluated and dropped. Remove the call"
                )
            for arg in e.args:
                self._infer_expr_type(arg, env)
            return "void"

        # Direct builtin call
        if isinstance(e.callee, Identifier):
            name = e.callee.name
            # asm is a compile-time intrinsic -- the parser has already
            # rewritten the { body, in_arity?, out_arity? } object-literal
            # argument into three positional args (body, in_arity, out_arity).
            # The statement form returns void; the expression form
            # asm<T>({...}) carries the captured return type on
            # asm_return_type and produces a value of that type.
            if name == "asm":
                for arg in e.args:
                    self._infer_expr_type(arg, env)
                if e.asm_return_type:
                    return e.asm_return_type
                return "void"
            # F-0029: a bare call that lowering would hand to a private method named
            # exactly like a built-in (same argument count, not an intrinsic
            # lowering takes first) would replace the built-in, so refuse it. A count
            # mismatch is refused below or by R-189 in lowering; `this.f(...)` names the
            # own method and stays legal.
            if (
                (name in BUILTIN_FUNCTIONS or name in GO_ONLY_BUILTINS)
                and any(
                    m.visibility == "private" and m.name == name and len(m.params) == len(e.args)
                    for m in self.contract.methods
                )
                and not _lowers_as_intrinsic(name, e.args)
            ):
                self._add_error(
                    f"Private method '{name}' is named like a built-in function, "
                    f"so the call to '{name}' is ambiguous; rename the method."
                )
            if name in BUILTIN_FUNCTIONS:
                return self._check_call_args(name, BUILTIN_FUNCTIONS[name], e.args, env)
            # Check if it's a known contract method
            if name in self.method_sigs:
                return self._check_call_args(name, self.method_sigs[name], e.args, env)
            # Check if it's a local variable -- F-208: Rúnar has no
            # first-class functions, so a bound local can never be called.
            # This used to return "<unknown>" with no diagnostic, silently
            # accepting `const f: bigint = a; const r = f(a, a, a);`.
            _, found = env.lookup(name)
            if found:
                self._add_error(
                    f"local variable '{name}' is not callable -- Runar has "
                    f"no first-class functions; only built-in functions and "
                    f"contract methods can be called"
                )
                for arg in e.args:
                    self._infer_expr_type(arg, env)
                return "<unknown>"
            if name in GO_ONLY_BUILTINS:
                family = GO_ONLY_BUILTINS[name]
                if name == "verifySP1FRI":
                    # F-0923: the Go compiler refuses it too (F-007).
                    where_to = (
                        "It is refused in every tier in v1 (F-007): the SP1 FRI verifier is not implemented and the Go compiler refuses it too, so there is no tier to compile this contract with. See docs/sp1-fri-verifier.md section 8.0."
                    )
                else:
                    where_to = (
                        "Compile this contract with the Go compiler, or opt the "
                        "fixture out of the Python tier via source.json's "
                        "\"compilers\" allowlist."
                    )
                self._add_error(
                    f"builtin '{name}' belongs to the {family} family, which is "
                    f"scoped to the Go tier by project policy -- see CLAUDE.md "
                    f"(\"EVM/STARK proof-system primitives\") and "
                    f"conformance/README.md (\"Per-fixture compiler allowlist\"). "
                    f"{where_to}"
                )
            else:
                self._add_error(
                    f"unknown function '{name}' -- only Runar built-in functions "
                    f"and contract methods are allowed"
                )
            for arg in e.args:
                self._infer_expr_type(arg, env)
            return "<unknown>"

        # this.method() via PropertyAccessExpr
        if isinstance(e.callee, PropertyAccessExpr):
            prop = e.callee.property
            if prop == "getStateScript":
            # R-173: the builtin takes none -- it returns the contract's own
            # state script, a property of the contract rather than of
            # anything a caller could pass. Five tiers used to accept
            # arguments and DISCARD them, emitting hex byte-identical to the
            # zero-argument spelling. Message is the reference tier's.
                if e.args:
                    self._add_error("getStateScript() takes no arguments")
                return "ByteString"
            if prop in ("addOutput", "addRawOutput", "addDataOutput"):
                return self._check_output_intrinsic_args(prop, e.args, env)
            if prop in self.method_sigs:
                return self._check_call_args(prop, self.method_sigs[prop], e.args, env)
            self._add_error(
                f"unknown method 'this.{prop}' -- only Runar built-in methods "
                f"and contract methods are allowed"
            )
            for arg in e.args:
                self._infer_expr_type(arg, env)
            return "<unknown>"

        # this.method() via MemberExpr
        if isinstance(e.callee, MemberExpr):
            obj_type = self._infer_expr_type(e.callee.object, env)
            is_this = obj_type == "<this>" or (
                isinstance(e.callee.object, Identifier) and e.callee.object.name == "this"
            )
            if is_this:
                if e.callee.property == "getStateScript":
                    # R-173: see the property_access branch above.
                    if e.args:
                        self._add_error("getStateScript() takes no arguments")
                    return "ByteString"
                if e.callee.property in ("addOutput", "addRawOutput", "addDataOutput"):
                    return self._check_output_intrinsic_args(
                        e.callee.property, e.args, env
                    )
                if e.callee.property in self.method_sigs:
                    return self._check_call_args(
                        e.callee.property,
                        self.method_sigs[e.callee.property],
                        e.args,
                        env,
                    )
            # Not this.method -- reject (e.g. Math.floor)
            obj_name = "<expr>"
            if isinstance(e.callee.object, Identifier):
                obj_name = e.callee.object.name
            self._add_error(
                f"unknown function '{obj_name}.{e.callee.property}' -- only Runar "
                f"built-in functions and contract methods are allowed"
            )
            for arg in e.args:
                self._infer_expr_type(arg, env)
            return "<unknown>"

        # Fallback -- unknown callee shape
        self._add_error(
            "unsupported function call expression -- only Runar built-in "
            "functions and contract methods are allowed"
        )
        self._infer_expr_type(e.callee, env)
        for arg in e.args:
            self._infer_expr_type(arg, env)
        return "<unknown>"

    # -------------------------------------------------------------------
    # Argument checking
    # -------------------------------------------------------------------

    def _check_output_intrinsic_args(
        self,
        name: str,
        args: list[Expression],
        env: _TypeEnv,
    ) -> str:
        """Type-check the arguments of the three output intrinsics --
        ``this.addOutput`` / ``this.addRawOutput`` / ``this.addDataOutput`` --
        and return their result type.

        N-098: the first argument is the output's SATOSHI AMOUNT, and this tier
        used to accept any type there. That is not a missing lint.
        ``_lower_add_output`` prepends the operand as ``OP_8 OP_NUM2BIN``, so a
        ByteString in that slot is reinterpreted as a script number with no
        conversion and becomes the amount the covenant commits to:
        ``blob: ByteString`` and ``blob: bigint`` compiled to the SAME script,
        byte for byte. On the real ``@bsv/sdk`` Spend engine with
        ``blob = 0x2a`` only a 42-satoshi continuation validates, and blobs
        wider than 8 bytes abort at ``OP_NUM2BIN``, making the UTXO unspendable.

        N-105: the SECOND argument of addRawOutput / addDataOutput is the
        created output's LOCKING SCRIPT, and this tier used to accept any type
        there too. ``_lower_add_raw_output`` takes OP_SIZE of the operand,
        varint-prefixes it and concatenates it after the amount -- no
        conversion -- so ``n: bigint`` and ``n: ByteString`` compiled to the
        SAME script, byte for byte. A script number on the stack is its minimal
        little-endian encoding, so the covenant commits to an output whose
        locking script IS those bytes. Executed on the real ``@bsv/sdk`` Spend
        engine against the exact opcode window this tier emits: n=0 gives an
        EMPTY locking script, n=81 gives OP_1 and n=118 gives OP_DUP -- all
        three anyone-can-spend -- while n=1000 gives 0xe8 0x03, an invalid
        opcode, and the output is unspendable.

        N-105 (2/2): the remaining three checks TS performs and this tier did
        not -- the StatefulSmartContract gate, the arity of all three
        intrinsics, and the types of addOutput's state values. Each had an
        executed consequence: ``addOutput(1000n)`` dropped the state value from
        the continuation entirely, a surplus value was appended to a state
        serialization the next spend deserializes by fixed offsets, a ByteString
        state value was serialized where an 8-byte LE number belongs, and
        addRawOutput in a stateless SmartContract emitted a "continuation" for a
        contract with no state.

        Ported from the TypeScript reference, wording included.

        ``<unknown>`` is escaped exactly as TS escapes it -- a private helper's
        declared return type is discarded at parse time in every tier, so
        ``this.sats()`` infers as ``<unknown>`` and must keep compiling.
        """
        # N-105: all three intrinsics build an OUTPUT, and an output only
        # exists in a stateful contract. TS refuses the call outright and checks
        # nothing else, so the early return is part of the ported behaviour.
        if (
            self.contract is None
            or self.contract.parent_class != "StatefulSmartContract"
        ):
            self._add_error(f"{name}() is only available in StatefulSmartContract")
            return "void"

        if name == "addOutput":
            # The surface form ``this.addOutput(satoshis, .{ v1, v2, ... })``
            # that Zig and Move tuple syntax produce carries the state values in
            # a trailing array literal. anf_lower unwraps it with this same
            # helper, so the arity checked here is the arity codegen will see.
            from runar_compiler.frontend.anf_lower import _flatten_add_output_args

            normalized = _flatten_add_output_args(args)
            # N-107: count the state slots the continuation will actually
            # carry, not the DECLARED mutable properties. expand_fixed_arrays
            # runs right after this pass and splits ``board: FixedArray<bigint,
            # 3>`` into ``board__0 .. board__2``, so a contract declaring
            # ``board`` and ``n`` emits FOUR state values. addOutput is
            # positional against the emitted values, which is why the declared
            # count answers the wrong question.
            #
            # This used to be a ``shape_checkable`` flag that scoped the rule
            # OUT of every contract with FixedArray state, because porting it
            # verbatim would have rejected Boardy (in
            # tests/test_r025_expand_fixed_arrays_field_preservation.py) the way
            # the reference tier did. The cost of that opt-out was silent: a
            # wrong-arity addOutput on a FixedArray contract was ACCEPTED here
            # and emitted a state continuation one slot short of the contract's
            # own state. Gate:
            # conformance/negatives/N26-addoutput-arity-fixedarray.
            mutable_props = _expanded_state_slots(self.contract.properties)
            expected = 1 + len(mutable_props)
            if len(normalized) != expected:
                self._add_error(
                    f"addOutput() expects {expected} argument(s): satoshis + "
                    f"{len(mutable_props)} state value(s), got {len(normalized)}"
                )
            if len(normalized) >= 1:
                sat_type = self._infer_expr_type(normalized[0], env)
                if not is_bigint_family(sat_type) and sat_type != "<unknown>":
                    self._add_error(
                        "addOutput() first argument (satoshis) must be bigint, "
                        f"got '{sat_type}'",
                        args[0],
                    )
            i = 0
            while i < len(mutable_props) and i + 1 < len(normalized):
                arg_type = self._infer_expr_type(normalized[i + 1], env)
                prop_type = _type_node_to_string(mutable_props[i][1])
                if not is_subtype(arg_type, prop_type) and arg_type != "<unknown>":
                    self._add_error(
                        f"addOutput() argument {i + 2} ({mutable_props[i][0]}) "
                        f"must be '{prop_type}', got '{arg_type}'",
                        normalized[i + 1],
                    )
                i += 1
            # Surplus arguments are still inferred, so a type error inside one
            # is not swallowed by the arity diagnostic. Mirrors TS.
            for extra in normalized[expected:]:
                self._infer_expr_type(extra, env)
            return "void"

        # addRawOutput / addDataOutput -- (satoshis, scriptBytes).
        if len(args) != 2:
            self._add_error(
                f"{name}() expects 2 arguments (satoshis, scriptBytes), "
                f"got {len(args)}"
            )
        if len(args) >= 1:
            sat_type = self._infer_expr_type(args[0], env)
            if not is_bigint_family(sat_type) and sat_type != "<unknown>":
                self._add_error(
                    f"{name}() first argument (satoshis) must be bigint, "
                    f"got '{sat_type}'",
                    args[0],
                )
        if len(args) >= 2:
            # TS uses is_subtype against ByteString, not equality, so every
            # ByteString subtype (PubKey, Ripemd160, Sig, ...) stays accepted.
            script_type = self._infer_expr_type(args[1], env)
            if not is_subtype(script_type, "ByteString") and script_type != "<unknown>":
                self._add_error(
                    f"{name}() second argument (scriptBytes) must be ByteString, "
                    f"got '{script_type}'",
                    args[1],
                )
        return "void"

    def _check_call_args(
        self,
        func_name: str,
        sig: FuncSig,
        args: list[Expression],
        env: _TypeEnv,
    ) -> str:
        # assert special case
        if func_name == "assert":
            if len(args) < 1 or len(args) > 2:
                self._add_error(
                    f"assert() expects 1 or 2 arguments, got {len(args)}"
                )
            if len(args) >= 1:
                cond_type = self._infer_expr_type(args[0], env)
                if cond_type != "boolean" and cond_type != "<unknown>":
                    self._add_error(
                        f"assert() condition must be boolean, got '{cond_type}'"
                    )
            if len(args) >= 2:
                self._infer_expr_type(args[1], env)
                # F-0484: the message is not compiled, so a check written here would be lost.
                if not isinstance(args[1], ByteStringLiteral):
                    self._add_error("assert() message must be a string literal")
            return sig.return_type

        # checkMultiSig special case (Sig[] / PubKey[] arrays). Only
        # arity is special; arg-type validation falls through to the
        # standard subtype loop below so callers cannot pass
        # bigint[] or other element types. 2026-04-30 audit finding
        # F5.
        if func_name == "checkMultiSig":
            if len(args) != 2:
                self._add_error(
                    f"checkMultiSig() expects 2 arguments, got {len(args)}"
                )
                for arg in args:
                    self._infer_expr_type(arg, env)
                self._check_affine_consumption(func_name, args, env)
                return sig.return_type
            # Fall through to the standard subtype check below.

        # extractPrevOutputScript / requireOutputP2PKH — the index arg MUST
        # be a compile-time integer literal so the ANF lowering can derive a
        # stable auto-injected witness-param name (extractPrevOutputScript) or
        # a constant byte offset (requireOutputP2PKH).
        if func_name in ("extractPrevOutputScript", "requireOutputP2PKH"):
            if len(args) >= 1:
                idx_lit: BigIntLiteral | None = None
                if isinstance(args[0], BigIntLiteral):
                    idx_lit = args[0]
                # Accept `-N` (UnaryExpr "-" over BigIntLiteral) so the bounds
                # check below produces a clear "must be >= 0" rather than the
                # misleading "must be an integer literal" message.
                elif (
                    isinstance(args[0], UnaryExpr)
                    and args[0].op == "-"
                    and isinstance(args[0].operand, BigIntLiteral)
                    # N-060: this arm exists ONLY to reach the "must be >= 0"
                    # message below, so it must surrender anything that is not
                    # actually negative. ``-0`` negates to 0 and would sail
                    # past that bound check, but ANF lowering matches on a bare
                    # BigIntLiteral: on a UnaryExpr it falls through to
                    # ``load_const ""`` and the covenant the intrinsic was
                    # supposed to install is silently absent. Let it fall to
                    # the non-literal-index diagnostic instead.
                    and -args[0].operand.value < 0
                ):
                    idx_lit = BigIntLiteral(value=-args[0].operand.value)
                if idx_lit is None:
                    self._add_error(
                        f"{func_name}() argument 1 (index) must be an integer literal"
                    )
                else:
                    # R-2: bound the index literal. For requireOutputP2PKH, the
                    # emitted Stack-IR computes byte-offset = idx * 34; require
                    # 0 <= idx <= 1000 to keep the offset well under script-int
                    # max and to reject obvious nonsense (e.g. negative or
                    # astronomically large).
                    idx = idx_lit.value
                    # F-0533: the same int64 bound TS / Go / Java apply.
                    if not (-(1 << 63) <= idx < (1 << 63)):
                        self._add_error(
                            f"{func_name}() argument 1 (index) must fit in int64; got {idx}"
                        )
                    elif idx < 0:
                        self._add_error(
                            f"{func_name}() argument 1 (index) must be >= 0; got {idx}"
                        )
                    elif func_name == "requireOutputP2PKH" and idx > 0:
                        self._add_error(
                            f"requireOutputP2PKH() argument 1 (outputIndex) must be 0 in v1; got {idx}. The emitted Stack-IR reads output i at byte offset i*34, but Bitcoin outputs are variable length, so for i > 0 that offset is not an output boundary: an attacker sizes output 0 freely and places the expected 34 P2PKH bytes inside its OP_RETURN payload, leaving the transaction's real output i to pay whoever they like. Offset 0 IS a boundary, so index 0 is sound; other indexes need a CompactSize walk the v1 codegen does not emit"
                        )

        # extractPrevOutputScript variable-arity special case (2-arg full-hash
        # or 3-arg prefix-hash form). Validates types + literal-only on the
        # optional prefixLen, then returns the signature's return type to
        # bypass the standard arg-count check below (which would reject the
        # 3-arg form against the 2-arg sig table entry).
        if func_name == "extractPrevOutputScript":
            if len(args) != 2 and len(args) != 3:
                self._add_error(
                    f"extractPrevOutputScript() expects 2 or 3 arguments, got {len(args)}"
                )
            if len(args) >= 1:
                self._infer_expr_type(args[0], env)  # already validated as literal above
            if len(args) >= 2:
                arg_type = self._infer_expr_type(args[1], env)
                if not is_subtype(arg_type, "ByteString") and arg_type != "<unknown>":
                    self._add_error(
                        f"argument 2 of extractPrevOutputScript(): expected 'ByteString', got '{arg_type}'"
                    )
            if len(args) == 3:
                if not isinstance(args[2], BigIntLiteral):
                    self._add_error(
                        "extractPrevOutputScript() argument 3 (prefixLen) must be an integer literal when supplied"
                    )
                else:
                    # R-4: bound the prefixLen literal. The intrinsic hashes
                    # substr(witness, 0, prefixLen) and compares against a
                    # 32-byte SHA-256 hash. prefixLen < 32 is suspicious (the
                    # prefix bytes don't even cover a hash-sized chunk).
                    # prefixLen > 4 MiB exceeds MAX_SCRIPT_BYTES — wouldn't
                    # fit in a legal Bitcoin Script anyway.
                    n = args[2].value
                    if n < 32:
                        self._add_error(
                            f"extractPrevOutputScript() argument 3 (prefixLen) must be >= 32 (the hash assertion compares a 32-byte SHA-256); got {n}"
                        )
                    if n > 4 * 1024 * 1024:
                        self._add_error(
                            f"extractPrevOutputScript() argument 3 (prefixLen) must be <= MAX_SCRIPT_BYTES (4 MiB); got {n}"
                        )
                self._infer_expr_type(args[2], env)
            return sig.return_type

        # requireOutputP2PKH, currentBlockHeight and continuationAmount need
        # the auto-injected txPreimage / _newAmount -- only available in
        # StatefulSmartContract methods.
        if func_name in ("requireOutputP2PKH", "currentBlockHeight", "continuationAmount"):
            if self.contract is not None and self.contract.parent_class != "StatefulSmartContract":
                self._add_error(
                    f"{func_name}() is only available in StatefulSmartContract methods"
                )

        # F-265: substr(witness, start, len) lowers to a raw OP_SPLIT
        # argument. A literal negative start used to type-check as plain
        # 'bigint' (the standard subtype loop below never inspects a
        # literal's VALUE) and compile to a script that aborts at runtime
        # -- `-5n` minimal-encodes to `<85>`, which OP_SPLIT rejects. Catch
        # the literal case (bare or unary-negated BigIntLiteral) at compile
        # time, mirroring the extractPrevOutputScript/requireOutputP2PKH
        # "must be >= 0" pattern above. A non-literal start (a variable or
        # computed expression) has no static value to check and is
        # unaffected.
        if func_name == "substr" and len(args) >= 2:
            start_lit: BigIntLiteral | None = None
            if isinstance(args[1], BigIntLiteral):
                start_lit = args[1]
            elif (
                isinstance(args[1], UnaryExpr)
                and args[1].op == "-"
                and isinstance(args[1].operand, BigIntLiteral)
            ):
                start_lit = BigIntLiteral(value=-args[1].operand.value)
            if start_lit is not None and start_lit.value < 0:
                self._add_error(
                    f"substr() argument 2 (start) must be >= 0; got {start_lit.value}"
                )

        # Standard arg count check
        if len(args) != len(sig.params):
            self._add_error(
                f"{func_name}() expects {len(sig.params)} argument(s), got {len(args)}"
            )

        count = min(len(args), len(sig.params))

        for i in range(count):
            arg_type = self._infer_expr_type(args[i], env)
            expected_type = sig.params[i]
            if not is_subtype(arg_type, expected_type) and arg_type != "<unknown>":
                self._add_error(
                    f"argument {i + 1} of {func_name}(): expected '{expected_type}', "
                    f"got '{arg_type}'"
                )

        for i in range(count, len(args)):
            self._infer_expr_type(args[i], env)

        # Affine type enforcement
        self._check_affine_consumption(func_name, args, env)

        return sig.return_type

    # -------------------------------------------------------------------
    # Affine consumption
    # -------------------------------------------------------------------

    def _check_affine_consumption(
        self,
        func_name: str,
        args: list[Expression],
        env: _TypeEnv,
    ) -> None:
        """Track consumption by *origin*, not variable name, so aliases
        (`const again = sig`) and property accesses (`this.sig`) cannot
        launder a double-consumption past the affine check.
        2026-04-30 audit finding F6."""
        consumed_indices = _CONSUMING_FUNCTIONS.get(func_name)
        consumed_props: list[str] = []
        if consumed_indices is None:
            # N-109: a call to a contract method consumes the arguments at the
            # parameter positions that method consumes.
            if func_name in BUILTIN_FUNCTIONS or func_name not in self.method_sigs:
                return
            if self._consumed_params is None:
                self._consumed_params = _consumed_param_summary(self.contract, self._inferred_returns)
            consumed_indices, consumed_props = self._consumed_params.get(func_name, ([], []))

        for param_index in consumed_indices:
            if param_index >= len(args):
                continue

            arg = args[param_index]
            # F-0129: every affine origin the argument carries is consumed --
            # each element of an array literal (`checkMultiSig([sig, sig],
            # ..)`), an upcast alias, `toByteString(sig)`, either arm of a
            # ternary.
            for origin in self._affine_origins_of_expr(arg, env):
                # Render a short label (source-form) for the diagnostic.
                if isinstance(arg, Identifier):
                    label = arg.name
                elif isinstance(arg, PropertyAccessExpr):
                    label = f"this.{arg.property}"
                elif origin.startswith("prop:"):
                    label = f"this.{origin[len('prop:'):]}"
                else:
                    label = origin

                if self.consumed_values.get(origin, False) or self._consumed_per_loop_iteration(origin, env):
                    self._add_error(
                        f"affine value '{label}' has already been consumed",
                        arg,
                    )
                else:
                    self.consumed_values[origin] = True

        # N-288: the call also consumes every property the method consumes.
        for origin in consumed_props:
            if self.consumed_values.get(origin, False) or self._consumed_per_loop_iteration(origin, env):
                self._add_error(
                    f"affine value 'this.{origin[len('prop:'):]}' has already been consumed",
                    args[0] if args else None,
                )
            else:
                self.consumed_values[origin] = True

    def _consumed_param_indices(self, method: MethodNode) -> tuple[list[int], list[str]]:
        """N-109: the indices of ``method``'s parameters its body consumes,
        and (N-288) the ``prop:<name>`` property origins it consumes."""
        env = _TypeEnv()
        self._current_method_loc = method.source_location
        self.consumed_values = {}
        self.affine_aliases = {}
        for param in method.params:
            env.define(param.name, _type_node_to_string(param.type))
        self._check_statements(method.body, env)
        indices = [i for i, p in enumerate(method.params) if self.consumed_values.get(p.name, False)]
        props = sorted(o for o, used in self.consumed_values.items() if used and o.startswith("prop:"))
        return indices, props

    def _consumed_per_loop_iteration(self, origin: str, env: _TypeEnv) -> bool:
        """F-110: true when ``origin`` is bound outside the innermost enclosing
        loop that may run two or more times, so this one syntactic consumption
        is executed once per iteration -- a double use. A property, or a name
        the env does not bind (a bare-identifier property), is always outside."""
        if not self._repeating_loop_scopes:
            return False
        if origin.startswith("prop:"):
            return True
        return env.scope_index_of(origin) < self._repeating_loop_scopes[-1]

    def _affine_origin_of_expr(self, expr: Expression) -> str | None:
        """Resolve the canonical affine origin for an expression.
        Identifiers consult the alias map; property accesses use a
        ``prop:<name>`` namespace."""
        expr = _bare_this_as_property(expr)
        if isinstance(expr, Identifier):
            # Reached only for an identifier with no recorded alias (F-0129:
            # aliased identifiers resolve through _affine_origins_of_expr).
            return None if expr.name in self.affine_aliases else expr.name
        if isinstance(expr, PropertyAccessExpr):
            return f"prop:{expr.property}"
        return None

    def _affine_origins_of_expr(self, expr: Expression, env: _TypeEnv) -> list[str]:
        """F-0129: the affine origin keys an expression carries, one entry
        per affine value it can evaluate to (so a key may repeat):

        - an aliased local: its recorded origins;
        - an affine-typed identifier or property: its own origin;
        - an array literal: its elements' origins, concatenated;
        - a ternary: each origin at the larger of its counts in the two arms
          (one arm runs, so ``c ? sig : sig`` carries ``sig`` once);
        - ``toByteString(x)``, an identity cast: x's origins.

        Anything else carries none. Mirrors affineOriginsOfExpr in the TS
        reference 03-typecheck.ts."""
        expr = _bare_this_as_property(expr)
        if isinstance(expr, Identifier):
            if expr.name in self.affine_aliases:
                return list(self.affine_aliases[expr.name])
            t, found = env.lookup(expr.name)
            return [expr.name] if found and t in _AFFINE_TYPES else []
        if isinstance(expr, PropertyAccessExpr):
            return [f"prop:{expr.property}"] if self.prop_types.get(expr.property) in _AFFINE_TYPES else []
        if isinstance(expr, ArrayLiteralExpr):
            return [o for e in expr.elements for o in self._affine_origins_of_expr(e, env)]
        if isinstance(expr, TernaryExpr):
            result = self._affine_origins_of_expr(expr.consequent, env)
            alternate = self._affine_origins_of_expr(expr.alternate, env)
            for origin in dict.fromkeys(alternate):
                result.extend([origin] * (alternate.count(origin) - result.count(origin)))
            return result
        if (
            isinstance(expr, CallExpr)
            and isinstance(expr.callee, Identifier)
            and expr.callee.name == "toByteString"
            and len(expr.args) == 1
        ):
            return self._affine_origins_of_expr(expr.args[0], env)
        return []


# ---------------------------------------------------------------------------
# Private method return type inference
# ---------------------------------------------------------------------------

class _MethodSig:
    """A private method's signature whose return type is resolved lazily by
    ``_TypeChecker.method_return_type`` (D12 FE-F4). Duck-types ``FuncSig``."""

    def __init__(self, checker: "_TypeChecker", method: MethodNode, params: list[str]) -> None:
        self._checker = checker
        self._method = method
        self.params = params

    @property
    def return_type(self) -> str:
        return self._checker.method_return_type(self._method)


def _unify_return_types(return_types: list[str]) -> str:
    """D12 FE-F4: unify the types of a private method's ``return`` values
    (inferred with the full environment). No value-returning ``return`` =
    void; values in one family unify to that family; anything else is
    ``<unknown>`` -- never a best-effort pick, because every typed operator
    refuses ``<unknown>``."""
    if not return_types:
        return "void"
    first = return_types[0]
    if all(t == first for t in return_types):
        return first
    if all(t in _BIGINT_SUBTYPES for t in return_types):
        return "bigint"
    if all(t in _BYTESTRING_SUBTYPES for t in return_types):
        return "ByteString"
    return "<unknown>"


# Binary operators whose lowering depends on the operand family (D12 FE-F1).
_TYPED_BINARY_OPS: frozenset[str] = frozenset({"+", "===", "!==", "&", "|", "^"})


def _operand_family(t: str) -> str | None:
    """The lowering family of a resolved type: bytes, a script number, or none."""
    if t in _BYTESTRING_SUBTYPES:
        return "bytes"
    if t in _BIGINT_SUBTYPES or t == "boolean":
        return "numeric"
    return None


def unresolved_operand_types_message(op: str, left: str, right: str) -> str:
    """D12 FE-F1: the one wording every tier emits."""
    return (
        f"Cannot resolve the operand types of '{op}' (got '{left}' and '{right}'): "
        "it must be known whether the operands are byte strings or numbers"
    )


def incompatible_return_types_message(method: str, types: list[str]) -> str:
    """D12 FE-F4: the one wording every tier emits (types in first-seen order)."""
    listed = ", ".join(f"'{t}'" for t in types)
    return f"Method '{method}' returns values of incompatible types ({listed}); declare its return type"


def missing_return_message(method: str, declared: str) -> str:
    """N-511: the one wording every tier emits."""
    return (
        f"Method '{method}' declares return type '{declared}' but does not return "
        f"a value on every path"
    )


def undeclared_missing_return_message(method: str) -> str:
    """N-511: the one wording every tier emits for a helper with no declared type."""
    return f"Method '{method}' returns a value on some paths but not on every path"


def non_tail_return_message(method: str) -> str:
    """F-0040: the one wording every tier emits."""
    return (
        f"Method '{method}': this `return` is not the last statement executed on "
        "its path. R\u00fanar has no early exit, so the statements after it would "
        "still run and a later `return` would replace its value. A `return` may "
        "only end the method, end an arm of a trailing if/else, or end the "
        "then-arm of a guard `if (c) { ... return x; }` with no else that is "
        "itself in such a position. It may not appear in a loop body. "
        "Restructure the helper as an if/else."
    )


def _non_tail_returns(stmts: list) -> list:
    """F-0040: every ``return`` in ``stmts`` that is not the last statement executed
    on its path.

    The ANF lowerer gives a helper the value of its LAST lowered binding. It
    rewrites exactly one early-exit shape: an ``if`` with no else whose then-arm
    ends in a ``return``, followed by more statements (the rest becomes the
    else-arm). Any other ``return`` that is not last on its path is not an exit:
    the statements after it still run and a later ``return`` replaces its value,
    so a guard helper with ``return false`` nested two ifs deep and a trailing
    ``return true`` compiled to always-true.

    This walk mirrors the lowerer's statement loop and reports every ``return``
    the rewrite does not cover. It lives beside N-511 (not in the validator) so
    that it is reported together with the other per-method type errors.
    """
    found: list = []
    for i, stmt in enumerate(stmts):
        last = i == len(stmts) - 1
        # The one early-exit shape the lowerer rewrites: the rest of the list
        # becomes the else-arm, so both are in tail position.
        if isinstance(stmt, IfStmt) and not stmt.else_ and not last and _ends_with_return(stmt.then):
            found.extend(_non_tail_returns(stmt.then))
            found.extend(_non_tail_returns(stmts[i + 1:]))
            return found
        if not last:
            found.extend(_all_returns([stmt]))
        elif isinstance(stmt, IfStmt):
            found.extend(_non_tail_returns(stmt.then))
            found.extend(_non_tail_returns(stmt.else_ or []))
        elif isinstance(stmt, ForStmt):
            found.extend(_all_returns(stmt.body))
    return found


def _all_returns(stmts: list) -> list:
    """F-0040: every ``return`` in ``stmts``, at any nesting depth."""
    found: list = []
    for s in stmts:
        if isinstance(s, ReturnStmt):
            found.append(s)
        elif isinstance(s, IfStmt):
            found.extend(_all_returns(s.then))
            found.extend(_all_returns(s.else_ or []))
        elif isinstance(s, ForStmt):
            found.extend(_all_returns(s.body))
    return found


def _ends_with_return(stmts: list) -> bool:
    """F-0040: the lowerer's ``_branch_ends_with_return``: the list ends in a
    ``return``, or in an if/else whose arms both do."""
    if not stmts:
        return False
    last = stmts[-1]
    if isinstance(last, ReturnStmt):
        return True
    if isinstance(last, IfStmt) and last.else_:
        return _ends_with_return(last.then) and _ends_with_return(last.else_)
    return False


def _returns_on_every_path(stmts: list) -> bool:
    """N-511: whether a statement list returns a value on every path.

    A list returns when one of its statements does; ``return <value>``
    returns; an ``if`` returns only when it has an else and both arms return;
    a loop or an expression statement never counts. (Surfaces whose trailing
    expression is the value, .runar.rs / .runar.move / .runar.rb, turn it
    into a return in the parser.)
    """
    for s in stmts:
        if isinstance(s, ReturnStmt):
            if s.value is not None:
                return True
        elif isinstance(s, IfStmt):
            if s.else_ and _returns_on_every_path(s.then) and _returns_on_every_path(s.else_):
                return True
    return False


def _has_bare_return(stmts: list) -> bool:
    """N-511: whether a value-less ``return`` appears anywhere in the list."""
    for s in stmts:
        if isinstance(s, ReturnStmt):
            if s.value is None:
                return True
        elif isinstance(s, IfStmt):
            if _has_bare_return(s.then) or _has_bare_return(s.else_ or []):
                return True
        elif isinstance(s, ForStmt):
            if _has_bare_return(s.body):
                return True
    return False


def declared_return_mismatch_message(method: str, actual: str, declared: str) -> str:
    """D12 FE-F4: the one wording every tier emits."""
    return (
        f"Method '{method}' returns '{actual}', which is not assignable to its "
        f"declared return type '{declared}'"
    )


def _infer_expr_type_static(expr: Expression | None) -> str:
    """Lightweight expression type inference without a type environment.

    Used for inferring return types of private methods before the full
    type-check pass runs.
    """
    if expr is None:
        return "<unknown>"

    if isinstance(expr, BigIntLiteral):
        return "bigint"
    if isinstance(expr, BoolLiteral):
        return "boolean"
    if isinstance(expr, ByteStringLiteral):
        return "ByteString"

    if isinstance(expr, Identifier):
        if expr.name in ("true", "false"):
            return "boolean"
        return "<unknown>"

    if isinstance(expr, BinaryExpr):
        if expr.op in ("+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>"):
            return "bigint"
        # Comparison, equality, logical operators -> boolean
        return "boolean"

    if isinstance(expr, UnaryExpr):
        if expr.op == "!":
            return "boolean"
        return "bigint"  # '-' and '~'

    if isinstance(expr, CallExpr):
        if isinstance(expr.callee, Identifier):
            # Expression-form asm<T>({...}) statically yields type T.
            if expr.callee.name == "asm" and expr.asm_return_type:
                return expr.asm_return_type
            sig = BUILTIN_FUNCTIONS.get(expr.callee.name)
            if sig is not None:
                return sig.return_type
        if isinstance(expr.callee, PropertyAccessExpr):
            sig = BUILTIN_FUNCTIONS.get(expr.callee.property)
            if sig is not None:
                return sig.return_type
        return "<unknown>"

    if isinstance(expr, TernaryExpr):
        cons_type = _infer_expr_type_static(expr.consequent)
        if cons_type != "<unknown>":
            return cons_type
        return _infer_expr_type_static(expr.alternate)

    if isinstance(expr, (IncrementExpr, DecrementExpr)):
        return "bigint"

    if isinstance(expr, ArrayLiteralExpr):
        return "<unknown>[]"

    return "<unknown>"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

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


def _expr_loc(expr: Expression) -> SourceLocation | None:
    """N-463: the position of ``expr``'s first token, or None when unknown.

    Only identifiers (``this`` included), ``this.x`` and ByteString literals
    record a position, and only on .runar.ts. A composite expression starts
    where its leftmost child starts, which is the position TS reports for it
    (a parenthesised leftmost child is the exception: TS points at the ``(``).
    """
    while True:
        if isinstance(expr, (Identifier, PropertyAccessExpr, ByteStringLiteral)):
            return expr.source_location
        if isinstance(expr, BinaryExpr):
            # N-472: the parser records where the whole expression
            # starts, which a leading ``(`` moves left of the leftmost leaf.
            if expr.source_location is not None:
                return expr.source_location
            expr = expr.left
        elif isinstance(expr, UnaryExpr):
            # N-472: the operator token; the other surfaces record none.
            return expr.source_location
        elif isinstance(expr, CallExpr):
            expr = expr.callee
        elif isinstance(expr, (MemberExpr, IndexAccessExpr)):
            expr = expr.object
        elif isinstance(expr, TernaryExpr):
            expr = expr.condition
        else:
            return None


def _stmt_source_location(stmt: Statement) -> SourceLocation | None:
    """Extract the SourceLocation from a statement node, if it has a meaningful value."""
    loc = getattr(stmt, "source_location", None)
    if loc is not None and (loc.file or loc.line > 0):
        return loc
    return None
