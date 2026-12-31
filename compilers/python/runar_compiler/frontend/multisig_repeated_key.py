"""F-0935 (warning): a key listed twice in one ``checkMultiSig`` key list.

OP_CHECKMULTISIG treats every entry of the list as a separate key, so the holder
of a key listed twice can supply two of the required signatures. This can be
meant (a weighted signer), so it is a warning. Port of
packages/runar-compiler/src/passes/multisig-repeated-key.ts; see its header for
what the rule does not follow.
"""

from __future__ import annotations

from runar_compiler.frontend.ast_nodes import (
    ArrayLiteralExpr, AssignmentStmt, BigIntLiteral, BinaryExpr, ByteStringLiteral, CallExpr, DecrementExpr,
    ExpressionStmt, ForStmt, Identifier, IfStmt, IncrementExpr, IndexAccessExpr, MemberExpr, PropertyAccessExpr,
    ReturnStmt, TernaryExpr, UnaryExpr, VariableDeclStmt,
)


def repeated_multi_sig_key_message(method: str, key: str) -> str:
    """F-0935: the shared warning text."""
    return (
        f"checkMultiSig() in method '{method}' lists the key '{key}' more than once; each listing counts as a "
        "separate key, so the holder of that key can supply more than one of the required signatures"
    )


def _key_of(e) -> tuple[str, str] | None:
    """What names a key: the first text is equal for equal keys, the second is shown."""
    if isinstance(e, Identifier):
        return f"local {e.name}", e.name
    if isinstance(e, PropertyAccessExpr):
        return f"this {e.property}", e.property
    if isinstance(e, ByteStringLiteral):
        return f"hex {e.value.lower()}", e.value.lower()
    if isinstance(e, IndexAccessExpr) and isinstance(e.index, BigIntLiteral):
        base = _key_of(e.object)
        if base is not None:
            return f"{base[0]}[{e.index.value}]", f"{base[1]}[{e.index.value}]"
    return None


class _Walk:
    def __init__(self, method: str, out: list[str]) -> None:
        self.method = method
        self.out = out
        # Every array literal a local was given so far, by id(). Sets by
        # identity: `k = k` or `c ? k : k` must not grow them.
        self.lists: dict[str, dict[int, list]] = {}
        # The literals already checked in this method.
        self.checked: set[int] = set()

    def _collect(self, e, into: dict[int, list]) -> None:
        if isinstance(e, ArrayLiteralExpr):
            into[id(e.elements)] = e.elements
        elif isinstance(e, Identifier):
            source = self.lists.get(e.name)
            if source is not None and source is not into:
                into.update(source)
        elif isinstance(e, TernaryExpr):
            self._collect(e.consequent, into)
            self._collect(e.alternate, into)

    def _give(self, name: str, value) -> None:
        self._collect(value, self.lists.setdefault(name, {}))

    def _check(self, keys: list) -> None:
        if id(keys) in self.checked:
            return
        self.checked.add(id(keys))
        seen: set[str] = set()
        for k in keys:
            key = _key_of(k)
            if key is None:
                continue
            if key[0] not in seen:
                seen.add(key[0])
                continue
            text = repeated_multi_sig_key_message(self.method, key[1])
            if text not in self.out:
                self.out.append(text)

    def stmts(self, body) -> None:
        for st in body or []:
            if isinstance(st, VariableDeclStmt):
                self._expr(st.init)
                self._give(st.name, st.init)
            elif isinstance(st, AssignmentStmt):
                self._expr(st.value)
                if isinstance(st.target, Identifier):
                    self._give(st.target.name, st.value)
            elif isinstance(st, IfStmt):
                self._expr(st.condition)
                self.stmts(st.then)
                self.stmts(st.else_)
            elif isinstance(st, ForStmt):
                self.stmts(st.body)
            elif isinstance(st, ReturnStmt):
                self._expr(st.value)
            elif isinstance(st, ExpressionStmt):
                self._expr(st.expr)

    def _expr(self, e) -> None:
        if isinstance(e, CallExpr):
            self._expr(e.callee)
            for a in e.args:
                self._expr(a)
            if isinstance(e.callee, Identifier) and e.callee.name == "checkMultiSig" and len(e.args) == 2:
                found: dict[int, list] = {}
                self._collect(e.args[1], found)
                for keys in found.values():
                    self._check(keys)
        elif isinstance(e, BinaryExpr):
            self._expr(e.left)
            self._expr(e.right)
        elif isinstance(e, (UnaryExpr, IncrementExpr, DecrementExpr)):
            self._expr(e.operand)
        elif isinstance(e, TernaryExpr):
            self._expr(e.condition)
            self._expr(e.consequent)
            self._expr(e.alternate)
        elif isinstance(e, IndexAccessExpr):
            self._expr(e.object)
            self._expr(e.index)
        elif isinstance(e, MemberExpr):
            self._expr(e.object)
        elif isinstance(e, ArrayLiteralExpr):
            for el in e.elements:
                self._expr(el)


def repeated_multi_sig_key_warnings(contract) -> list[str]:
    """The F-0935 warning texts of a contract, in source order."""
    out: list[str] = []
    for m in contract.methods:
        _Walk(m.name, out).stmts(m.body)
    return out
