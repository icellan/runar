"""Script semantics for the operators in a contract's method bodies (F-0199).

The compiler lowers ``<< >> & | ^ ~`` to opcodes that work on the operand's
script-number BYTES, and ``// / %`` to opcodes that truncate toward zero. A
Python ``int`` does neither, so a native test could pass where the deployed
script fails: ``5 & 256`` is 0 in Python and aborts on chain, ``~5`` is -6 in
Python and -122 on chain, ``-7 // 2`` is -4 in Python and -3 on chain.

``apply_script_operators`` runs when a contract class is defined. It re-reads
the class's source and recompiles its methods with those operators (and ``**``,
which is the ``pow`` builtin) and ``data[i]`` calling the functions below. Contract source,
argument types and results do not change: values stay plain ``int`` / ``bytes``.
Only the contract's own methods are affected; test code keeps Python's
operators.

A byte operator can leave bytes that are not a minimally encoded number:
``1 >> 1`` is the byte ``00``, and every numeric opcode refuses it. That result
is a ``RawNumber``. Another byte operator, ``num2bin`` or ``pack`` may consume it;
any numeric read of it raises, as the script would fail.
"""

import ast
import copy
import functools
import linecache
import operator
import types
from typing import Any, Callable

_OPS_NAME = '__runar_script_ops__'


def _is_number(x: Any) -> bool:
    # A Rúnar boolean is not an operand of these operators.
    return isinstance(x, RawNumber) or (isinstance(x, int) and not isinstance(x, bool))


def _encode(x: Any) -> bytes:
    from runar.sdk.anf_interpreter import _snum_encode
    return x.script_bytes if isinstance(x, RawNumber) else _snum_encode(x)


def _decode(data: bytes) -> Any:
    from runar.builtins import bin2num
    n = bin2num(data)
    return n if _encode(n) == data else RawNumber(data)


def _numeric(x: Any) -> int:
    if isinstance(x, RawNumber):
        x._refuse()
    return x


class RawNumber:
    """A script stack item left by a byte operator that is not a minimally
    encoded number. Byte operators, ``num2bin`` and ``pack`` accept it; reading
    it as a number raises ``ValueError``."""

    __slots__ = ('script_bytes',)

    def __init__(self, script_bytes: bytes) -> None:
        self.script_bytes = script_bytes

    def __repr__(self) -> str:
        return f'RawNumber({self.script_bytes.hex()})'

    def _refuse(self, *_: Any) -> Any:
        raise ValueError(
            f'non-minimally encoded script number {self.script_bytes.hex()}: '
            'the script fails when it reads this value as a number'
        )

    __eq__ = __ne__ = __lt__ = __le__ = __gt__ = __ge__ = _refuse  # type: ignore[assignment]
    __bool__ = __int__ = __index__ = __float__ = _refuse
    __neg__ = __pos__ = __abs__ = _refuse
    __add__ = __radd__ = __sub__ = __rsub__ = __mul__ = __rmul__ = _refuse
    __floordiv__ = __rfloordiv__ = __truediv__ = __rtruediv__ = _refuse
    __mod__ = __rmod__ = __divmod__ = __rdivmod__ = __pow__ = __rpow__ = _refuse
    __hash__ = None  # type: ignore[assignment]

    def __and__(self, o: Any) -> Any: return _raw_op(and_, self, o)
    def __rand__(self, o: Any) -> Any: return _raw_op(and_, self, o)
    def __or__(self, o: Any) -> Any: return _raw_op(or_, self, o)
    def __ror__(self, o: Any) -> Any: return _raw_op(or_, self, o)
    def __xor__(self, o: Any) -> Any: return _raw_op(xor, self, o)
    def __rxor__(self, o: Any) -> Any: return _raw_op(xor, self, o)
    def __lshift__(self, o: Any) -> Any: return _raw_op(lshift, self, o)
    def __rshift__(self, o: Any) -> Any: return _raw_op(rshift, self, o)
    __rlshift__ = __rrshift__ = _refuse  # a shift count is read as a number
    def __invert__(self) -> Any: return invert(self)


def _raw_op(fn: Callable, raw: RawNumber, o: Any) -> Any:
    return fn(raw, o) if _is_number(o) else NotImplemented


# Operands of any other type (a bool, a set, a type annotation inside the
# method, ...) keep Python's operator.

def _shift(op: str, host: Callable, a: Any, b: Any) -> Any:
    if not (_is_number(a) and _is_number(b)):
        return host(a, b)
    from runar.sdk.anf_interpreter import _script_number_shift_bytes
    data = _encode(a)
    # A count past the operand's width clears every bit, however large it is.
    return _decode(_script_number_shift_bytes(op, data, min(_numeric(b), len(data) * 8)))


def lshift(a: Any, b: Any) -> Any:
    return _shift('<<', operator.lshift, a, b)


def rshift(a: Any, b: Any) -> Any:
    return _shift('>>', operator.rshift, a, b)


def _bitwise(op: str, host: Callable, a: Any, b: Any) -> Any:
    from runar.sdk.anf_interpreter import _script_number_bitwise_bytes
    if _is_number(a) and _is_number(b):
        return _decode(_script_number_bitwise_bytes(op, _encode(a), _encode(b)))
    if isinstance(a, bytes) and isinstance(b, bytes):
        return _script_number_bitwise_bytes(op, a, b)
    return host(a, b)


def and_(a: Any, b: Any) -> Any:
    return _bitwise('&', operator.and_, a, b)


def or_(a: Any, b: Any) -> Any:
    return _bitwise('|', operator.or_, a, b)


def xor(a: Any, b: Any) -> Any:
    return _bitwise('^', operator.xor, a, b)


def invert(a: Any) -> Any:
    from runar.sdk.anf_interpreter import _script_number_invert_bytes
    if _is_number(a):
        return _decode(_script_number_invert_bytes(_encode(a)))
    if isinstance(a, bytes):
        return _script_number_invert_bytes(a)
    return operator.invert(a)


def div(a: Any, b: Any) -> Any:
    if not (_is_number(a) and _is_number(b)):
        return operator.floordiv(a, b)
    from runar.builtins import _script_div
    return _script_div(_numeric(a), _numeric(b), 'OP_DIV')


def mod(a: Any, b: Any) -> Any:
    if not (_is_number(a) and _is_number(b)):
        return operator.mod(a, b)
    from runar.builtins import _script_mod
    return _script_mod(_numeric(a), _numeric(b), 'OP_MOD')


def power(a: Any, b: Any) -> Any:
    from runar.builtins import pow_
    return pow_(_numeric(a), _numeric(b))


def index(obj: Any, key: Any) -> Any:
    """``data[i]`` on a ByteString is one unsigned byte. The script fails when
    there is no byte at ``i``; ``data[-1]`` is not the last one (F-1420). The
    same holds for the elements of a FixedArray, a list here (F-0721)."""
    if isinstance(obj, bytes) and _is_number(key):
        i = _numeric(key)
        if not 0 <= i < len(obj):
            raise ValueError(f'index {i} is outside a ByteString of {len(obj)} bytes')
        return obj[i]
    return obj[slot(obj, key)]


def slot(obj: Any, key: Any) -> Any:
    """``key``, refused when ``obj`` is a FixedArray with no element there."""
    if isinstance(obj, list) and _is_number(key):
        key = _numeric(key)
        if not 0 <= key < len(obj):
            raise ValueError(f'index {key} is outside a FixedArray of {len(obj)} elements')
    return key


class Operand:
    """The right-hand side of an augmented assignment in a rewritten method.

    ``x <<= y`` becomes ``x <<= Operand(y)``. ``int`` and ``bytes`` do not know
    the type, so Python calls the reflected method here. That keeps the target
    evaluated once, which rewriting to ``x = lshift(x, y)`` would not.
    """

    __slots__ = ('value',)

    def __init__(self, value: Any) -> None:
        self.value = value

    def __rlshift__(self, a: Any) -> Any: return lshift(a, self.value)
    def __rrshift__(self, a: Any) -> Any: return rshift(a, self.value)
    def __rand__(self, a: Any) -> Any: return and_(a, self.value)
    def __ror__(self, a: Any) -> Any: return or_(a, self.value)
    def __rxor__(self, a: Any) -> Any: return xor(a, self.value)
    def __rfloordiv__(self, a: Any) -> Any: return div(a, self.value)
    __rtruediv__ = __rfloordiv__
    def __rmod__(self, a: Any) -> Any: return mod(a, self.value)
    def __rpow__(self, a: Any) -> Any: return power(a, self.value)


# ---------------------------------------------------------------------------
# Rewriting a contract class
# ---------------------------------------------------------------------------

_BINARY = {
    ast.LShift: 'lshift', ast.RShift: 'rshift', ast.BitAnd: 'and_', ast.BitOr: 'or_',
    ast.BitXor: 'xor', ast.FloorDiv: 'div', ast.Div: 'div', ast.Mod: 'mod', ast.Pow: 'power',
}


class _Rewriter(ast.NodeTransformer):
    @staticmethod
    def _call(node: ast.expr, name: str, *args: ast.expr) -> ast.expr:
        func = ast.Attribute(ast.Name(_OPS_NAME, ast.Load()), name, ast.Load())
        return ast.fix_missing_locations(ast.copy_location(ast.Call(func, list(args), []), node))

    def visit_BinOp(self, node: ast.BinOp) -> ast.expr:
        self.generic_visit(node)
        name = _BINARY.get(type(node.op))
        return self._call(node, name, node.left, node.right) if name else node

    def visit_UnaryOp(self, node: ast.UnaryOp) -> ast.expr:
        self.generic_visit(node)
        return self._call(node, 'invert', node.operand) if isinstance(node.op, ast.Invert) else node

    def visit_Subscript(self, node: ast.Subscript) -> ast.expr:
        self.generic_visit(node)
        if isinstance(node.slice, (ast.Slice, ast.Tuple)):
            return node
        if not isinstance(node.ctx, ast.Load):
            node.slice = self._call(node.slice, 'slot', copy.deepcopy(node.value), node.slice)
            return node
        return self._call(node, 'index', node.value, node.slice)

    def visit_AugAssign(self, node: ast.AugAssign) -> ast.stmt:
        self.generic_visit(node)
        if type(node.op) in _BINARY:
            node.value = self._call(node.value, 'Operand', node.value)
        return node


@functools.lru_cache(maxsize=None)
def _rewritten_code(filename: str, source: str) -> dict:
    """``{(name, first line): code}`` for every function in the file."""
    tree = _Rewriter().visit(ast.parse(source, filename))
    found: dict = {}
    todo = [compile(tree, filename, 'exec', dont_inherit=True)]
    while todo:
        for const in todo.pop().co_consts:
            if isinstance(const, types.CodeType):
                found[(const.co_name, const.co_firstlineno)] = const
                todo.append(const)
    return found


def minimal(value: Any) -> Any:
    """``value`` as the state continuation writes it: OP_NUM2BIN turns a raw
    number into a plain one. Lists (FixedArray) are converted in place."""
    if isinstance(value, RawNumber):
        from runar.builtins import bin2num
        return bin2num(value.script_bytes)
    if isinstance(value, list):
        value[:] = [minimal(v) for v in value]
    return value


def _spend(fn: Callable) -> Callable:
    """Wrap a public method of a stateful contract: when the outermost call
    ends, the state holds minimal numbers, as the next spend would read them."""
    @functools.wraps(fn)
    def method(self: Any, *args: Any, **kwargs: Any) -> Any:
        if self.__dict__.get('_runar_in_spend'):
            return fn(self, *args, **kwargs)
        self.__dict__['_runar_in_spend'] = True
        try:
            return fn(self, *args, **kwargs)
        finally:
            del self.__dict__['_runar_in_spend']
            for name, value in self.__dict__.items():
                self.__dict__[name] = minimal(value)
    return method


def apply_script_operators(cls: type) -> None:
    """Give the methods defined in ``cls`` Script's operators.

    Raises ``RuntimeError`` when a method's source cannot be read: running it
    with Python's operators would be a silent wrong answer. That holds for every
    method, because Python folds constant expressions such as ``~5`` and leaves
    no trace of the operator.
    """
    import runar.script_ops as ops
    for name, member in list(vars(cls).items()):
        fn = member.__func__ if isinstance(member, (staticmethod, classmethod)) else member
        if not isinstance(fn, types.FunctionType) or fn.__module__ == 'runar.base':
            continue
        code = fn.__code__
        linecache.checkcache(code.co_filename)
        source = ''.join(linecache.getlines(code.co_filename, fn.__globals__))
        new = None
        if source:
            try:
                new = _rewritten_code(code.co_filename, source).get((code.co_name, code.co_firstlineno))
            except SyntaxError:
                pass
        if new is None or new.co_freevars != code.co_freevars:
            raise RuntimeError(
                f'{cls.__name__}.{name}: its source ({code.co_filename}) is not readable, so it '
                'cannot run with Script semantics. Load the contract from a file.'
            )
        fn.__globals__[_OPS_NAME] = ops
        fn.__code__ = new


def wrap_public_methods(cls: type) -> None:
    for name, fn in list(vars(cls).items()):
        if isinstance(fn, types.FunctionType) and getattr(fn, '_runar_public', False):
            setattr(cls, name, _spend(fn))
