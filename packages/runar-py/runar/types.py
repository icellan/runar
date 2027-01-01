"""Runar type aliases and marker types.

Python's int is arbitrary precision — perfect for Bitcoin Script numbers.
All byte-string types use bytes for natural == comparison and binary ops.
"""

from typing import TypeVar, Generic

# Scalar types
Bigint = int
Int = int
Bool = bool

# Byte-string types
ByteString = bytes
PubKey = bytes
Sig = bytes
Addr = bytes
Sha256 = bytes
# Alias for Sha256. Cross-language parity with the Go SDK, where the type had
# to be renamed to Sha256Digest to free the identifier `Sha256` for a real
# hash function (runar.Sha256(x) compiles to OP_SHA256 in Script).
Sha256Digest = Sha256
Ripemd160 = bytes
SigHashPreimage = bytes
RabinSig = bytes
RabinPubKey = bytes
Point = bytes  # 64 bytes: x[32] || y[32], big-endian, no prefix
# P-256 point: x[32] || y[32] = 64 bytes (same shape as Point).
P256Point = bytes
# P-384 point: x[48] || y[48] = 96 bytes.
P384Point = bytes

# Readonly marker for stateful contract properties
T = TypeVar('T')

class Readonly(Generic[T]):
    """Marks a property as readonly in StatefulSmartContract."""
    pass


class EmbedAlways(Generic[T]):
    """Keeps a readonly property in the locking script even when no method
    reads it (N-093: the Python spelling of the ``@embedAlways`` directive).
    Composes with ``Readonly`` in either order."""
    pass


class _FixedArrayMeta(type):
    """Metaclass that makes ``FixedArray[T, N]`` subscriptable at runtime."""

    def __getitem__(cls, item):
        # ``FixedArray[T, N]`` — simply return a type alias that behaves like
        # a plain list at runtime. The Rúnar compiler reads the annotation
        # form directly from source, so this is only for runtime type hints
        # and test instances.
        return list


class FixedArray(list, metaclass=_FixedArrayMeta):
    """Compile-time fixed-size array marker.

    At runtime, ``FixedArray[T, N]`` behaves like ``list`` so contract
    tests can instantiate state with a plain Python list. The Rúnar
    compiler reads the annotation text and lowers it to
    ``FixedArrayType(element=T, length=N)``.
    """
    pass
