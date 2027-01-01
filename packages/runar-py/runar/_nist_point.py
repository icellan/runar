"""The P-256 / P-384 point builtins a contract calls (F-1197).

A point is ``x || y``, big-endian, and all zero bytes are the point at infinity.
Every operation refuses (ValueError) what the compiled script refuses, see
packages/runar-compiler/src/passes/p256-p384-codegen.ts: a wrong length or a
coordinate >= p, a ``mul`` operand that is neither on the curve nor infinity
(R-157), and a doubling at y = 0 (N-252). ``add``, ``negate`` and
``encode_compressed`` do not check that a point is on the curve, as the script
does not. ``on_curve`` is a predicate: it answers False and never raises.
"""


class PointOps:
    def __init__(self, name, size, p, b, generator, point_add, point_mul):
        self._name, self._size, self._p, self._b = name, size, p, b
        self._generator, self._point_add, self._point_mul = generator, point_add, point_mul

    def _decode(self, op, point):
        size = self._size
        if len(point) != 2 * size:
            raise ValueError(f"{self._name}_{op}: point must be {2 * size} bytes, got {len(point)}")
        x, y = int.from_bytes(point[:size], "big"), int.from_bytes(point[size:], "big")
        if x >= self._p or y >= self._p:
            raise ValueError(
                f"{self._name}_{op}: point coordinate is not a canonical field element (x and y must be < p)")
        return (None, None) if x == y == 0 else (x, y)

    def _encode(self, x, y) -> bytes:
        return (x or 0).to_bytes(self._size, "big") + (y or 0).to_bytes(self._size, "big")

    def add(self, a: bytes, b: bytes) -> bytes:
        ax, ay = self._decode("add", a)
        bx, by = self._decode("add", b)
        if (ax, ay) == (bx, by) and ay == 0:
            raise ValueError(f"{self._name}_add: cannot double a point with y = 0 (the tangent is vertical)")
        return self._encode(*self._point_add(ax, ay, bx, by))

    def mul(self, point: bytes, k: int) -> bytes:
        x, y = self._decode("mul", point)
        if x is None:
            return self._encode(None, None)
        if not self.on_curve(point):
            raise ValueError(f"{self._name}_mul: point is neither on the curve nor the point at infinity")
        return self._encode(*self._point_mul(x, y, k))

    def mul_gen(self, k: int) -> bytes:
        return self._encode(*self._point_mul(*self._generator, k))

    def negate(self, point: bytes) -> bytes:
        x, y = self._decode("negate", point)
        return self._encode(x, -(y or 0) % self._p)

    def on_curve(self, point: bytes) -> bool:
        try:
            x, y = self._decode("on_curve", point)
        except ValueError:
            return False
        return x is not None and (y * y - (x * x * x - 3 * x + self._b)) % self._p == 0

    def encode_compressed(self, point: bytes) -> bytes:
        x, y = self._decode("encode_compressed", point)
        return bytes([2 + ((y or 0) & 1)]) + (x or 0).to_bytes(self._size, "big")
