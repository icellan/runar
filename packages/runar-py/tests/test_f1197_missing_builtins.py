"""F-1197: builtins that the Python compiler accepts had no native definition, so
a contract that uses one could not be imported under pytest."""

import pytest

import runar


def test_every_builtin_the_compiler_accepts_has_a_native_definition():
    from runar_compiler.frontend import typecheck

    # bn254G1*: Go only by policy. len / pow / bool: contracts use Python's own.
    exempt = {"bn254G1Add", "bn254G1ScalarMul", "bn254G1Negate", "bn254G1OnCurve", "len", "pow", "bool", "divmod"}
    plain = lambda name: name.replace("_", "").lower()
    native = {plain(n) for n in dir(runar)} | {"int2str"}  # int_to_str
    missing = [n for n in typecheck.BUILTIN_FUNCTIONS if n not in exempt and plain(n) not in native]
    assert missing == []
    assert all(hasattr(runar, n) for n in runar.__all__)


CURVES = [
    ("p256", 32, 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF),
    ("p384", 48, 2**384 - 2**128 - 2**96 + 2**32 - 1),
]


@pytest.mark.parametrize("curve,size,p", CURVES, ids=["p256", "p384"])
def test_point_operations_apply_the_gates_of_the_script(curve, size, p):
    """The gates of p256-p384-codegen.ts, as in f0138_nist_point_gates_test.go."""
    add, mul, mul_gen, negate, on_curve, encode = (
        getattr(runar, f"{curve}_{op}")
        for op in ("add", "mul", "mul_gen", "negate", "on_curve", "encode_compressed")
    )
    point = lambda x, y: x.to_bytes(size, "big") + y.to_bytes(size, "big")
    zero = bytes(2 * size)
    g = mul_gen(1)
    x, y = int.from_bytes(g[:size], "big"), int.from_bytes(g[size:], "big")

    assert add(g, zero) == add(zero, g) == g
    assert add(g, negate(g)) == mul(g, 0) == mul(zero, 5) == mul_gen(0) == negate(zero) == zero
    assert mul(g, -1) == negate(g) == mul_gen(-1) == point(x, p - y)
    assert encode(g) == bytes([2 + (y & 1)]) + g[:size]
    assert encode(zero) == b"\x02" + bytes(size)

    # The predicate is total.
    assert on_curve(g) is True
    for blob in (zero, b"", g[:-1], g + b"\0", point(p, p), point(x, y ^ 1)):
        assert on_curve(blob) is False

    # Off the curve but canonical: negate and encode have no on-curve check.
    assert negate(point(1, 1)) == point(1, p - 1)
    assert encode(point(1, 1)) == b"\x03" + (1).to_bytes(size, "big")

    bad_blobs = (g[:-1], g + b"\0", point(p, 0), point(0, p))
    for bad in bad_blobs:
        for call in (lambda: add(bad, g), lambda: add(g, bad), lambda: mul(bad, 1), lambda: negate(bad), lambda: encode(bad)):
            with pytest.raises(ValueError):
                call()
    for scalar in (0, 1):  # R-157: refused before the ladder, whatever the scalar
        with pytest.raises(ValueError, match="neither on"):
            mul(point(1, 1), scalar)
    with pytest.raises(ValueError):  # N-252: the tangent at y = 0 is vertical
        add(point(5, 0), point(5, 0))


def test_byte_and_preimage_builtins():
    data = bytes(range(5))
    assert (runar.split(data, 2), runar.left(data, 2), runar.right(data, 2)) == (data[2:], data[:2], data[3:])
    assert runar.right(data, 0) == runar.left(data, 0) == runar.split(data, 5) == b""
    for cut in (runar.split, runar.left, runar.right):
        for n in (-1, 6):
            with pytest.raises(ValueError):
                cut(data, n)
    assert runar.to_byte_string(data) == data

    pkh = b"\x11" * 20
    assert runar.build_change_output(pkh, 5) == (
        (5).to_bytes(8, "little") + b"\x19\x76\xa9\x14" + pkh + b"\x88\xac")

    runar.exit(True)
    with pytest.raises(AssertionError):
        runar.exit(False)

    preimage = bytes(4) + b"\x01" * 32 + b"\x02" * 32 + b"\x03" * 32 + (7).to_bytes(4, "little") + bytes(80)
    assert runar.extract_hash_sequence(preimage) == b"\x02" * 32
    assert runar.extract_input_index(preimage) == 7
    assert runar.extract_outputs(preimage) == runar.extract_output_hash(preimage)
    assert runar.extract_sig_hash_type(preimage) == 0x41
    assert runar.extract_input_index(b"") == 0
