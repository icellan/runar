"""ECDemo -- A stateless contract demonstrating every built-in elliptic curve
primitive available in Runar.

Runar provides 10 built-in functions for secp256k1 elliptic curve arithmetic.
These compile into Bitcoin Script opcodes that perform real EC math on-chain,
enabling advanced cryptographic protocols like Schnorr signatures, zero-knowledge
proofs, and key derivation -- all enforced by the Bitcoin network.

Curve: secp256k1
  - Field prime p = 2^256 - 2^32 - 977
  - Group order n = FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
  - Generator point G is a fixed curve point; ec_mul_gen(k) computes k*G
  - Points are 64 bytes: x[32] || y[32], big-endian unsigned, no prefix byte

How EC operations compile to Bitcoin Script:
  Each EC function expands into a sequence of stack operations during compilation.
  For example, ec_mul compiles to a 256-iteration double-and-add loop using
  Jacobian coordinates -- roughly 1,500 bytes of Script. ec_add uses affine
  addition with modular inverses -- roughly 800 bytes. The compiler handles all
  coordinate math automatically; the developer works with high-level point
  operations.

The 10 EC primitives:
  1. ec_point_x(p)            -- Extract x-coordinate from a point
  2. ec_point_y(p)            -- Extract y-coordinate from a point
  3. ec_make_point(x, y)      -- Construct a point from coordinates
  4. ec_on_curve(p)           -- Check if a point lies on the curve
  5. ec_add(a, b)             -- Add two curve points
  6. ec_mul(p, k)             -- Scalar multiplication: k * P
  7. ec_mul_gen(k)            -- Generator multiplication: k * G (optimized)
  8. ec_negate(p)             -- Negate a point: (x, p - y)
  9. ec_mod_reduce(v, m)      -- Modular reduction for group arithmetic
  10. ec_encode_compressed(p)  -- Compress to 33-byte public key format

This contract is stateless (SmartContract), so each method is an independent
spending condition. No signature checks are performed -- the focus is purely on
demonstrating EC operations.
"""

from runar import (
    SmartContract, Point, ByteString, Bigint, public, assert_,
    ec_add, ec_mul, ec_mul_gen, ec_negate, ec_on_curve,
    ec_mod_reduce, ec_encode_compressed, ec_make_point,
    ec_point_x, ec_point_y, EC_N,
)


class ECDemo(SmartContract):
    """Demonstrates every built-in elliptic curve primitive on secp256k1.

    Stores a single curve point ``pt`` as a contract property and exposes
    14 public methods -- one for each EC operation or algebraic property.
    """

    pt: Point

    def __init__(self, pt: Point):
        super().__init__(pt)
        self.pt = pt

    # -------------------------------------------------------------------
    # Coordinate extraction and construction
    # -------------------------------------------------------------------

    @public
    def check_x(self, expected_x: Bigint):
        """Extract the x-coordinate from the stored point and verify it
        matches the expected value.

        ``ec_point_x`` splits a 64-byte Point into its first 32 bytes
        (big-endian unsigned x-coordinate) and converts to a script number.

        Use cases: comparing public key x-coordinates, Schnorr signature
        verification (which only uses the x-coordinate).
        """
        assert_(ec_point_x(self.pt) == expected_x)

    @public
    def check_y(self, expected_y: Bigint):
        """Extract the y-coordinate from the stored point and verify it
        matches the expected value.

        ``ec_point_y`` splits a 64-byte Point into its last 32 bytes
        (big-endian unsigned y-coordinate) and converts to a script number.

        Use cases: full point comparison, parity checks for compressed encoding.
        """
        assert_(ec_point_y(self.pt) == expected_y)

    @public
    def check_make_point(self, x: Bigint, y: Bigint, expected_x: Bigint, expected_y: Bigint):
        """Construct a point from x and y coordinates, then verify the result
        matches the expected coordinates.

        ``ec_make_point(x, y)`` encodes each coordinate as a 32-byte big-endian
        unsigned integer and concatenates them into a 64-byte Point.

        Use cases: reconstructing points from stored coordinates, building
        points from external data.
        """
        p = ec_make_point(x, y)
        assert_(ec_point_x(p) == expected_x)
        assert_(ec_point_y(p) == expected_y)

    # -------------------------------------------------------------------
    # Curve membership
    # -------------------------------------------------------------------

    @public
    def check_on_curve(self):
        """Verify the stored point lies on the secp256k1 curve.

        ``ec_on_curve(p)`` checks the curve equation: y^2 === x^3 + 7 (mod p).
        Returns true if the point satisfies the equation, false otherwise.

        Use cases: validating untrusted points from transaction inputs before
        performing EC arithmetic (prevents invalid-curve attacks).
        """
        assert_(ec_on_curve(self.pt))

    # -------------------------------------------------------------------
    # Point arithmetic
    # -------------------------------------------------------------------

    @public
    def check_add(self, other: Point, expected_x: Bigint, expected_y: Bigint):
        """Add two curve points and verify the result.

        ``ec_add(a, b)`` performs elliptic curve point addition using the
        affine addition formula:
          lambda = (y2 - y1) / (x2 - x1) mod p
          x3 = lambda^2 - x1 - x2 mod p
          y3 = lambda(x1 - x3) - y1 mod p

        This compiles to ~800 bytes of Bitcoin Script including a modular
        inverse computation.

        Use cases: combining public keys (key aggregation), Schnorr multi-sig,
        Pedersen commitments (C = v*G + r*H).
        """
        result = ec_add(self.pt, other)
        assert_(ec_point_x(result) == expected_x)
        assert_(ec_point_y(result) == expected_y)

    @public
    def check_mul(self, scalar: Bigint, expected_x: Bigint, expected_y: Bigint):
        """Multiply the stored point by a scalar and verify the result.

        ``ec_mul(p, k)`` computes k * P using a 256-bit double-and-add algorithm
        in Jacobian coordinates (to avoid per-step modular inverses). The final
        result is converted back to affine coordinates.

        This is the most expensive EC operation: ~1,500 bytes of Bitcoin Script
        with a 256-iteration loop.

        Use cases: public key derivation (P = k*G), Diffie-Hellman shared
        secrets, BIP-32 child key derivation.
        """
        result = ec_mul(self.pt, scalar)
        assert_(ec_point_x(result) == expected_x)
        assert_(ec_point_y(result) == expected_y)

    @public
    def check_mul_gen(self, scalar: Bigint, expected_x: Bigint, expected_y: Bigint):
        """Multiply the generator point G by a scalar and verify the result.

        ``ec_mul_gen(k)`` is equivalent to ``ec_mul(EC_G, k)`` but the
        generator point is hardcoded into the compiled script, saving the
        overhead of pushing 64 bytes of point data.

        Use cases: deriving a public key from a private key (the fundamental
        operation in elliptic curve cryptography), generating nonce points
        for Schnorr proofs (R = r*G).
        """
        result = ec_mul_gen(scalar)
        assert_(ec_point_x(result) == expected_x)
        assert_(ec_point_y(result) == expected_y)

    # -------------------------------------------------------------------
    # Point negation
    # -------------------------------------------------------------------

    @public
    def check_negate(self, expected_neg_y: Bigint):
        """Negate the stored point and verify the result's y-coordinate.

        ``ec_negate(p)`` returns the point (x, field_prime - y). This is
        the additive inverse: P + (-P) = point at infinity.

        Use cases: subtraction of points (A - B = A + (-B)), cancellation
        checks in zero-knowledge proofs.
        """
        neg = ec_negate(self.pt)
        assert_(ec_point_y(neg) == expected_neg_y)

    @public
    def check_negate_roundtrip(self):
        """Verify that negating a point twice returns the original point.

        This demonstrates the involution property: -(-P) = P. Double negation
        is a no-op, which the compiler can optimize away at the ANF level.
        """
        neg1 = ec_negate(self.pt)
        neg2 = ec_negate(neg1)
        assert_(ec_point_x(neg2) == ec_point_x(self.pt))
        assert_(ec_point_y(neg2) == ec_point_y(self.pt))

    # -------------------------------------------------------------------
    # Modular arithmetic
    # -------------------------------------------------------------------

    @public
    def check_mod_reduce(self, value: Bigint, modulus: Bigint, expected: Bigint):
        """Perform modular reduction and verify the result.

        ``ec_mod_reduce(value, mod)`` computes ``((value % mod) + mod) % mod``. For mod > 0
        the result is in [0, mod - 1], never negative. mod is not checked: mod = 0
        aborts the script (OP_MOD by zero) and mod < 0 gives a non-positive result,
        e.g. (17, -5) -> -3. EC scalars are reduced mod n, but a residue is not a
        valid private key: a multiple of n reduces to 0, and keys are in [1, n - 1].
        Use cases: reducing Schnorr response values mod n, hash-to-scalar conversion.
        """
        assert_(ec_mod_reduce(value, modulus) == expected)

    # -------------------------------------------------------------------
    # Compressed encoding
    # -------------------------------------------------------------------

    @public
    def check_encode_compressed(self, expected: ByteString):
        """Compress the stored point to 33-byte public key format and verify.

        ``ec_encode_compressed(p)`` produces a 33-byte encoding: a prefix byte
        (0x02 if y is even, 0x03 if y is odd) followed by the 32-byte
        x-coordinate. This is the standard Bitcoin compressed public key format.

        Use cases: generating public key hashes for P2PKH addresses, comparing
        computed keys against stored key hashes, interoperating with standard
        Bitcoin tooling.
        """
        compressed = ec_encode_compressed(self.pt)
        assert_(compressed == expected)

    # -------------------------------------------------------------------
    # Algebraic properties
    # -------------------------------------------------------------------

    @public
    def check_mul_identity(self):
        """Verify that scalar multiplication by 1 is the identity operation.

        For any point P: 1 * P = P. This is a fundamental algebraic property
        and a useful sanity check that ec_mul handles the identity scalar.
        """
        result = ec_mul(self.pt, 1)
        assert_(ec_point_x(result) == ec_point_x(self.pt))
        assert_(ec_point_y(result) == ec_point_y(self.pt))

    @public
    def check_add_on_curve(self, other: Point):
        """Verify that the result of ec_add lies on the curve.

        Closure property: if A and B are on the curve, then A + B is also on
        the curve. This is guaranteed by the group law but serves as a
        correctness check for the EC addition implementation.
        """
        result = ec_add(self.pt, other)
        assert_(ec_on_curve(result))

    @public
    def check_mul_gen_on_curve(self, scalar: Bigint):
        """Verify that a generator multiplication result lies on the curve.

        For any scalar k, k * G must be a valid curve point. This tests the
        ec_mul_gen implementation produces points satisfying the curve equation.
        """
        result = ec_mul_gen(scalar)
        assert_(ec_on_curve(result))
