package runar.lang.types;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;

import runar.lang.runtime.MockCrypto;
import runar.lang.sdk.AnfInterpreter;

/**
 * Convenience wrapper around {@link BigInteger} exposing Rúnar-named
 * methods so contract bodies written in Java can express arithmetic
 * without spelling out {@code add}/{@code subtract}/{@code multiply}
 * every time. The Rúnar Java parser recognises these method calls and
 * lowers them to the canonical arithmetic AST ({@code BinaryExpr} /
 * {@code UnaryExpr}), so the compiled Bitcoin Script is byte-identical
 * to what you would get from the {@code BigInteger.add}/{@code subtract}
 * spelling or from writing {@code a + b} on raw {@code BigInteger}
 * operands.
 *
 * <p>Instances are immutable; every method returns a new {@code Bigint}.
 * Equality matches the wrapped {@link BigInteger}.
 *
 * <p>The operators compute what the compiled script computes (F-0199), which is
 * not what {@link BigInteger} computes. {@code shl}, {@code shr}, {@code and},
 * {@code or}, {@code xor} and {@code not} work on the operand's script-number
 * BYTES: they keep the byte length, and {@code and}/{@code or}/{@code xor}
 * throw when the lengths differ. {@code div} and {@code mod} truncate toward
 * zero. A byte operator can leave bytes that are not a minimally encoded
 * number ({@code 1 >> 1} is the byte {@code 00}). Such a value may go into
 * another byte operator or {@code num2bin}; reading it as a number, including
 * {@link #value()} and {@link #equals(Object)}, throws
 * {@link ArithmeticException}, because the script fails there too.
 *
 * <h2>Method catalogue</h2>
 * <table>
 *   <caption>Bigint methods recognised by the parser</caption>
 *   <tr><th>method</th><th>AST lowering</th></tr>
 *   <tr><td>{@code plus(b)}</td>   <td>{@code BinaryExpr(ADD, a, b)}</td></tr>
 *   <tr><td>{@code minus(b)}</td>  <td>{@code BinaryExpr(SUB, a, b)}</td></tr>
 *   <tr><td>{@code times(b)}</td>  <td>{@code BinaryExpr(MUL, a, b)}</td></tr>
 *   <tr><td>{@code div(b)}</td>    <td>{@code BinaryExpr(DIV, a, b)}</td></tr>
 *   <tr><td>{@code mod(b)}</td>    <td>{@code BinaryExpr(MOD, a, b)}</td></tr>
 *   <tr><td>{@code shl(b)}</td>    <td>{@code BinaryExpr(SHL, a, b)}</td></tr>
 *   <tr><td>{@code shr(b)}</td>    <td>{@code BinaryExpr(SHR, a, b)}</td></tr>
 *   <tr><td>{@code and(b)}</td>    <td>{@code BinaryExpr(BIT_AND, a, b)}</td></tr>
 *   <tr><td>{@code or(b)}</td>     <td>{@code BinaryExpr(BIT_OR, a, b)}</td></tr>
 *   <tr><td>{@code xor(b)}</td>    <td>{@code BinaryExpr(BIT_XOR, a, b)}</td></tr>
 *   <tr><td>{@code gt(b)}</td>     <td>{@code BinaryExpr(GT, a, b)}</td></tr>
 *   <tr><td>{@code lt(b)}</td>     <td>{@code BinaryExpr(LT, a, b)}</td></tr>
 *   <tr><td>{@code ge(b)}</td>     <td>{@code BinaryExpr(GE, a, b)}</td></tr>
 *   <tr><td>{@code le(b)}</td>     <td>{@code BinaryExpr(LE, a, b)}</td></tr>
 *   <tr><td>{@code eq(b)}</td>     <td>{@code BinaryExpr(EQ, a, b)}</td></tr>
 *   <tr><td>{@code neq(b)}</td>    <td>{@code BinaryExpr(NEQ, a, b)}</td></tr>
 *   <tr><td>{@code neg()}</td>     <td>{@code UnaryExpr(NEG, a)}</td></tr>
 *   <tr><td>{@code abs()}</td>     <td>{@code CallExpr(abs, a)}</td></tr>
 * </table>
 */
public final class Bigint {

    public static final Bigint ZERO = new Bigint(BigInteger.ZERO);
    public static final Bigint ONE = new Bigint(BigInteger.ONE);
    public static final Bigint TWO = new Bigint(BigInteger.TWO);
    public static final Bigint TEN = new Bigint(BigInteger.TEN);

    /** Null when {@link #raw} holds a stack item that is not a minimal number. */
    private final BigInteger value;
    private final byte[] raw;

    public Bigint(BigInteger value) {
        this.value = Objects.requireNonNull(value, "value");
        this.raw = null;
    }

    private Bigint(byte[] raw) {
        this.value = null;
        this.raw = raw;
    }

    /** The value a byte opcode leaves on the stack. */
    private static Bigint fromScriptBytes(byte[] bytes) {
        BigInteger n = MockCrypto.decodeScriptNumber(bytes);
        return Arrays.equals(MockCrypto.encodeScriptNumber(n), bytes) ? new Bigint(n) : new Bigint(bytes);
    }

    public Bigint(long value) {
        this(BigInteger.valueOf(value));
    }

    public static Bigint of(long v) {
        return new Bigint(BigInteger.valueOf(v));
    }

    public static Bigint of(BigInteger v) {
        return new Bigint(v);
    }

    /**
     * The numeric value.
     *
     * @throws ArithmeticException when a shift or bitwise operator left bytes
     *     that are not a minimally encoded script number: every numeric opcode
     *     fails on them.
     */
    public BigInteger value() {
        if (value == null) {
            throw new ArithmeticException("non-minimally encoded script number " + this
                + ": the script fails when it reads this value as a number");
        }
        return value;
    }

    /** The bytes this value occupies on the script stack. */
    public byte[] scriptBytes() {
        return value == null ? raw.clone() : MockCrypto.encodeScriptNumber(value);
    }

    // -----------------------------------------------------------------
    // Arithmetic — recognised by the Rúnar Java parser and lowered to
    // BinaryExpr / UnaryExpr during AST conversion.
    // -----------------------------------------------------------------

    public Bigint plus(Bigint other)  { return new Bigint(value().add(other.value())); }
    public Bigint minus(Bigint other) { return new Bigint(value().subtract(other.value())); }
    public Bigint times(Bigint other) { return new Bigint(value().multiply(other.value())); }
    public Bigint div(Bigint other)   { return new Bigint(value().divide(other.value())); }
    /** OP_MOD: the remainder takes the dividend's sign. */
    public Bigint mod(Bigint other)   { return new Bigint(value().remainder(other.value())); }

    public Bigint shl(Bigint other) { return shift("<<", other); }
    public Bigint shr(Bigint other) { return shift(">>", other); }

    public Bigint and(Bigint other) { return bitwise("&", other); }
    public Bigint or(Bigint other)  { return bitwise("|", other); }
    public Bigint xor(Bigint other) { return bitwise("^", other); }

    private Bigint shift(String op, Bigint count) {
        return fromScriptBytes(AnfInterpreter.scriptNumberShiftBytes(op, scriptBytes(), count.value()));
    }

    private Bigint bitwise(String op, Bigint other) {
        return fromScriptBytes(AnfInterpreter.scriptNumberBitwiseBytes(op, scriptBytes(), other.scriptBytes()));
    }

    public boolean gt(Bigint other)  { return value().compareTo(other.value()) >  0; }
    public boolean lt(Bigint other)  { return value().compareTo(other.value()) <  0; }
    public boolean ge(Bigint other)  { return value().compareTo(other.value()) >= 0; }
    public boolean le(Bigint other)  { return value().compareTo(other.value()) <= 0; }
    public boolean eq(Bigint other)  { return value().equals(other.value()); }
    public boolean neq(Bigint other) { return !value().equals(other.value()); }

    public Bigint neg() { return new Bigint(value().negate()); }
    public Bigint abs() { return new Bigint(value().abs()); }
    /**
     * Bitwise NOT. OP_INVERT flips every bit of the operand's script-number
     * bytes, so {@code not(5)} is {@code -122}, not {@code BigInteger#not()}'s
     * {@code -6}. Lowers to the Rúnar {@code ~} unary operator in every
     * frontend parser.
     */
    public Bigint not() { return fromScriptBytes(AnfInterpreter.scriptNumberInvertBytes(scriptBytes())); }

    // -----------------------------------------------------------------
    // Value semantics
    // -----------------------------------------------------------------

    @Override
    public boolean equals(Object o) {
        return o instanceof Bigint that && value().equals(that.value());
    }

    /**
     * Value-equality overload against a raw {@link BigInteger}. The Rúnar
     * {@code len} builtin returns the numeric {@code bigint} type (here a
     * {@code Bigint}); contract bodies written in Java that compare its
     * result with a {@code BigInteger} literal — e.g.
     * {@code len(bytes).equals(BigInteger.valueOf(33))} — bind to this
     * overload so the comparison evaluates on the wrapped value rather
     * than failing the {@code instanceof Bigint} check in
     * {@link #equals(Object)}.
     */
    public boolean equals(BigInteger other) {
        return other != null && value().equals(other);
    }

    @Override
    public int hashCode() {
        return value == null ? Arrays.hashCode(raw) : value.hashCode();
    }

    @Override
    public String toString() {
        return value == null ? "0x" + HexFormat.of().formatHex(raw) : value.toString();
    }
}
