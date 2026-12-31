package runar.lang.types;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import runar.lang.Builtins;
import runar.lang.runtime.SimulatorContext;
import runar.lang.sdk.AnfInterpreter;
import runar.lang.sdk.Json;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * F-0199: {@link Bigint} must compute what the compiled script computes, for
 * every row of the shared table
 * {@code packages/runar-zig/src/fixtures/f0199-native-operators-onchain.json}
 * (derived on @bsv/sdk Spend, cross-checked on go-sdk).
 *
 * <p>Proves: every row, chained ones included, leaves the script's bytes and
 * gives the script's numeric reading, or throws where the script fails.
 *
 * <p>Does not prove: contracts that spell the operators on a raw
 * {@link BigInteger} ({@code a.and(b)}, {@code a.shiftLeft(n)}, {@code a.mod(b)}).
 * That is a JDK class and keeps its own semantics.
 */
class F0199NativeOperatorsTest {

    private record Row(List<String> rpn, String bytes, String num) {}

    @SuppressWarnings("unchecked")
    private static List<Row> rows() throws Exception {
        Path p = Paths.get(System.getProperty("user.dir"), "..", "runar-zig", "src", "fixtures",
            "f0199-native-operators-onchain.json");
        Map<String, Object> doc = (Map<String, Object>) Json.parse(Files.readString(p));
        List<Row> out = new ArrayList<>();
        for (Object o : (List<Object>) doc.get("rows")) {
            Map<String, Object> r = (Map<String, Object>) o;
            out.add(new Row((List<String>) (List<?>) r.get("rpn"), (String) r.get("bytes"), (String) r.get("num")));
        }
        assertTrue(out.size() > 200, "only " + out.size() + " rows");
        return out;
    }

    private static Bigint bool(boolean b) {
        return b ? Bigint.ONE : Bigint.ZERO;
    }

    /** Runs the postfix program; the result is a {@link Bigint} or a {@link ByteString}. */
    private static Object eval(List<String> rpn) {
        Deque<Bigint> stack = new ArrayDeque<>();
        for (String t : rpn) {
            if (t.matches("-?[0-9]+")) {
                stack.push(Bigint.of(new BigInteger(t)));
                continue;
            }
            Bigint b = stack.pop();
            if (t.equals("pack")) return Builtins.pack(b);
            Bigint r = switch (t) {
                case "not" -> b.not();
                case "neg" -> b.neg();
                case "abs" -> b.abs();
                default -> null;
            };
            if (r == null) {
                Bigint a = stack.pop();
                if (t.equals("num2bin")) return Builtins.num2bin(a, b);
                r = switch (t) {
                    case "add" -> a.plus(b);
                    case "sub" -> a.minus(b);
                    case "mul" -> a.times(b);
                    case "div" -> a.div(b);
                    case "mod" -> a.mod(b);
                    case "shl" -> a.shl(b);
                    case "shr" -> a.shr(b);
                    case "and" -> a.and(b);
                    case "or" -> a.or(b);
                    case "xor" -> a.xor(b);
                    case "eq" -> bool(a.eq(b));
                    case "ne" -> bool(a.neq(b));
                    case "lt" -> bool(a.lt(b));
                    case "le" -> bool(a.le(b));
                    case "gt" -> bool(a.gt(b));
                    case "ge" -> bool(a.ge(b));
                    case "safediv" -> Bigint.of(Builtins.safediv(a.value(), b.value()));
                    case "safemod" -> Bigint.of(Builtins.safemod(a.value(), b.value()));
                    case "divmod" -> Bigint.of(Builtins.divmod(a.value(), b.value()));
                    default -> throw new AssertionError("unmapped op " + t);
                };
            }
            stack.push(r);
        }
        return stack.pop();
    }

    @BeforeEach
    void enterSimulator() {
        SimulatorContext.enter();
    }

    @AfterEach
    void exitSimulator() {
        SimulatorContext.exit();
    }

    @Test
    void everyRowMatchesTheScript() throws Exception {
        List<String> bad = new ArrayList<>();
        for (Row row : rows()) {
            String bytes;
            String num = null;
            try {
                Object r = eval(row.rpn());
                if (r instanceof ByteString bs) {
                    bytes = HexFormat.of().formatHex(bs.toByteArray());
                } else {
                    Bigint n = (Bigint) r;
                    bytes = HexFormat.of().formatHex(n.scriptBytes());
                    try {
                        num = n.value().toString();
                    } catch (ArithmeticException e) {
                        num = "abort";
                    }
                }
            } catch (ArithmeticException | IllegalArgumentException | AnfInterpreter.InterpreterException e) {
                bytes = "abort";
            }
            if (!bytes.equals(row.bytes()) || !Objects.equals(num, row.num())) {
                bad.add(row + " but native bytes=" + bytes + " num=" + num);
            }
        }
        assertEquals(List.of(), bad);
    }

    @Test
    void aNonMinimalResultIsNotSilentlyReadAsANumber() {
        Bigint raw = Bigint.ONE.shr(Bigint.ONE); // the one-byte zero 0x00
        assertThrows(ArithmeticException.class, raw::value);
        assertThrows(ArithmeticException.class, () -> raw.equals(Bigint.ZERO));
        assertThrows(ArithmeticException.class, () -> raw.equals(BigInteger.ZERO));
        assertTrue(raw.toString().contains("00"), raw.toString());
        // OP_OR reads the raw byte, so the chain goes on.
        assertEquals(Bigint.of(5), raw.or(Bigint.of(5)));
    }
}
