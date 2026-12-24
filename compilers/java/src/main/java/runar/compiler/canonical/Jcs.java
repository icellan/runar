package runar.compiler.canonical;

import java.lang.reflect.Method;
import java.lang.reflect.RecordComponent;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import runar.compiler.ir.anf.ConstValue;
import runar.compiler.ir.stack.PushValue;
import runar.compiler.passes.IRInputLimits;

/**
 * RFC 8785 / JCS (JSON Canonicalization Scheme) serialiser.
 *
 * <p>Produces a deterministic, byte-identical JSON string for any of
 * the value shapes the Rúnar compiler emits. Reference implementation:
 * {@code packages/runar-ir-schema/src/canonical-json.ts}. The two MUST
 * produce byte-identical output for the same input structures;
 * {@code JcsTest} verifies this against hand-computed expected outputs.
 *
 * <h2>Supported value types</h2>
 * <ul>
 *   <li>{@code null} &rarr; {@code null}</li>
 *   <li>{@link Boolean} &rarr; {@code true} / {@code false}</li>
 *   <li>{@link BigInteger} &rarr; bare JSON integer</li>
 *   <li>{@link String} &rarr; JSON string, escaped per
 *       {@code JSON.stringify} semantics (RFC 8785 §3.2.2.2)</li>
 *   <li>{@link java.util.List} &rarr; JSON array</li>
 *   <li>{@link java.util.Map Map&lt;String, ?&gt;} &rarr; JSON object,
 *       keys sorted by UTF-16 code-unit ordering</li>
 *   <li>{@link Record} &rarr; JSON object built from record components,
 *       keys sorted. Fields whose accessor returns {@code null} are
 *       OMITTED. If the record declares a no-argument {@code kind()}
 *       method (as sealed-interface variants in the Rúnar ANF IR do),
 *       its result is emitted as a synthetic {@code "kind"} field.
 *       Alternatively, a no-argument {@code op()} method (as used by
 *       Stack IR variants) is emitted as a synthetic {@code "op"}
 *       field. A record should declare at most one of the two.</li>
 *   <li>{@link ConstValue} &rarr; delegated to {@link ConstValue#raw()}
 *       so that LoadConst wrappers emit the raw value rather than a
 *       nested object.</li>
 *   <li>{@link PushValue} &rarr; delegated to {@link PushValue#raw()}
 *       so that PushOp's {@code value} field emits the raw payload
 *       (hex string, bare integer, or boolean) rather than a nested
 *       object.</li>
 * </ul>
 *
 * <p><strong>Not supported</strong> (ANF IR does not use them):
 * {@code double}, {@code float}, {@link Double}, {@link Float}, and any
 * other {@link Number} that is not a {@link BigInteger}. Attempting to
 * serialise such a value throws {@link IllegalArgumentException} —
 * matches the TS "canonical JSON does not support" throw.
 */
public final class Jcs {

    private Jcs() {}

    /**
     * F-0591: thrown for input canonical JSON refuses (an unpaired surrogate or
     * an over-size string / output). An {@link IllegalArgumentException}, so
     * callers that already catch that keep working; the CLI catches this type
     * to print a diagnostic instead of a stack trace.
     */
    public static final class CanonicalJsonException extends IllegalArgumentException {
        CanonicalJsonException(String message) {
            super(message);
        }
    }

    // ---------------------------------------------------------------
    // Public API
    // ---------------------------------------------------------------

    /**
     * Mirrors {@code InputLimits.MAX_STRING_BYTES} (4 MiB) from the TS schema
     * package: the UTF-8 length one string value (or object key) may have.
     */
    public static final int MAX_STRING_BYTES = 4 * 1024 * 1024;

    /**
     * Serialise a value to canonical JSON.
     *
     * <p>F-0591: like the TS reference, this refuses an unpaired UTF-16
     * surrogate (it would leave the CLI as "?"), a string over
     * {@link #MAX_STRING_BYTES} and an output over
     * {@link IRInputLimits#MAX_IR_BYTES}, with the reference's messages.
     */
    public static String stringify(Object value) {
        StringBuilder sb = new StringBuilder();
        write(value, sb, new IdentityHashMap<>());
        long bytes = utf8Length(sb);
        if (bytes > IRInputLimits.MAX_IR_BYTES) {
            throw new CanonicalJsonException("canonical JSON output exceeds "
                + IRInputLimits.MAX_IR_BYTES + " bytes (actual " + bytes + ")");
        }
        return sb.toString();
    }

    /** UTF-8 length as {@code Buffer.byteLength} counts it: an unpaired surrogate is 3 bytes. */
    private static long utf8Length(CharSequence s) {
        long n = 0;
        final int len = s.length();
        for (int i = 0; i < len; i++) {
            char c = s.charAt(i);
            if (c < 0x80) {
                n += 1;
            } else if (c < 0x800) {
                n += 2;
            } else if (Character.isHighSurrogate(c) && i + 1 < len && Character.isLowSurrogate(s.charAt(i + 1))) {
                n += 4;
                i++;
            } else {
                n += 3;
            }
        }
        return n;
    }

    private static void checkString(String s) {
        long bytes = utf8Length(s);
        if (bytes > MAX_STRING_BYTES) {
            throw new CanonicalJsonException("canonical JSON string field exceeds "
                + MAX_STRING_BYTES + " bytes (actual " + bytes + ")");
        }
        final int len = s.length();
        for (int i = 0; i < len; i++) {
            char c = s.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= len || !Character.isLowSurrogate(s.charAt(i + 1))) {
                    throw new CanonicalJsonException(
                        String.format("canonical JSON: lone high surrogate U+%04X in string", (int) c));
                }
                i++;
            } else if (Character.isLowSurrogate(c)) {
                throw new CanonicalJsonException(
                    String.format("canonical JSON: lone low surrogate U+%04X in string", (int) c));
            }
        }
    }

    // ---------------------------------------------------------------
    // Core dispatch
    // ---------------------------------------------------------------

    private static void write(Object value, StringBuilder sb, IdentityHashMap<Object, Boolean> seen) {
        if (value == null) {
            sb.append("null");
            return;
        }

        if (value instanceof Boolean b) {
            sb.append(b ? "true" : "false");
            return;
        }

        if (value instanceof BigInteger bi) {
            sb.append(bi.toString(10));
            return;
        }

        if (value instanceof String s) {
            writeString(s, sb);
            return;
        }

        if (value instanceof ConstValue cv) {
            write(cv.raw(), sb, seen);
            return;
        }

        if (value instanceof PushValue pv) {
            write(pv.raw(), sb, seen);
            return;
        }

        if (value instanceof Integer || value instanceof Long || value instanceof Short || value instanceof Byte) {
            sb.append(((Number) value).longValue());
            return;
        }

        if (value instanceof Number) {
            // Only true floating-point types (Float, Double, BigDecimal) are
            // rejected — JCS / RFC 8785 forbids non-integer numbers in this
            // codebase's contract IR.
            throw new IllegalArgumentException(
                "canonical JSON does not support floating-point numbers (" + value.getClass().getName() + ")"
            );
        }

        if (value instanceof Character) {
            throw new IllegalArgumentException("canonical JSON does not support Character");
        }

        // Collections and records go through cycle detection.
        detectCycle(seen, value);

        if (value instanceof List<?> list) {
            writeArray(list, sb, seen);
        } else if (value instanceof Map<?, ?> map) {
            writeObject(map, sb, seen);
        } else if (value.getClass().isRecord()) {
            writeRecord(value, sb, seen);
        } else if (value instanceof Enum<?> e) {
            // Use a .canonical() accessor if available; otherwise fall
            // back to enum constant name.
            Method m = findNoArgStringMethod(e.getClass(), "canonical");
            if (m != null) {
                try {
                    Object v = m.invoke(e);
                    write(v, sb, seen);
                } catch (ReflectiveOperationException ex) {
                    throw new RuntimeException("failed to invoke canonical() on " + e.getClass().getName(), ex);
                }
            } else {
                writeString(e.name(), sb);
            }
        } else {
            throw new IllegalArgumentException(
                "canonical JSON does not support " + value.getClass().getName()
            );
        }

        seen.remove(value);
    }

    private static void detectCycle(IdentityHashMap<Object, Boolean> seen, Object value) {
        if (seen.put(value, Boolean.TRUE) != null) {
            throw new IllegalArgumentException("canonical JSON does not support circular references");
        }
    }

    // ---------------------------------------------------------------
    // Strings — JSON.stringify-compatible escaping (RFC 8785 §3.2.2.2)
    // ---------------------------------------------------------------

    private static void writeString(String s, StringBuilder sb) {
        checkString(s);
        sb.append('"');
        final int len = s.length();
        for (int i = 0; i < len; i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append("\\u");
                        appendHex4(sb, c);
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
    }

    private static void appendHex4(StringBuilder sb, int v) {
        for (int shift = 12; shift >= 0; shift -= 4) {
            int nibble = (v >> shift) & 0xF;
            sb.append((char) (nibble < 10 ? '0' + nibble : 'a' + nibble - 10));
        }
    }

    // ---------------------------------------------------------------
    // Arrays
    // ---------------------------------------------------------------

    private static void writeArray(List<?> list, StringBuilder sb, IdentityHashMap<Object, Boolean> seen) {
        sb.append('[');
        final int n = list.size();
        for (int i = 0; i < n; i++) {
            if (i > 0) sb.append(',');
            Object el = list.get(i);
            // Matches JSON.stringify: undefined slots become null.
            if (el == null) {
                sb.append("null");
            } else {
                write(el, sb, seen);
            }
        }
        sb.append(']');
    }

    // ---------------------------------------------------------------
    // Objects (keys sorted by UTF-16 code-unit order == String.compareTo)
    // ---------------------------------------------------------------

    private static void writeObject(Map<?, ?> map, StringBuilder sb, IdentityHashMap<Object, Boolean> seen) {
        List<String> keys = new ArrayList<>(map.size());
        for (Object k : map.keySet()) {
            if (!(k instanceof String sk)) {
                throw new IllegalArgumentException("canonical JSON objects only support String keys (got " + k.getClass().getName() + ")");
            }
            keys.add(sk);
        }
        keys.sort(null);  // natural order = UTF-16 code-unit order

        sb.append('{');
        boolean first = true;
        for (String key : keys) {
            Object val = map.get(key);
            if (val == null) {
                // JSON.stringify omits keys with undefined values.
                continue;
            }
            if (!first) sb.append(',');
            first = false;
            writeString(key, sb);
            sb.append(':');
            write(val, sb, seen);
        }
        sb.append('}');
    }

    // ---------------------------------------------------------------
    // Records — introspective, with optional kind() injection
    // ---------------------------------------------------------------

    private static void writeRecord(Object record, StringBuilder sb, IdentityHashMap<Object, Boolean> seen) {
        Class<?> cls = record.getClass();
        TreeMap<String, Object> map = new TreeMap<>();

        // Inject a discriminator field if the record declares a no-arg String
        // method named `kind()` (ANF IR convention) or `op()` (Stack IR
        // convention). This is how sealed-interface IR variants carry their
        // discriminator without every subclass duplicating a component field.
        // A record should declare at most one of the two.
        String discriminatorKey = null;
        Method discriminator = findNoArgStringMethod(cls, "kind");
        if (discriminator != null) {
            discriminatorKey = "kind";
        } else {
            discriminator = findNoArgStringMethod(cls, "op");
            if (discriminator != null) {
                discriminatorKey = "op";
            }
        }
        if (discriminator != null) {
            try {
                Object k = discriminator.invoke(record);
                if (k != null) {
                    map.put(discriminatorKey, k);
                }
            } catch (ReflectiveOperationException e) {
                throw new RuntimeException("failed to invoke " + discriminator.getName() + "() on " + cls.getName(), e);
            }
        }

        for (RecordComponent rc : cls.getRecordComponents()) {
            Object val;
            try {
                val = rc.getAccessor().invoke(record);
            } catch (ReflectiveOperationException e) {
                throw new RuntimeException("failed to read record component " + rc.getName() + " of " + cls.getName(), e);
            }
            if (val == null) {
                // Matches TS omit-undefined semantics.
                continue;
            }
            // Optional-marker convention: a boolean record component named
            // with the `isAutoInjectedStateCheck` shape is omitted entirely
            // when false to keep the checked-in fold-OFF conformance goldens
            // stable for developer asserts (only the compiler-emitted
            // continuation-hash assert carries the marker). The TS
            // reference's `isAutoInjectedStateCheck?: boolean` field follows
            // the same omit-when-false convention.
            // Omit-when-false, opted into declaratively by the component
            // itself: Assert.isAutoInjectedStateCheck and
            // StackMethod.needsCodeSeparator. This used to be TWO branches —
            // the first compared rc.getName() to the literal
            // "isAutoInjectedStateCheck" (R-270). Both spellings produced the
            // same bytes, which is why it survived; what a name comparison
            // cannot do is travel with the field, so renaming the component or
            // porting the record would have silently grown an
            // `"isAutoInjectedStateCheck": false` key that no other tier emits,
            // in a form compared across all seven.
            if (val instanceof Boolean bv && !bv && rc.getAnnotation(JsonOmitWhenFalse.class) != null) {
                continue;
            }
            // Compiler-internal component: never written, whatever its value.
            if (rc.getAnnotation(JsonSkip.class) != null) {
                continue;
            }
            JsonName override = rc.getAnnotation(JsonName.class);
            String key = override != null ? override.value() : rc.getName();
            map.put(key, val);
        }

        writeObject(map, sb, seen);
    }

    // ---------------------------------------------------------------
    // Reflection helper
    // ---------------------------------------------------------------

    /** Find a no-argument method on the given class that returns a String, searching up the type hierarchy. */
    private static Method findNoArgStringMethod(Class<?> cls, String name) {
        try {
            Method m = cls.getMethod(name);
            if (m.getParameterCount() == 0 && m.getReturnType() == String.class) {
                return m;
            }
        } catch (NoSuchMethodException ignored) {
            // No such method in the type hierarchy.
        }
        return null;
    }

    // Exposed for test parity with the TS helper.
    public static final Set<Class<?>> SUPPORTED_PRIMITIVES =
        Set.of(Boolean.class, BigInteger.class, String.class);
}
