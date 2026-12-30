package runar.lang.sdk;

import java.util.HexFormat;

/**
 * Bitcoin Script push-data / varint helpers. Hex-oriented like the Go
 * and Rust SDKs — the SDK works with hex-encoded locking scripts
 * throughout.
 */
public final class ScriptUtils {
    private static final HexFormat HEX = HexFormat.of();

    private ScriptUtils() {}

    /**
     * Frames {@code dataHex} as a state-section field: {@code <len><data>}.
     *
     * <p>Deliberately NOT the MINIMALDATA push encoding used by
     * {@link #encodePushData}. The state section is raw data after
     * {@code OP_RETURN} in the locking script; the interpreter never executes
     * it, so {@code SCRIPT_VERIFY_MINIMALDATA} — a rule applied to push opcodes
     * as they are executed — does not reach it. What does read it is the
     * compiler's on-chain state codec ({@code emitPushDataEncode} in
     * packages/runar-compiler/src/passes/05-stack-lower.ts), which writes and
     * parses {@code <len><data>}. Both sides must agree byte for byte or the
     * continuation hash check fails and the contract is unspendable.
     *
     * <p>#110 applied the MINIMALDATA short-circuit here, in all seven SDKs and
     * none of the seven compilers, so a 1-byte {@code 0x05} state field
     * serialised off-chain as {@code 55} while the script rebuilt it as
     * {@code 0105}. Byte-identical with the other six SDKs.
     */
    public static String encodePushDataState(String dataHex) {
        int dataLen = dataHex.length() / 2;
        if (dataLen <= 75) {
            return String.format("%02x", dataLen) + dataHex;
        }
        if (dataLen <= 0xff) {
            return "4c" + String.format("%02x", dataLen) + dataHex;
        }
        if (dataLen <= 0xffff) {
            int lo = dataLen & 0xff;
            int hi = (dataLen >> 8) & 0xff;
            return "4d" + String.format("%02x%02x", lo, hi) + dataHex;
        }
        int b0 = dataLen & 0xff;
        int b1 = (dataLen >> 8) & 0xff;
        int b2 = (dataLen >> 16) & 0xff;
        int b3 = (dataLen >> 24) & 0xff;
        return "4e" + String.format("%02x%02x%02x%02x", b0, b1, b2, b3) + dataHex;
    }

    /**
     * Decodes a state-section field at {@code offset} in hex. Returns
     * {@code [fieldHex, hexCharsConsumed]}.
     *
     * <p>Exact inverse of {@link #encodePushDataState}, and deliberately as
     * strict as the compiler's on-chain state reader: only
     * {@code <len><data>} framing is understood. {@code OP_1..OP_16}
     * (0x51..0x60) and {@code OP_1NEGATE} (0x4f) are NOT decoded as
     * single-byte values — accepting them would let the SDK read a state
     * section the contract's own script cannot parse.
     *
     * @throws IllegalArgumentException if the framing is truncated, non-hex, or
     *     not a push at all (C2 — this used to throw a raw
     *     {@link StringIndexOutOfBoundsException} or silently consume a byte).
     */
    public static DecodedPush decodePushDataState(String hex, int offset) {
        need(hex, offset, 2, "push opcode");
        int opcode;
        opcode = hexByteAt(hex, offset, "deserializeState");
        if (opcode <= 75) {
            int dataLen = opcode * 2;
            need(hex, offset, 2 + dataLen, "push payload");
            return new DecodedPush(hex.substring(offset + 2, offset + 2 + dataLen), 2 + dataLen);
        }
        if (opcode == 0x4c) {
            need(hex, offset, 4, "OP_PUSHDATA1 length prefix");
            int length = hexByteAt(hex, offset + 2, "deserializeState");
            int dataLen = length * 2;
            need(hex, offset, 4 + dataLen, "OP_PUSHDATA1 payload");
            return new DecodedPush(hex.substring(offset + 4, offset + 4 + dataLen), 4 + dataLen);
        }
        if (opcode == 0x4d) {
            need(hex, offset, 6, "OP_PUSHDATA2 length prefix");
            int lo = hexByteAt(hex, offset + 2, "deserializeState");
            int hi = hexByteAt(hex, offset + 4, "deserializeState");
            int length = lo | (hi << 8);
            int dataLen = length * 2;
            need(hex, offset, 6 + dataLen, "OP_PUSHDATA2 payload");
            return new DecodedPush(hex.substring(offset + 6, offset + 6 + dataLen), 6 + dataLen);
        }
        if (opcode == 0x4e) {
            need(hex, offset, 10, "OP_PUSHDATA4 length prefix");
            int b0 = hexByteAt(hex, offset + 2, "deserializeState");
            int b1 = hexByteAt(hex, offset + 4, "deserializeState");
            int b2 = hexByteAt(hex, offset + 6, "deserializeState");
            int b3 = hexByteAt(hex, offset + 8, "deserializeState");
            // N-317: unsigned, in long. As a signed int, b3 >= 0x40 overflowed
            // dataLen negative, slipped past need and threw a raw
            // StringIndexOutOfBoundsException.
            long length = (b0 | (b1 << 8) | (b2 << 16)) + ((long) b3 << 24);
            need(hex, offset, 10 + length * 2, "OP_PUSHDATA4 payload");
            int dataLen = (int) (length * 2);
            return new DecodedPush(hex.substring(offset + 10, offset + 10 + dataLen), 10 + dataLen);
        }
        // Not a push opcode at all — encodePushDataState can never emit one, so
        // the state section is malformed. This used to consume one byte and
        // return an empty value, desynchronising every subsequent field.
        throw new IllegalArgumentException(String.format(
            "deserializeState: byte 0x%02x at offset %d is not a push opcode; "
                + "the state section is malformed",
            opcode, offset / 2));
    }

    /**
     * N-320: reads the byte at hex offset {@code at} as two ASCII hex digits,
     * else throws {@link IllegalArgumentException}. {@code Integer.parseInt}
     * accepts a leading '+' or '-', so "-1" read as -1 — a negative push length
     * that slipped past {@link #need} and threw StringIndexOutOfBoundsException
     * — and its NumberFormatException is not the typed refusal either.
     */
    private static int hexByteAt(String hex, int at, String what) {
        int hi = at >= 0 && at < hex.length() ? hexDigit(hex.charAt(at)) : -1;
        int lo = at >= 0 && at + 1 < hex.length() ? hexDigit(hex.charAt(at + 1)) : -1;
        if (hi < 0 || lo < 0) {
            throw new IllegalArgumentException(what + ": non-hex byte at hex offset " + at);
        }
        return hi * 16 + lo;
    }

    private static int hexDigit(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    /**
     * Asserts {@code chars} hex chars are available from {@code offset}, else
     * fails closed (C2). Without this every branch above was a bare
     * {@code substring} that threw a raw {@link StringIndexOutOfBoundsException}
     * on a short third-party blob.
     */
    private static void need(String hex, int offset, long chars, String what) {
        if (offset + chars > hex.length()) {
            throw new IllegalArgumentException(String.format(
                "deserializeState: truncated state — %s runs past the end of the state section "
                    + "(needs %d byte(s) at offset %d, only %d remain)",
                what, chars / 2, offset / 2, Math.max(0, hex.length() - offset) / 2));
        }
    }

    /**
     * Encodes {@code dataHex} as a push-data opcode + payload in hex, for
     * pushes the interpreter will EXECUTE (unlocking scripts, spliced
     * constructor args).
     *
     * <p>Applies BSV consensus rule {@code SCRIPT_VERIFY_MINIMALDATA} for
     * single-byte pushes: a 1-byte payload whose value is in
     * {@code {0x01..0x10, 0x81}} MUST use the corresponding minimal opcode
     * ({@code OP_1..OP_16} / {@code OP_1NEGATE}) rather than the direct push
     * {@code 01 NN}. Non-minimal direct pushes are relay-rejected as
     * "Data push larger than necessary".
     *
     * <p>NOTE: {@code 0x00} is deliberately NOT in that set. {@code OP_0}
     * pushes the EMPTY byte array, not a 1-byte {@code 0x00} — so the minimal
     * encoding of a 1-byte {@code 0x00} payload is the direct push
     * {@code 01 00} (matching the compiler's {@code encodePushBytesHex} in
     * push-encoding.ts), not {@code OP_0} (C9 / S1).
     */
    public static String encodePushData(String dataHex) {
        int dataLen = dataHex.length() / 2;
        // MINIMALDATA: single-byte payloads in the OP_N range must use the
        // corresponding minimal opcode. The script-number encoder already
        // short-circuits OP_N for Int fields; this brings the ByteString push
        // path to the same standard so a 1-byte ByteString value does not
        // emit a relay-rejected non-minimal direct push.
        if (dataLen == 1) {
            int b = Integer.parseInt(dataHex, 16);
            if (b >= 0x01 && b <= 0x10) return String.format("%02x", 0x50 + b); // OP_1..OP_16
            if (b == 0x81) return "4f";                              // OP_1NEGATE
        }
        if (dataLen <= 75) {
            return String.format("%02x", dataLen) + dataHex;
        }
        if (dataLen <= 0xff) {
            return "4c" + String.format("%02x", dataLen) + dataHex;
        }
        if (dataLen <= 0xffff) {
            int lo = dataLen & 0xff;
            int hi = (dataLen >> 8) & 0xff;
            return "4d" + String.format("%02x%02x", lo, hi) + dataHex;
        }
        int b0 = dataLen & 0xff;
        int b1 = (dataLen >> 8) & 0xff;
        int b2 = (dataLen >> 16) & 0xff;
        int b3 = (dataLen >> 24) & 0xff;
        return "4e" + String.format("%02x%02x%02x%02x", b0, b1, b2, b3) + dataHex;
    }

    /**
     * Decodes a push-data at {@code offset} in hex. Returns
     * {@code [pushedHex, hexCharsConsumed]}.
     *
     * <p>Inverse of {@link #encodePushData}'s MINIMALDATA short-circuit:
     * {@code OP_1..OP_16} (0x51..0x60) and {@code OP_1NEGATE} (0x4f) each push
     * a single byte with no separate data bytes in the script — the opcode
     * itself encodes the value (C9). {@code OP_0} (0x00) falls through to the
     * {@code opcode <= 75} branch and correctly decodes as the empty byte
     * array, since the encoder no longer emits {@code OP_0} for a 1-byte
     * {@code 0x00} payload.
     *
     * @throws IllegalArgumentException if the opcode byte itself, an
     *     OP_PUSHDATA1/2/4 length prefix, or the declared push payload runs
     *     past the end of {@code hex} (F-238 — this used to throw a raw
     *     {@link StringIndexOutOfBoundsException} or silently return a
     *     short/empty payload, like {@link #decodePushDataState} did before
     *     C2; a provider-supplied deployed script is untrusted input and a
     *     truncated push must never come back as a quietly-wrong value).
     */
    public static DecodedPush decodePushData(String hex, int offset) {
        need(hex, offset, 2, "push opcode");
        int opcode;
        opcode = hexByteAt(hex, offset, "decodePushData");
        if (opcode >= 0x51 && opcode <= 0x60) {  // OP_1..OP_16
            return new DecodedPush(String.format("%02x", opcode - 0x50), 2);
        }
        if (opcode == 0x4f) {                    // OP_1NEGATE
            return new DecodedPush("81", 2);
        }
        if (opcode <= 75) {
            int dataLen = opcode * 2;
            need(hex, offset, 2 + dataLen, "push payload");
            return new DecodedPush(hex.substring(offset + 2, offset + 2 + dataLen), 2 + dataLen);
        }
        if (opcode == 0x4c) {
            need(hex, offset, 4, "OP_PUSHDATA1 length prefix");
            int length = hexByteAt(hex, offset + 2, "decodePushData");
            int dataLen = length * 2;
            need(hex, offset, 4 + dataLen, "OP_PUSHDATA1 payload");
            return new DecodedPush(hex.substring(offset + 4, offset + 4 + dataLen), 4 + dataLen);
        }
        if (opcode == 0x4d) {
            need(hex, offset, 6, "OP_PUSHDATA2 length prefix");
            int lo = hexByteAt(hex, offset + 2, "decodePushData");
            int hi = hexByteAt(hex, offset + 4, "decodePushData");
            int length = lo | (hi << 8);
            int dataLen = length * 2;
            need(hex, offset, 6 + dataLen, "OP_PUSHDATA2 payload");
            return new DecodedPush(hex.substring(offset + 6, offset + 6 + dataLen), 6 + dataLen);
        }
        if (opcode == 0x4e) {
            need(hex, offset, 10, "OP_PUSHDATA4 length prefix");
            int b0 = hexByteAt(hex, offset + 2, "decodePushData");
            int b1 = hexByteAt(hex, offset + 4, "decodePushData");
            int b2 = hexByteAt(hex, offset + 6, "decodePushData");
            int b3 = hexByteAt(hex, offset + 8, "decodePushData");
            // N-317: unsigned, in long. As a signed int, b3 >= 0x40 overflowed
            // dataLen negative, slipped past need and threw a raw
            // StringIndexOutOfBoundsException.
            long length = (b0 | (b1 << 8) | (b2 << 16)) + ((long) b3 << 24);
            need(hex, offset, 10 + length * 2, "OP_PUSHDATA4 payload");
            int dataLen = (int) (length * 2);
            return new DecodedPush(hex.substring(offset + 10, offset + 10 + dataLen), 10 + dataLen);
        }
        return new DecodedPush("", 2);
    }

    public record DecodedPush(String dataHex, int hexCharsConsumed) {}

    /** Encodes an {@code n}-byte varint as hex. */
    public static String encodeVarInt(long n) {
        if (n < 0xfdL) return String.format("%02x", n);
        if (n <= 0xffffL) {
            return "fd" + String.format("%02x", n & 0xff) + String.format("%02x", (n >> 8) & 0xff);
        }
        if (n <= 0xffffffffL) {
            return "fe" + toLittleEndian32((int) n);
        }
        return "ff" + toLittleEndian64(n);
    }

    public static String toLittleEndian32(int n) {
        return String.format("%02x%02x%02x%02x",
            n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >> 24) & 0xff);
    }

    public static String toLittleEndian64(long n) {
        return toLittleEndian32((int) (n & 0xffffffffL)) + toLittleEndian32((int) ((n >> 32) & 0xffffffffL));
    }

    public static String reverseHex(String hex) {
        char[] chars = new char[hex.length()];
        int n = hex.length();
        for (int i = 0; i < n; i += 2) {
            chars[n - 2 - i] = hex.charAt(i);
            chars[n - 1 - i] = hex.charAt(i + 1);
        }
        return new String(chars);
    }

    public static byte[] hexToBytes(String hex) {
        return HEX.parseHex(hex);
    }

    public static String bytesToHex(byte[] b) {
        return HEX.formatHex(b);
    }

    /**
     * Walks a hex-encoded script and returns the offset of the first
     * OP_RETURN (0x6a) found at an opcode boundary, or -1. Skips push
     * data so inner 0x6a bytes are not matched. Stops immediately on the
     * first match rather than continuing to look for a later one — that
     * is correct here, not a shortcut: the on-chain interpreter itself
     * stops at the first OP_RETURN it executes, and the compiler emits
     * exactly one separator (codePart + OP_RETURN + stateBytes), so
     * "first" and "last" coincide for every script this method will
     * ever see. The name is kept for parity with the other six SDKs,
     * which all implement the same first-match walk.
     */
    public static int findLastOpReturn(String scriptHex) {
        // N-317: long, so a hostile OP_PUSHDATA4 length cannot overflow the
        // offset negative (StringIndexOutOfBoundsException).
        long offset = 0;
        int length = scriptHex.length();
        while (offset + 2 <= length) {
            int at = (int) offset;
            int opcode = hexByteAt(scriptHex, at, "findLastOpReturn");
            if (opcode == 0x6a) return at;
            if (opcode >= 0x01 && opcode <= 0x4b) {
                offset += 2 + opcode * 2;
            } else if (opcode == 0x4c) {
                if (offset + 4 > length) break;
                int pushLen = hexByteAt(scriptHex, at + 2, "findLastOpReturn");
                offset += 4 + pushLen * 2;
            } else if (opcode == 0x4d) {
                if (offset + 6 > length) break;
                int lo = hexByteAt(scriptHex, at + 2, "findLastOpReturn");
                int hi = hexByteAt(scriptHex, at + 4, "findLastOpReturn");
                int pushLen = lo | (hi << 8);
                offset += 6 + pushLen * 2;
            } else if (opcode == 0x4e) {
                if (offset + 10 > length) break;
                int b0 = hexByteAt(scriptHex, at + 2, "findLastOpReturn");
                int b1 = hexByteAt(scriptHex, at + 4, "findLastOpReturn");
                int b2 = hexByteAt(scriptHex, at + 6, "findLastOpReturn");
                int b3 = hexByteAt(scriptHex, at + 8, "findLastOpReturn");
                long pushLen = (b0 | (b1 << 8) | (b2 << 16)) + ((long) b3 << 24);
                offset += 10 + pushLen * 2;
            } else {
                offset += 2;
            }
        }
        return -1;
    }

    /**
     * Determines whether {@code scriptHex} was produced from {@code artifact}
     * regardless of the constructor args used (port of TS
     * {@code matchesArtifact}). Every constructor slot and codeSepIndex slot is
     * one variable script element; a {@code codePartLenSlots} field must equal
     * the little-endian length of the code part being matched (everything
     * before the state section, inscription envelope included).
     *
     * @throws IllegalArgumentException if {@code scriptHex} is not a
     *     well-formed sequence of push elements at the offsets the artifact
     *     expects (F-238)
     */
    public static boolean matchesArtifact(RunarArtifact artifact, String scriptHex) {
        return matchTemplate(artifact, scriptHex, false);
    }

    /**
     * True when the SDK could have deployed {@code scriptHex} from {@code artifact}
     * (F-0308): what {@code matchesArtifact} accepts, in either hex case, and the
     * same with one inscription envelope at the end of the code part.
     */
    static boolean isDeployedFromArtifact(RunarArtifact artifact, String scriptHex) {
        return matchTemplate(artifact, scriptHex.toLowerCase(java.util.Locale.ROOT), true);
    }

    private static boolean matchTemplate(RunarArtifact artifact, String scriptHex, boolean allowInscription) {
        // N-317: refuse anything that is not whole bytes of hex up front, so
        // no reader below sees a partial byte and every tier makes the same call.
        if (!isHexBytes(scriptHex)) {
            throw new IllegalArgumentException("matchesArtifact: script is not an even-length hex string");
        }
        String codeHex = scriptHex;
        // A stateful contract is deployed with an OP_RETURN and its state after
        // the code part, so a script with no OP_RETURN after it is not a
        // deployment. Only the OP_RETURN's presence is checked, not the state's
        // length.
        boolean missingState = false;
        if (artifact.stateFields() != null && !artifact.stateFields().isEmpty()) {
            int opReturnPos = findLastOpReturn(scriptHex);
            if (opReturnPos != -1) codeHex = scriptHex.substring(0, opReturnPos);
            else missingState = true;
        }

        String template = artifact.scriptHex();
        // N-316: compare literally only when the template has no slot of ANY kind.
        if (artifact.constructorSlots().isEmpty() && artifact.codeSepIndexSlots().isEmpty()
            && artifact.codePartLenSlots().isEmpty()) {
            return codeHex.startsWith(template)
                && tailAllowed(codeHex.substring(template.length()), allowInscription) && !missingState;
        }

        java.util.TreeSet<Integer> offsets = new java.util.TreeSet<>();
        for (RunarArtifact.ConstructorSlot s : artifact.constructorSlots()) offsets.add(s.byteOffset());
        for (RunarArtifact.CodeSepIndexSlot s : artifact.codeSepIndexSlots()) offsets.add(s.byteOffset());

        java.util.Set<Integer> lenFields = new java.util.HashSet<>();
        for (RunarArtifact.CodePartLenSlot s : artifact.codePartLenSlots()) lenFields.add(s.byteOffset() * 2);
        String deployedLen = toLittleEndian32(codeHex.length() / 2);
        final String code = codeHex;

        int templatePos = 0;
        int codePos = 0;
        // N-318: the element read at each placeholder, keyed by template byte offset.
        java.util.Map<Integer, String> elems = new java.util.HashMap<>();
        for (int byteOffset : offsets) {
            int slotHexOffset = byteOffset * 2;
            int segLen = slotHexOffset - templatePos;
            if (codePos + segLen > code.length()) return false;
            if (!segmentMatches(template, code, lenFields, deployedLen, templatePos, slotHexOffset, codePos)) {
                return false;
            }
            templatePos = slotHexOffset + 2;
            int elemOffset = codePos + segLen;
            codePos = elemOffset + decodePushData(code, elemOffset).hexCharsConsumed();
            elems.put(byteOffset, code.substring(elemOffset, codePos));
        }
        if (!(code.length() - codePos >= template.length() - templatePos
            && segmentMatches(template, code, lenFields, deployedLen, templatePos, template.length(), codePos)
            && tailAllowed(code.substring(codePos + template.length() - templatePos), allowInscription))) {
            return false;
        }

        // N-318: a codeSepIndex slot is not free. Deploy bakes exactly
        // pushScriptNumber(codeSepIndex + shift) there
        // (ContractScript.resolvedCodeSepSlots), shift = the growth of every
        // constructor slot before codeSepIndex plus that of every earlier
        // codeSep slot before it. The matcher does not know the constructor
        // args, so their growth is taken from the elements actually read.
        java.util.List<RunarArtifact.CodeSepIndexSlot> sepSlots = new java.util.ArrayList<>(artifact.codeSepIndexSlots());
        sepSlots.sort(java.util.Comparator.comparingInt(RunarArtifact.CodeSepIndexSlot::byteOffset));
        java.util.List<int[]> resolved = new java.util.ArrayList<>(); // {byteOffset, width}
        for (RunarArtifact.CodeSepIndexSlot slot : sepSlots) {
            long shift = 0;
            for (RunarArtifact.ConstructorSlot cs : artifact.constructorSlots()) {
                if (cs.byteOffset() < slot.codeSepIndex()) shift += elems.get(cs.byteOffset()).length() / 2 - 1;
            }
            for (int[] prev : resolved) {
                if (prev[0] < slot.codeSepIndex()) shift += prev[1] - 1;
            }
            String expected = ContractScript.pushScriptNumber(java.math.BigInteger.valueOf(slot.codeSepIndex() + shift));
            if (!expected.equals(elems.get(slot.byteOffset()))) return false;
            resolved.add(new int[] {slot.byteOffset(), expected.length() / 2});
        }

        // Deploy writes encodeArg(value) at every slot of a param: a push or a
        // small-integer opcode, the same bytes at every occurrence of the param,
        // and exactly fixedValueByteLength bytes where the artifact declares one.
        java.util.Map<Integer, String> firstElem = new java.util.HashMap<>();
        for (RunarArtifact.ConstructorSlot cs : artifact.constructorSlots()) {
            String el = elems.get(cs.byteOffset()).toLowerCase(java.util.Locale.ROOT);
            int opcode = Integer.parseInt(el.substring(0, 2), 16);
            if (!isPushOpcode(opcode)) return false;
            if (cs.fixedValueByteLength() != null) {
                int pushed = (opcode == 0x4f || (opcode >= 0x51 && opcode <= 0x60))
                    ? 1 : decodePushData(el, 0).dataHex().length() / 2;
                if (pushed != cs.fixedValueByteLength()) return false;
            }
            String first = firstElem.putIfAbsent(cs.paramIndex(), el);
            if (first != null && !first.equals(el)) return false;
        }

        // Checked after the slot walk so a malformed script still throws
        // (N-317) rather than reporting a plain mismatch.
        if (missingState) return false;
        return true;
    }

    /** {@code tail} is what follows the template in the code part. */
    private static boolean tailAllowed(String tail, boolean allowInscription) {
        return tail.isEmpty() || (allowInscription && Inscription.isExactlyOneEnvelope(tail));
    }

    /** OP_0, a data push, OP_1NEGATE or OP_1..OP_16: what encodeArg can write. */
    static boolean isPushOpcode(int opcode) {
        return opcode <= 0x4f || (opcode >= 0x51 && opcode <= 0x60);
    }

    /**
     * True when {@code scriptHex} is exactly a 25-byte P2PKH script. Providers list
     * only such outputs as funding (F-0198): an ordinal or token output also pays
     * the address, and spending it as a fee input destroys the inscription or token.
     */
    static boolean isBareP2PKHScript(String scriptHex) {
        return scriptHex.matches("(?i)76a914[0-9a-f]{40}88ac");
    }

    /**
     * F-1712: {@code address}, when it can be part of a request path as it is.
     * Only the characters are checked, not the Base58Check sum.
     */
    static String requirePathAddress(String address) {
        if (address == null || !address.matches("[0-9A-Za-z]+")) {
            throw new IllegalArgumentException("address must be ASCII letters and digits only, got " + address);
        }
        return address;
    }

    /** True when {@code hex} is an even-length string of hex digits (N-317). */
    public static boolean isHexBytes(String hex) {
        if (hex.length() % 2 != 0) return false;
        for (int i = 0; i < hex.length(); i++) {
            char c = hex.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
        }
        return true;
    }

    private static boolean segmentMatches(
        String template, String code, java.util.Set<Integer> lenFields, String deployedLen,
        int tStart, int tEnd, int cStart
    ) {
        int t = tStart;
        int c = cStart;
        while (t < tEnd) {
            if (lenFields.contains(t)) {
                if (c + 8 > code.length() || !code.startsWith(deployedLen, c)) return false;
                t += 8;
                c += 8;
                continue;
            }
            if (c >= code.length() || template.charAt(t) != code.charAt(c)) return false;
            t++;
            c++;
        }
        return true;
    }

    /**
     * Builds a standard P2PKH locking script from an address, pubkey
     * hash, or public key — parity with Go {@code BuildP2PKHScript}.
     * <ul>
     *   <li>40 hex chars → raw pubkey hash</li>
     *   <li>66 / 130 hex chars → compressed / uncompressed pubkey, hashed</li>
     *   <li>otherwise → Base58Check address</li>
     * </ul>
     */
    public static String buildP2PKHScript(String addressOrKey) {
        String pkh;
        if (addressOrKey.length() == 40 && isHex(addressOrKey)) {
            pkh = addressOrKey;
        } else if ((addressOrKey.length() == 66 || addressOrKey.length() == 130) && isHex(addressOrKey)) {
            byte[] pubKey = HEX.parseHex(addressOrKey);
            pkh = HEX.formatHex(Hash160.hash160(pubKey));
        } else {
            byte[] h = Base58Check.decodeP2PKH(addressOrKey);
            pkh = HEX.formatHex(h);
        }
        return "76a914" + pkh + "88ac";
    }

    /**
     * N-426: shared cross-SDK refusal text, byte-identical in all seven SDKs
     * (conformance/sdk-call/n426-change-address-guard.json). A stateful covenant rebuilds its
     * change output from {@code _changePKH} = hash160(changePubKey ?? signer pubkey), so a
     * {@code changeAddress} naming a different key builds a spend the network rejects.
     */
    public static String changeAddressMismatchMessage(String changeAddress) {
        return "changeAddress " + changeAddress + " does not match the change key the covenant enforces "
            + "(hash160 of changePubKey, or of the signer's key when changePubKey is unset); "
            + "pass changePubKey for that address";
    }

    /** F-0072: refuse a fundingSigner without a changeAddress. */
    static void requireChangeAddress(String where, Signer fundingSigner, String changeAddress) {
        if (fundingSigner != null && (changeAddress == null || changeAddress.isEmpty())) {
            throw new IllegalArgumentException(where + ": fundingSigner is set without changeAddress. "
                + "The funding signer's coins pay for this transaction, so name the address that gets the change");
        }
    }

    public static boolean isHex(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
        }
        return true;
    }
}
