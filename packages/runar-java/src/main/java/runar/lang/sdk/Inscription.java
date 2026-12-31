package runar.lang.sdk;

import java.nio.charset.StandardCharsets;

/**
 * 1sat ordinals inscription payload. Mirrors {@code Inscription} in the
 * Go / Rust / Python / Zig / Ruby SDKs.
 *
 * <p>Envelope layout when spliced into a locking script:
 * <pre>
 *   OP_FALSE OP_IF PUSH("ord") OP_1 PUSH(content-type) OP_0 PUSH(data) OP_ENDIF
 *   00       63   03 6f7264   51  &lt;push&gt;         00  &lt;push&gt;   68
 * </pre>
 *
 * <p>The envelope is a no-op at runtime (OP_FALSE skips the IF block)
 * and can be placed between the contract code and state sections
 * without affecting execution. {@link RunarContract#withInscription}
 * attaches one to a deployed locking script.
 */
public record Inscription(String contentType, String data) {

    /**
     * Builds the ordinals envelope hex for this inscription.
     */
    public String toEnvelopeHex() {
        return buildEnvelope(contentType, data);
    }

    /**
     * Builds a 1sat ordinals envelope from the given content type and
     * hex-encoded data payload. The {@code data} argument is already
     * hex — callers that have raw bytes should hex-encode first.
     *
     * <p>A 1-byte field is pushed as {@code 01 <byte>}, not as OP_1..OP_16 /
     * OP_1NEGATE, in all seven SDKs (F-0060). The OP_IF branch is never
     * executed, so the MINIMALDATA rule does not apply to it.
     */
    public static String buildEnvelope(String contentType, String dataHex) {
        byte[] ctBytes = contentType.getBytes(StandardCharsets.UTF_8);
        String ctHex = ScriptUtils.bytesToHex(ctBytes);
        StringBuilder sb = new StringBuilder();
        // OP_FALSE (00) OP_IF (63) PUSH3 "ord" (03 6f7264) OP_1 (51)
        sb.append("00").append("63").append("03").append("6f7264").append("51");
        sb.append(ScriptUtils.encodePushDataState(ctHex));
        sb.append("00"); // OP_0 — content delimiter
        sb.append(ScriptUtils.encodePushDataState(dataHex));
        sb.append("68"); // OP_ENDIF
        return sb.toString();
    }

    /**
     * Parses the first inscription envelope found in a script, or returns
     * {@code null} when there is none. Mirrors {@code parseInscriptionEnvelope}
     * in the TS / Go / Rust / Python / Zig / Ruby SDKs: the script is walked
     * opcode by opcode, and each field is read as OP_0 (empty, which
     * {@link #buildEnvelope} emits for an empty field), a direct push
     * (0x01..0x4b) or OP_PUSHDATA1/2/4. Non-hex or odd-length input gives
     * {@code null}.
     */
    public static Inscription parseEnvelope(String scriptHex) {
        if (scriptHex == null || (scriptHex.length() & 1) != 0) return null;
        // ASCII hex only: Character.digit and Integer.parseInt also accept
        // non-ASCII digits such as fullwidth U+FF10.
        for (int i = 0; i < scriptHex.length(); i++) {
            char c = scriptHex.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex) return null;
        }
        int len = scriptHex.length();
        int offset = 0;
        while (offset + 2 <= len) {
            // OP_FALSE OP_IF PUSH3 "ord"
            if (scriptHex.startsWith("0063036f7264", offset)) {
                Inscription found = parseEnvelopeBody(scriptHex, offset + 12);
                if (found != null) return found;
                offset += 2; // skip OP_FALSE
                continue;
            }
            long[] push = readPush(scriptHex, offset);
            long step = push != null ? push[2] : 2;
            if (push == null && isPushData(scriptHex, offset)) break; // truncated push
            if (step > len - offset) break;
            offset += (int) step;
        }
        return null;
    }

    /** True when {@code hex} is one whole envelope, with nothing before or after it. */
    static boolean isExactlyOneEnvelope(String hex) {
        if (!hex.startsWith("0063036f726451")) return false;
        int pos = 14;
        if (readField(hex, pos) == null) return false;
        pos += fieldSize(hex, pos);
        if (!hex.startsWith("00", pos)) return false;
        pos += 2;
        if (readField(hex, pos) == null) return false;
        pos += fieldSize(hex, pos);
        return hex.startsWith("68", pos) && pos + 2 == hex.length();
    }

    /** Reads {@code OP_1 <ct-push> OP_0 <data-push> OP_ENDIF} at {@code pos}. */
    private static Inscription parseEnvelopeBody(String hex, int pos) {
        if (!hex.startsWith("51", pos)) return null;
        pos += 2;
        String ctHex = readField(hex, pos);
        if (ctHex == null) return null;
        pos += fieldSize(hex, pos);
        if (!hex.startsWith("00", pos)) return null;
        pos += 2;
        String dataHex = readField(hex, pos);
        if (dataHex == null) return null;
        pos += fieldSize(hex, pos);
        if (!hex.startsWith("68", pos)) return null;
        String contentType = new String(java.util.HexFormat.of().parseHex(ctHex), StandardCharsets.UTF_8);
        return new Inscription(contentType, dataHex);
    }

    /**
     * Reads one envelope field at {@code offset} as hex, or {@code null}.
     * Besides {@link #readPush}, accepts OP_1..OP_16 / OP_1NEGATE as the 1-byte
     * value 0x01..0x10 / 0x81: the Go, Java and Zig builders used to write that
     * MINIMALDATA form (F-0060). Kept out of {@link #readPush}, which also
     * drives the outer script walk.
     */
    private static String readField(String hex, int offset) {
        Integer opN = opNValue(hex, offset);
        if (opN != null) return String.format("%02x", opN);
        long[] push = readPush(hex, offset);
        if (push == null) return null;
        return hex.substring((int) push[0], (int) (push[0] + push[1]));
    }

    /** Hex chars consumed by the field {@link #readField} accepted at {@code offset}. */
    private static int fieldSize(String hex, int offset) {
        if (opNValue(hex, offset) != null) return 2;
        return (int) readPush(hex, offset)[2];
    }

    private static Integer opNValue(String hex, int offset) {
        if (offset + 2 > hex.length()) return null;
        int op = Integer.parseInt(hex.substring(offset, offset + 2), 16);
        if (op >= 0x51 && op <= 0x60) return op - 0x50;
        if (op == 0x4f) return 0x81;
        return null;
    }

    private static boolean isPushData(String hex, int offset) {
        int op = Integer.parseInt(hex.substring(offset, offset + 2), 16);
        return op >= 0x01 && op <= 0x4e;
    }

    /**
     * Reads one push at {@code offset}: returns {dataStartHex, dataLenHex,
     * totalHexConsumed}, or {@code null} if the opcode is not a push or the
     * push runs past the end. Lengths are {@code long} so an OP_PUSHDATA4
     * length >= 0x80000000 cannot go negative.
     */
    private static long[] readPush(String hex, int offset) {
        int len = hex.length();
        if (offset + 2 > len) return null;
        int op = Integer.parseInt(hex.substring(offset, offset + 2), 16);
        long header;
        long dataLen;
        if (op == 0x00) {
            return new long[] {offset + 2, 0, 2}; // OP_0: empty push
        } else if (op <= 0x4b) {
            header = 2;
            dataLen = op;
        } else if (op == 0x4c) {
            if (offset + 4 > len) return null;
            header = 4;
            dataLen = Integer.parseInt(hex.substring(offset + 2, offset + 4), 16);
        } else if (op == 0x4d) {
            if (offset + 6 > len) return null;
            header = 6;
            dataLen = Integer.parseInt(hex.substring(offset + 2, offset + 4), 16)
                | ((long) Integer.parseInt(hex.substring(offset + 4, offset + 6), 16) << 8);
        } else if (op == 0x4e) {
            if (offset + 10 > len) return null;
            header = 10;
            dataLen = 0;
            for (int i = 3; i >= 0; i--) {
                dataLen = (dataLen << 8)
                    | Integer.parseInt(hex.substring(offset + 2 + 2 * i, offset + 4 + 2 * i), 16);
            }
        } else {
            return null;
        }
        long total = header + dataLen * 2;
        if (total > len - offset) return null;
        return new long[] {offset + header, dataLen * 2, total};
    }
}
