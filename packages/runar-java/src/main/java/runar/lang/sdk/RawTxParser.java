package runar.lang.sdk;

/** Minimal raw-transaction hex parser. Inverse of {@link RawTx#toHex()}. */
final class RawTxParser {
    private RawTxParser() {}

    static RawTx parse(String txHex) {
        // F-0486: scripts are kept as substrings, so text that is not hex
        // (a spliced "null") used to pass through unread.
        ScriptUtils.hexToBytes(txHex);
        RawTx tx = new RawTx();
        int pos = 0;
        need(txHex, pos, 8);
        tx.version = readLE32(txHex, pos); pos += 8;
        long[] inputCountArr = readVarInt(txHex, pos);
        pos += (int) inputCountArr[1];
        // F-0328: every count and length is a varint up to 2^64 - 1. They used
        // to be narrowed with (int) and doubled in int arithmetic: a count of
        // 2^32 became 0 and a script length of 2^31 became an empty script.
        // Each one is now checked against the hex that is actually left.
        long inputCount = count(txHex, pos, inputCountArr[0], 41);
        for (long i = 0; i < inputCount; i++) {
            need(txHex, pos, 72);
            String prevTxidLE = txHex.substring(pos, pos + 64);
            pos += 64;
            int prevVout = readLE32(txHex, pos); pos += 8;
            long[] scriptLenArr = readVarInt(txHex, pos);
            pos += (int) scriptLenArr[1];
            int scriptHexLen = scriptHexLen(txHex, pos, scriptLenArr[0]);
            String scriptSig = txHex.substring(pos, pos + scriptHexLen);
            pos += scriptHexLen;
            need(txHex, pos, 8);
            long sequence = Integer.toUnsignedLong(readLE32(txHex, pos));
            pos += 8;
            tx.addInput(ScriptUtils.reverseHex(prevTxidLE), prevVout, scriptSig);
            tx.inputs.get(tx.inputs.size() - 1).sequence = sequence;
        }
        long[] outputCountArr = readVarInt(txHex, pos);
        pos += (int) outputCountArr[1];
        long outputCount = count(txHex, pos, outputCountArr[0], 9);
        for (long i = 0; i < outputCount; i++) {
            need(txHex, pos, 16);
            long sats = readLE64(txHex, pos); pos += 16;
            long[] scriptLenArr = readVarInt(txHex, pos);
            pos += (int) scriptLenArr[1];
            int scriptHexLen = scriptHexLen(txHex, pos, scriptLenArr[0]);
            String scriptPubKey = txHex.substring(pos, pos + scriptHexLen);
            pos += scriptHexLen;
            tx.addOutput(sats, scriptPubKey);
        }
        need(txHex, pos, 8);
        tx.locktime = readLE32(txHex, pos);
        pos += 8;
        // F-0328: bytes after the locktime used to be ignored silently.
        if (pos != txHex.length()) {
            throw new IllegalArgumentException(
                "RawTxParser: " + (txHex.length() - pos) / 2 + " trailing byte(s) after the locktime");
        }
        return tx;
    }

    /** Refuses unless at least {@code hexChars} hex characters remain at {@code pos}. */
    private static void need(String hex, int pos, long hexChars) {
        if (hexChars > hex.length() - pos) {
            throw new IllegalArgumentException("RawTxParser: transaction hex too short");
        }
    }

    /**
     * A varint item count, refused when even the smallest possible items
     * ({@code minBytesEach} bytes each) could not fit in the hex that is left.
     */
    private static long count(String hex, int pos, long n, int minBytesEach) {
        long remainingBytes = (hex.length() - pos) / 2L;
        if (n < 0 || n > remainingBytes / minBytesEach) {
            throw new IllegalArgumentException("RawTxParser: item count " + Long.toUnsignedString(n)
                + " does not fit in the transaction hex");
        }
        return n;
    }

    /** A varint script length in hex characters, refused when it does not fit. */
    private static int scriptHexLen(String hex, int pos, long len) {
        if (len < 0 || len > (hex.length() - pos) / 2L) {
            throw new IllegalArgumentException("RawTxParser: script length " + Long.toUnsignedString(len)
                + " does not fit in the transaction hex");
        }
        return (int) (len * 2);
    }

    private static int readLE32(String hex, int pos) {
        int b0 = Integer.parseInt(hex.substring(pos,     pos + 2), 16);
        int b1 = Integer.parseInt(hex.substring(pos + 2, pos + 4), 16);
        int b2 = Integer.parseInt(hex.substring(pos + 4, pos + 6), 16);
        int b3 = Integer.parseInt(hex.substring(pos + 6, pos + 8), 16);
        return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
    }

    private static long readLE64(String hex, int pos) {
        long lo = Integer.toUnsignedLong(readLE32(hex, pos));
        long hi = Integer.toUnsignedLong(readLE32(hex, pos + 8));
        return lo | (hi << 32);
    }

    /** Returns {@code {value, hexCharsConsumed}}. */
    private static long[] readVarInt(String hex, int pos) {
        need(hex, pos, 2);
        int first = Integer.parseInt(hex.substring(pos, pos + 2), 16);
        if (first < 0xfd) return new long[] { first, 2 };
        if (first == 0xfd) {
            need(hex, pos, 6);
            int lo = Integer.parseInt(hex.substring(pos + 2, pos + 4), 16);
            int hi = Integer.parseInt(hex.substring(pos + 4, pos + 6), 16);
            return new long[] { lo | (hi << 8), 6 };
        }
        if (first == 0xfe) {
            need(hex, pos, 10);
            long v = Integer.toUnsignedLong(readLE32(hex, pos + 2));
            return new long[] { v, 10 };
        }
        need(hex, pos, 18);
        long v = readLE64(hex, pos + 2);
        return new long[] { v, 18 };
    }
}
