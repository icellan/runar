package runar.lang.sdk;

import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * F-0056: an integer outside -(2^53-1)..2^53-1 is refused on the envelope wire,
 * by canonicalJson when it writes and by verify when it reads.
 *
 * <p>Test proves: this SDK gives the answer in the shared vectors, and a
 * BigInteger past the limit is refused. Every envelope in the file is validly
 * signed, so a missing check shows as ok.
 *
 * <p>Test does not prove: the other six SDKs (each replays the same file).
 */
class F0056IntegerDomainTest {

    @SuppressWarnings("unchecked")
    private static Map<String, Object> vectors() throws Exception {
        Path p = Path.of("..", "..", "conformance", "sdk-envelope", "integer-domain-vectors.json");
        return (Map<String, Object>) Json.parse(Files.readString(p));
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Map<String, Object> m, String key) {
        List<Map<String, Object>> l = (List<Map<String, Object>>) m.get(key);
        assertFalse(l.isEmpty());
        return l;
    }

    @Test
    void canonicalJsonVectors() throws Exception {
        for (Map<String, Object> v : list(vectors(), "canonical_json")) {
            String id = (String) v.get("_vector_id");
            Object value = Json.parse((String) v.get("input_text"));
            if (Boolean.TRUE.equals(v.get("expect_refused"))) {
                assertThrows(IllegalArgumentException.class, () -> Envelope.canonicalJson(value), id);
            } else {
                assertEquals(v.get("expected"), Envelope.canonicalJson(value), id);
            }
        }
    }

    @Test
    void canonicalJsonRefusesALargeBigInteger() {
        for (BigInteger n : List.of(BigInteger.TEN.pow(21), BigInteger.TEN.pow(30).negate())) {
            assertThrows(IllegalArgumentException.class, () -> Envelope.canonicalJson(Map.of("n", n)));
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void verifyVectors() throws Exception {
        Map<String, Object> f = vectors();
        for (Map<String, Object> v : list(f, "verify")) {
            Map<String, Object> e = (Map<String, Object>) v.get("envelope");
            Envelope.VerifyEnvelopeOpts opts = new Envelope.VerifyEnvelopeOpts();
            opts.envelope = Envelope.SignedEnvelope.fromMap(e);
            opts.nowMs = (Long) f.get("verify_now_ms");
            Envelope.VerifyEnvelopeResult r = Envelope.verify(opts);
            String id = (String) v.get("_vector_id");
            assertEquals(v.get("expect_ok"), r.ok, id + ": " + r.reason);
            assertEquals(v.get("reason"), r.reason == null ? null : r.reason.wire, id);
        }
    }
}
