package runar.lang.sdk;

import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * F-0061: an outer envelope field with a wrong type is refused.
 *
 * <p>Test proves: {@code fromMap} followed by {@code verify} gives the answer in
 * the shared vectors. An IllegalArgumentException from fromMap counts as the
 * refusal and names the field. Every signature is valid for the value a
 * converting SDK would read, so a conversion shows as ok.
 *
 * <p>Test does not prove: the other SDKs (each replays the same file, except Zig).
 */
class F0061OuterTypesTest {

    @SuppressWarnings("unchecked")
    private static Map<String, Object> file() throws Exception {
        Path p = Path.of("..", "..", "conformance", "sdk-envelope", "outer-type-vectors.json");
        return (Map<String, Object>) Json.parse(Files.readString(p));
    }

    @Test
    @SuppressWarnings("unchecked")
    void vectors() throws Exception {
        Map<String, Object> f = file();
        List<Map<String, Object>> list = (List<Map<String, Object>>) f.get("vectors");
        assertFalse(list.isEmpty());
        for (Map<String, Object> v : list) {
            String id = (String) v.get("_vector_id");
            boolean expectOk = (Boolean) v.get("expect_ok");
            Envelope.VerifyEnvelopeOpts opts = new Envelope.VerifyEnvelopeOpts();
            opts.nowMs = (Long) f.get("verify_now_ms");
            try {
                opts.envelope = Envelope.SignedEnvelope.fromMap(
                    (Map<String, Object>) Json.parse((String) v.get("wire_text")));
            } catch (IllegalArgumentException e) {
                assertFalse(expectOk, id + ": " + e.getMessage());
                continue;
            }
            Envelope.VerifyEnvelopeResult r = Envelope.verify(opts);
            assertEquals(expectOk, r.ok, id + ": " + r.reason);
            assertEquals(v.get("reason"), r.reason == null ? null : r.reason.wire, id);
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void fromMapNamesTheField() throws Exception {
        Map<String, Object> first = ((List<Map<String, Object>>) file().get("vectors")).get(0);
        Map<String, Object> good = (Map<String, Object>) Json.parse((String) first.get("wire_text"));
        for (Object bad : new Object[] {
                "1", true, 1.5, Double.NaN, Double.POSITIVE_INFINITY, 1e300, BigInteger.TWO.pow(64), List.of(1L)}) {
            for (String field : List.of("nonce", "expiresAt")) {
                Map<String, Object> m = new HashMap<>(good);
                m.put(field, bad);
                IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> Envelope.SignedEnvelope.fromMap(m), field + "=" + bad);
                assertTrue(e.getMessage().contains(field), e.getMessage());
            }
        }
        for (Object ok : new Object[] {7, 7L, 7.0, (short) 7, BigInteger.valueOf(7)}) {
            Map<String, Object> m = new HashMap<>(good);
            m.put("nonce", ok);
            assertEquals(7L, Envelope.SignedEnvelope.fromMap(m).nonce);
        }
    }
}
