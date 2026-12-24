package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import org.junit.jupiter.api.Test;

/**
 * F-0724 — a token that cannot start an expression is reported, not turned
 * into an identifier.
 *
 * <p>The Java tier's .runar.zig parser ended its primary-expression switch
 * with a fallback that consumed the token and returned an Identifier named
 * after it. {@code _ = ;} therefore swallowed the {@code ;}, {@code _ = }}
 * swallowed the brace that closes an {@code if} arm, and both compiled.
 *
 * <p>What this proves: {@code _ = ;} and {@code _ = }} inside an {@code if}
 * arm are refused with the TS reference's "Unexpected token in expression"
 * naming the token. What it does NOT prove: the other tiers (gated by
 * conformance/negatives/f0724-zig-stray-token-expression-parity.test.ts).
 */
class F0724ZigStrayTokenTest {

    private static String src(String stray) {
        return "const runar = @import(\"runar\");\n"
            + "\n"
            + "pub const Probe = struct {\n"
            + "    pub const Contract = runar.SmartContract;\n"
            + "\n"
            + "    pk: runar.PubKey,\n"
            + "\n"
            + "    pub fn init(pk: runar.PubKey) Probe {\n"
            + "        return .{ .pk = pk };\n"
            + "    }\n"
            + "\n"
            + "    pub fn unlock(self: *const Probe, sig: runar.Sig, a: i64) void {\n"
            + "        if (a > 0) {\n"
            + "            _ = " + stray + "\n"
            + "        }\n"
            + "        runar.assert(runar.checkSig(sig, self.pk));\n"
            + "    }\n"
            + "};\n";
    }

    private static void assertRefused(String stray) {
        String msg = "Unexpected token in expression: '" + stray + "'";
        try {
            ZigParser.parse(src(stray), "Probe.runar.zig");
        } catch (ZigParser.ParseException e) {
            assertTrue(e.getMessage().contains(msg), stray + ": wrong diagnostic: " + e.getMessage());
            return;
        }
        fail("`_ = " + stray + "` was accepted");
    }

    @Test
    void strayTokenAfterDiscardIsRefused() {
        assertRefused(";");
        assertRefused("}");
    }
}
