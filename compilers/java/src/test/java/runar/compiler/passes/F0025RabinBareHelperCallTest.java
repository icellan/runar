package runar.compiler.passes;

import static org.junit.jupiter.api.Assertions.*;

import java.util.List;
import org.junit.jupiter.api.Test;
import runar.compiler.frontend.ParserDispatch;
import runar.compiler.ir.ast.ContractNode;

/**
 * F-0025 — the verifyRabinSig key-provenance rule (F-286) and the key-write
 * rule (N-205) must count a private helper called as a bare
 * {@code check(...)}.
 *
 * <p>ANF lowering resolves a bare identifier callee that names a private
 * method to that method, exactly like {@code this.check(...)}. The rule
 * collected call sites only for the {@code this.} spellings, so a helper
 * reached once as {@code this.check(..., this.pk)} and once as bare
 * {@code check(..., n)} with {@code n} a spending-method argument compiled:
 * the spender picks the modulus ({@code n = 1, sig = 0} passes on chain) and
 * forges any oracle message.
 *
 * <p>What this proves: the Java tier's validator treats a bare site as a call
 * site: the attack shape, its ordering / alias / helper-chain variants and
 * the N-205 key-write variant are refused with the shared diagnostics, on the
 * TS surface and (attack shape) on the Java surface, and a helper reached
 * only by bare calls that all pass a property is accepted.
 *
 * <p>What it does NOT prove: the other tiers (each has its own F-0025 test;
 * no cross-tier fixture exists for this shape), the forged spend itself, or
 * the {@code --ir} path, where both spellings are already the same
 * {@code method_call} node.
 */
class F0025RabinBareHelperCallTest {

    private static final String MSG =
        "verifyRabinSig public key (4th argument) must be a contract property or a literal; "
            + "a spender-supplied Rabin modulus lets anyone forge a signature";

    private static final String KEY_WRITE_MSG =
        "verifyRabinSig public key property 'key' may only be assigned a contract property or a literal";

    private static final String HELPER = """
          private check(m: ByteString, s: RabinSig, p: ByteString, k: RabinPubKey): boolean {
            return verifyRabinSig(m, s, p, k);
          }
        """;

    private static final String OUTER = HELPER + """
          private outer(m: ByteString, s: RabinSig, p: ByteString, k: RabinPubKey): boolean {
            return check(m, s, p, k);
          }
        """;

    private static final String P = ", n: RabinPubKey";

    private static String wrap(String body, String extraParams, String extraMethods) {
        return """
            import { SmartContract, assert, ByteString, RabinSig, RabinPubKey, verifyRabinSig } from 'runar-lang';

            class C extends SmartContract {
              readonly pk: RabinPubKey;
              readonly pk2: RabinPubKey;

              constructor(pk: RabinPubKey, pk2: RabinPubKey) {
                super(pk, pk2);
                this.pk = pk;
                this.pk2 = pk2;
              }

              public settle(msg: ByteString, sig: RabinSig, padding: ByteString%s) {
            %s
              }
            %s
            }
            """.formatted(extraParams, body, extraMethods);
    }

    private static String javaSurface(String body, String extraParam) {
        return """
            package runar.examples;

            import runar.lang.SmartContract;
            import runar.lang.annotations.Public;
            import runar.lang.annotations.Readonly;
            import runar.lang.types.ByteString;
            import runar.lang.types.RabinPubKey;
            import runar.lang.types.RabinSig;

            import static runar.lang.Builtins.assertThat;
            import static runar.lang.Builtins.verifyRabinSig;

            class C extends SmartContract {
                @Readonly RabinPubKey pk;

                C(RabinPubKey pk) {
                    super(pk);
                    this.pk = pk;
                }

                @Public
                void settle(ByteString msg, RabinSig sig, ByteString padding%s) {
            %s
                }

                private boolean check(ByteString m, RabinSig s, ByteString p, RabinPubKey k) {
                    return verifyRabinSig(m, s, p, k);
                }
            }
            """.formatted(extraParam, body);
    }

    private static List<String> errorsOf(String source, String fileName) throws Exception {
        ContractNode c = ParserDispatch.parse(source, fileName);
        return Validate.runCollecting(c).errors();
    }

    private static void assertRefused(String source, String fileName) throws Exception {
        List<String> errs = errorsOf(source, fileName);
        assertTrue(errs.stream().anyMatch(e -> e.contains(MSG)), "expected F-286 refusal, got " + errs);
    }

    private static void assertAccepted(String source, String fileName) throws Exception {
        assertEquals(List.of(), errorsOf(source, fileName));
    }

    @Test
    void refusesReportedAttackThisCallPlusBareCall() throws Exception {
        assertRefused(wrap(
            "    assert(this.check(msg, sig, padding, this.pk));\n    assert(check(msg, sig, padding, n));", P, HELPER),
            "C.runar.ts");
    }

    @Test
    void refusesBareSiteFirst() throws Exception {
        assertRefused(wrap(
            "    assert(check(msg, sig, padding, n));\n    assert(this.check(msg, sig, padding, this.pk));", P, HELPER),
            "C.runar.ts");
    }

    @Test
    void refusesOnlyBareSiteFedParam() throws Exception {
        assertRefused(wrap("    assert(check(msg, sig, padding, n));", P, HELPER), "C.runar.ts");
    }

    @Test
    void refusesBareSiteFedAliasOfParam() throws Exception {
        assertRefused(wrap(
            "    const k = n;\n    assert(this.check(msg, sig, padding, this.pk));\n    assert(check(msg, sig, padding, k));",
            P, HELPER), "C.runar.ts");
    }

    @Test
    void refusesBareSiteInsideHelperChain() throws Exception {
        assertRefused(wrap(
            "    assert(this.check(msg, sig, padding, this.pk));\n    assert(this.outer(msg, sig, padding, n));", P, OUTER),
            "C.runar.ts");
    }

    @Test
    void acceptsOnlyBareSitesFedProperty() throws Exception {
        assertAccepted(wrap("    assert(check(msg, sig, padding, this.pk));", "", HELPER), "C.runar.ts");
    }

    @Test
    void acceptsThisCallAndBareCallFedProperties() throws Exception {
        assertAccepted(wrap(
            "    assert(this.check(msg, sig, padding, this.pk));\n    assert(check(msg, sig, padding, this.pk2));", "", HELPER),
            "C.runar.ts");
    }

    @Test
    void javaSurfaceRefusesThisCallPlusBareCall() throws Exception {
        assertRefused(javaSurface(
            "        assertThat(this.check(msg, sig, padding, pk));\n        assertThat(check(msg, sig, padding, n));",
            ", RabinPubKey n"), "C.runar.java");
    }

    @Test
    void javaSurfaceAcceptsBareCallFedField() throws Exception {
        assertAccepted(javaSurface("        assertThat(check(msg, sig, padding, pk));", ""), "C.runar.java");
    }

    @Test
    void refusesKeyWriteThroughBareHelperCall() throws Exception {
        String src = """
            import { StatefulSmartContract, assert, ByteString, RabinSig, RabinPubKey, verifyRabinSig } from 'runar-lang';

            class C extends StatefulSmartContract {
              key: RabinPubKey;

              constructor(key: RabinPubKey) {
                super(key);
                this.key = key;
              }

              public settle(msg: ByteString, sig: RabinSig, padding: ByteString) {
                assert(verifyRabinSig(msg, sig, padding, this.key));
              }

              public rotate(n: RabinPubKey) {
                this.setKey(this.key);
                setKey(n);
              }

              private setKey(k: RabinPubKey): void {
                this.key = k;
              }
            }
            """;
        List<String> errs = errorsOf(src, "C.runar.ts");
        assertTrue(errs.stream().anyMatch(e -> e.contains(KEY_WRITE_MSG)), "expected N-205 refusal, got " + errs);
    }
}
