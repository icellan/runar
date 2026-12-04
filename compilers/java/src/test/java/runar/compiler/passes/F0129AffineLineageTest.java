package runar.compiler.passes;

import static org.junit.jupiter.api.Assertions.*;

import java.util.List;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import runar.compiler.frontend.ParserDispatch;
import runar.compiler.ir.ast.ContractNode;

/**
 * F-0129: an affine Sig reaching the consuming call through an array literal,
 * a ByteString upcast alias, {@code toByteString(..)} or a ternary is still
 * consumed, while distinct Sigs, one consumption per arm, a ternary of one Sig
 * consumed once and an alias that is only read stay legal.
 *
 * <p>Proves the type checker's verdict only. The seven-tier CLI matrix is
 * {@code conformance/runner/__tests__/f0129-affine-lineage.test.ts}.
 */
class F0129AffineLineageTest {

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "assert(checkMultiSig([sig, sig], [this.pk, this.pk2])); | affine value 'sig' has already been consumed",
        "assert(checkMultiSig([sig], [this.pk])); assert(checkSig(sig, this.pk2)); | affine value 'sig' has already been consumed",
        "const sigs = [sig, sig]; assert(checkMultiSig(sigs, [this.pk, this.pk2])); | affine value 'sigs' has already been consumed",
        "const b: ByteString = sig; assert(checkSig(b, this.pk)); assert(checkSig(b, this.pk2)); | affine value 'b' has already been consumed",
        "assert(checkSig(toByteString(sig), this.pk)); assert(checkSig(sig, this.pk2)); | affine value 'sig' has already been consumed",
        "assert(checkSig(flag ? sig : sig, this.pk)); assert(checkSig(sig, this.pk2)); | affine value 'sig' has already been consumed",
        "const s: Sig = flag ? sig : sig2; assert(checkSig(s, this.pk)); assert(checkSig(sig2, this.pk2)); | affine value 'sig2' has already been consumed",
        "assert(checkMultiSig([sig, sig2], [this.pk, this.pk2])); | ",
        "const sigs = [sig, sig2]; assert(checkMultiSig(sigs, [this.pk, this.pk2])); | ",
        "if (flag) { assert(checkMultiSig([sig], [this.pk])); } else { assert(checkSig(sig, this.pk2)); } | ",
        "assert(checkSig(flag ? sig : sig, this.pk)); | ",
        "const b: ByteString = sig; assert(len(b) > 0n); assert(checkSig(sig, this.pk)); | ",
        "const b: Sig = sig; const t: Sig = flag ? b : sig2; assert(len(t) > 0n); assert(checkSig(b, this.pk)); assert(checkSig(sig2, this.pk2)); | ",
        "if (flag) { const b: ByteString = sig; assert(len(b) > 0n); } else { const b: ByteString = other; assert(checkSig(b, this.pk)); } assert(checkSig(sig, this.pk2)); | ",
        "if (flag) { const b: ByteString = sig; assert(len(b) > 0n); } const b: ByteString = other; assert(checkSig(b, this.pk)); assert(checkSig(sig, this.pk2)); | ",
        "const b: ByteString = sig; if (flag) { const b: ByteString = other; assert(len(b) > 0n); } assert(checkSig(b, this.pk)); assert(checkSig(sig, this.pk2)); | affine value 'sig' has already been consumed",
        "const b: ByteString = sig; if (flag) { const b: ByteString = sig2; assert(checkSig(b, this.pk)); assert(checkSig(sig2, this.pk2)); } assert(len(b) > 0n); | affine value 'sig2' has already been consumed",
        "assert(checkSig(flag ? sig : sig2, this.pk)); assert(checkSig(flag ? sig2 : sig, this.pk2)); | has already been consumed",
    })
    void affineLineage(String body, String want) throws Exception {
        String src = "class C extends SmartContract {\n"
            + "  readonly pk: PubKey;\n"
            + "  readonly pk2: PubKey;\n"
            + "  constructor(pk: PubKey, pk2: PubKey) { super(pk, pk2); this.pk = pk; this.pk2 = pk2; }\n"
            + "  public m(sig: Sig, sig2: Sig, flag: boolean, other: ByteString) {\n    " + body + "\n    assert(true);\n  }\n}\n";
        ContractNode c = ParserDispatch.parse(src, "C.runar.ts");
        List<String> errs = Typecheck.collect(c);
        if (want == null) {
            assertTrue(errs.isEmpty(), body + ": expected no errors, got " + errs);
        } else {
            assertTrue(errs.stream().anyMatch(e -> e.contains(want)), body + ": expected '" + want + "', got " + errs);
        }
    }
}
