package contract

import (
	"crypto/elliptic"
	"encoding/hex"
	"math/big"
	"testing"

	runar "github.com/icellan/runar/packages/runar-go"
)

// P384Point is x[48] || y[48], big-endian, no prefix byte.
const P384EncodeNegateCoordLen = 48

func TestP384EncodeNegate_Compile(t *testing.T) {
	if err := runar.CompileCheck("P384EncodeNegate.runar.go"); err != nil {
		t.Fatalf("Rúnar compile check failed: %v", err)
	}
}

func TestP384EncodeNegate_NegateAndEncode(t *testing.T) {
	// Derived, not hard-coded, so the test cannot drift away from the SDK's
	// own encoding.
	p := runar.P384MulGen(big.NewInt(7))
	if !runar.P384OnCurve(p) {
		t.Fatal("P384MulGen(7) is not on the curve")
	}
	n := runar.P384Negate(p)

	px, py := string(p)[:P384EncodeNegateCoordLen], string(p)[P384EncodeNegateCoordLen:]
	nx, ny := string(n)[:P384EncodeNegateCoordLen], string(n)[P384EncodeNegateCoordLen:]

	// Negation flips Y and fixes X. A "negate" that returned its input, or
	// that negated X instead, passes a test that only checks OnCurve.
	if n == p {
		t.Fatal("P384Negate returned its input")
	}
	if nx != px {
		t.Fatal("P384Negate changed X")
	}
	if ny == py {
		t.Fatal("P384Negate left Y unchanged")
	}
	if !runar.P384OnCurve(n) {
		t.Fatal("P384Negate produced a point off the curve")
	}
	if runar.P384Negate(n) != p {
		t.Fatal("P384Negate is not an involution")
	}

	mustAccept(t, "CheckNegate on the real negation", func() {
		(&P384EncodeNegate{}).CheckNegate(p, n)
	})
	mustRefuse(t, "CheckNegate against the un-negated point", func() {
		(&P384EncodeNegate{}).CheckNegate(p, p)
	})

	enc := runar.P384EncodeCompressed(n)
	if len(enc) != P384EncodeNegateCoordLen+1 {
		t.Fatalf("compressed encoding is %d bytes, want %d", len(enc), P384EncodeNegateCoordLen+1)
	}
	mustAccept(t, "CheckEncode on the real encoding", func() {
		(&P384EncodeNegate{}).CheckEncode(n, enc)
	})
	mustRefuse(t, "CheckEncode against the other point's encoding", func() {
		(&P384EncodeNegate{}).CheckEncode(n, runar.P384EncodeCompressed(p))
	})

	// The compound method must agree with the two steps run separately.
	mustAccept(t, "CheckNegateThenEncode", func() {
		(&P384EncodeNegate{ExpectedCompressed: enc}).CheckNegateThenEncode(p)
	})
	mustRefuse(t, "CheckNegateThenEncode skipped the negation", func() {
		(&P384EncodeNegate{ExpectedCompressed: runar.P384EncodeCompressed(p)}).CheckNegateThenEncode(p)
	})
}

func mustAccept(t *testing.T, what string, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("%s: the contract REFUSED (%v)", what, r)
		}
	}()
	fn()
}

func mustRefuse(t *testing.T, what string, fn func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatalf("%s: the contract ACCEPTED where it must refuse", what)
		}
	}()
	fn()
}

// F-1272: the test above derives every expectation from the SDK routine the
// contract itself calls (P384EncodeCompressed), so a consistent parity reversal
// or X-byte ordering error in that routine would satisfy it. These expectations
// are written independently of it: the NIST P-384 generator G and its negation
// -G, with the published affine coordinates as hex literals and the compressed
// forms spelled out by hand (SEC 1: 0x02 for even Y, 0x03 for odd Y, then X).
// G's Y ends in 0x5f (odd) and p is odd, so -G = (Gx, p - Gy) has an EVEN Y: the
// two points sit on opposite sides of the parity rule. crypto/elliptic
// (standard library, not the SDK) cross-checks the literals.
const (
	p384GxHex = "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"
	p384GyHex = "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"
)

func mustHex(t *testing.T, h string) []byte {
	t.Helper()
	b, err := hex.DecodeString(h)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestP384EncodeNegate_KnownAnswers(t *testing.T) {
	gx, gy := mustHex(t, p384GxHex), mustHex(t, p384GyHex)

	// -G = (Gx, p - Gy), with p taken from the standard library's curve.
	params := elliptic.P384().Params()
	negY := new(big.Int).Sub(params.P, new(big.Int).SetBytes(gy))
	ngy := negY.FillBytes(make([]byte, P384EncodeNegateCoordLen))

	// The hand-written literals must agree with the standard library's G, so a
	// typo in them cannot make this test vacuous.
	if new(big.Int).SetBytes(gx).Cmp(params.Gx) != 0 || new(big.Int).SetBytes(gy).Cmp(params.Gy) != 0 {
		t.Fatal("the G literals do not match crypto/elliptic's P-384 generator")
	}
	if gy[len(gy)-1]&1 != 1 || ngy[len(ngy)-1]&1 != 0 {
		t.Fatal("expected G to have odd Y and -G even Y")
	}

	g := runar.P384Point(string(gx) + string(gy))
	ng := runar.P384Point(string(gx) + string(ngy))
	katG := runar.ByteString(string(append([]byte{0x03}, gx...)))
	katNG := runar.ByteString(string(append([]byte{0x02}, gx...)))

	// The standard library's compressed form is a second, independent witness.
	if string(katG) != string(elliptic.MarshalCompressed(elliptic.P384(), params.Gx, params.Gy)) {
		t.Fatal("the hand-written compressed G disagrees with crypto/elliptic")
	}

	// The SDK must agree with the known answers (this is what the derived
	// expectations above could not check).
	if runar.P384EncodeCompressed(g) != katG {
		t.Fatalf("P384EncodeCompressed(G) = %x, want %x", string(runar.P384EncodeCompressed(g)), string(katG))
	}
	if runar.P384EncodeCompressed(ng) != katNG {
		t.Fatalf("P384EncodeCompressed(-G) = %x, want %x", string(runar.P384EncodeCompressed(ng)), string(katNG))
	}

	// And the CONTRACT accepts the known answers for both points, the negation
	// of the fixed point included, and refuses the opposite-parity encoding.
	mustAccept(t, "CheckEncode(G, 03||Gx)", func() { (&P384EncodeNegate{}).CheckEncode(g, katG) })
	mustAccept(t, "CheckEncode(-G, 02||Gx)", func() { (&P384EncodeNegate{}).CheckEncode(ng, katNG) })
	mustRefuse(t, "CheckEncode(G, 02||Gx)", func() { (&P384EncodeNegate{}).CheckEncode(g, katNG) })
	mustRefuse(t, "CheckEncode(-G, 03||Gx)", func() { (&P384EncodeNegate{}).CheckEncode(ng, katG) })
	mustAccept(t, "CheckNegate(G, -G)", func() { (&P384EncodeNegate{}).CheckNegate(g, ng) })
	mustAccept(t, "CheckNegate(-G, G)", func() { (&P384EncodeNegate{}).CheckNegate(ng, g) })
	mustAccept(t, "CheckNegateThenEncode(G) = 02||Gx", func() {
		(&P384EncodeNegate{ExpectedCompressed: katNG}).CheckNegateThenEncode(g)
	})
	mustRefuse(t, "CheckNegateThenEncode(G) = 03||Gx", func() {
		(&P384EncodeNegate{ExpectedCompressed: katG}).CheckNegateThenEncode(g)
	})
}
