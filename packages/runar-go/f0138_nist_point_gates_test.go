package runar

import (
	"crypto/elliptic"
	"math/big"
	"strings"
	"testing"
)

// F-0138 (AG-BUG-042, Go part): the native P-256 / P-384 builtins a
// .runar.go contract calls under `go test` must apply the operand gates the
// compiled script applies (packages/runar-compiler/src/passes/p256-p384-codegen.ts):
//
//   - pNNNOnCurve is TOTAL (N-184 / CL-BUG-095): a wrong-width blob is
//     `false`, never a panic, and x >= p or y >= p is `false` (GAP-301).
//   - pNNNNegate aborts unless x < p and y < p (R-117, cEmitCoordCanonVerify).
//     It does NOT gate on-curve: an off-curve canonical point is negated.
//   - pNNNMul aborts unless the point is on the curve or the all-zero O (R-157).
//   - pNNNAdd aborts on non-canonical coordinates (R-117) and on a y = 0
//     doubling (N-252).
//   - pNNNEncodeCompressed aborts unless x < p and y < p (F-0044). It does NOT
//     gate on-curve either.
//
// The crafted input is the ALIAS point (x0 + p, y0): (x0, y0) is a real
// curve point with tiny x0, so x0 + p still fits the coordinate width and,
// reduced mod p, is the same point. A mock that reduces mod p silently
// accepts a second spelling of a point the script refuses.
//
// Proves: OnCurve never panics on any width and rejects the alias; Negate
// refuses the alias / x = p / y = p and still negates honest, O and
// off-curve canonical inputs; Mul refuses, through its own Rúnar gate
// (R-157), every point that is neither on the curve nor the all-zero O,
// including the O-aliases (p, p), (0, p), (p, 0) and an off-curve point with
// k = 0, exactly where the script's cEmitPointGate aborts; Add refuses a
// non-canonical operand (R-117), where the script aborts too;
// EncodeCompressed refuses, through its own gate, a coordinate >= p and
// encodes honest, O and off-curve canonical inputs (F-0044);
// VerifyECDSA_PNNN returns false (no panic) for an aliased, short, long or
// uncompressed pubkey; honest known-answer vectors (2G) still hold.
//
// Does not prove: the script's own behaviour (that is the codegen's
// on-chain tests), or WHICH check rejected a bad pubkey in VerifyECDSA_PNNN
// (no valid signature exists for an aliased key, so `false` there only
// shows the call is total and does not accept). The Add refusals
// come from Go's crypto/elliptic (go 1.26 panics on invalid points, which
// its docs leave undefined); those rows pin it so a toolchain change is
// caught. The Mul and Encode refusals are Rúnar's own
// gates, asserted by their messages.

type f0138Curve struct {
	name    string
	c       elliptic.Curve
	w       int
	pt      func(x, y *big.Int) ByteString
	onCurve func(ByteString) bool
	mul     func(ByteString, *big.Int) ByteString
	add     func(a, b ByteString) ByteString
	negate  func(ByteString) ByteString
	encode  func(ByteString) ByteString
	verify  func(msg, sig, pk ByteString) bool
	twoGX   string
	twoGY   string
}

func f0138Curves() []f0138Curve {
	return []f0138Curve{
		{
			name: "P256", c: elliptic.P256(), w: 32, pt: p256PointFromXY,
			onCurve: P256OnCurve, mul: P256Mul, add: P256Add, negate: P256Negate,
			encode: P256EncodeCompressed, verify: VerifyECDSAP256,
			twoGX: "7CF27B188D034F7E8A52380304B51AC3C08969E277F21B35A60B48FC47669978",
			twoGY: "07775510DB8ED040293D9AC69F7430DBBA7DADE63CE982299E04B79D227873D1",
		},
		{
			name: "P384", c: elliptic.P384(), w: 48, pt: p384PointFromXY,
			onCurve: P384OnCurve, mul: P384Mul, add: P384Add, negate: P384Negate,
			encode: P384EncodeCompressed, verify: VerifyECDSAP384,
			twoGX: "08D999057BA3D2D969260045C55B97F089025959A6F434D651D207D19FB96E9E4FE0E86EBE0E64F85B96A9C75295DF61",
			twoGY: "8E80F1FA5B1B3CEDB7BFE8DFFD6DBA74B275D875BC6CC43E904E505F256AB4255FFD43E94D39E22D61501E700A940E80",
		},
	}
}

// f0138SmallX returns the curve point with the smallest x >= 1 (even y).
func f0138SmallX(t *testing.T, cv f0138Curve) (*big.Int, *big.Int) {
	t.Helper()
	for i := int64(1); i < 1000; i++ {
		b := make([]byte, cv.w+1)
		b[0] = 0x02
		big.NewInt(i).FillBytes(b[1:])
		if x, y := elliptic.UnmarshalCompressed(cv.c, b); x != nil {
			return x, y
		}
	}
	t.Fatalf("%s: no small-x point found", cv.name)
	return nil, nil
}

// f0138Alias returns (x0 + p, y0), a 2w-byte spelling of the on-curve (x0, y0).
func f0138Alias(t *testing.T, cv f0138Curve) (ByteString, ByteString) {
	t.Helper()
	x0, y0 := f0138SmallX(t, cv)
	xp := new(big.Int).Add(x0, cv.c.Params().P)
	if xp.BitLen() > cv.w*8 {
		t.Fatalf("%s: alias x0+p does not fit %d bytes", cv.name, cv.w)
	}
	return cv.pt(xp, y0), cv.pt(x0, y0)
}

func f0138MustPanic(t *testing.T, what string, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Errorf("%s: returned a value; the compiled script aborts here", what)
		}
	}()
	f()
}

// f0138MustPanicWith asserts a panic whose message contains want, so the
// refusal is proven to come from Rúnar's own gate, not from the stdlib.
func f0138MustPanicWith(t *testing.T, what, want string, f func()) {
	t.Helper()
	defer func() {
		r := recover()
		if r == nil {
			t.Errorf("%s: returned a value; the compiled script aborts here", what)
			return
		}
		if msg, _ := r.(string); !strings.Contains(msg, want) {
			t.Errorf("%s: panic %q does not come from the Rúnar gate (want it to contain %q)", what, r, want)
		}
	}()
	f()
}

func f0138NoPanic(t *testing.T, what string, f func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("%s: panicked (%v); it must be total", what, r)
		}
	}()
	f()
}

func f0138Hex(t *testing.T, s string) *big.Int {
	t.Helper()
	v, ok := new(big.Int).SetString(s, 16)
	if !ok {
		t.Fatalf("bad hex %q", s)
	}
	return v
}

func TestF0138_NistOnCurveIsTotal(t *testing.T) {
	for _, cv := range f0138Curves() {
		p := cv.c.Params().P
		g := cv.pt(cv.c.Params().Gx, cv.c.Params().Gy)
		alias, real := f0138Alias(t, cv)
		// N-184: every width other than 2w must be `false`, not a panic.
		for _, n := range []int{0, 1, cv.w, 2*cv.w - 1, 2*cv.w + 1, 4 * cv.w} {
			blob := make([]byte, n)
			copy(blob, g)
			var got bool
			f0138NoPanic(t, cv.name+"OnCurve(width "+itoa(n)+")", func() { got = cv.onCurve(ByteString(blob)) })
			if got {
				t.Errorf("%sOnCurve(width %d) = true, want false", cv.name, n)
			}
		}
		// A 2w+1 blob whose first 2w bytes ARE the generator: still false.
		f0138NoPanic(t, cv.name+"OnCurve(G||00)", func() {
			if cv.onCurve(g + "\x00") {
				t.Errorf("%sOnCurve(G||00) = true, want false", cv.name)
			}
		})
		cases := []struct {
			name string
			pt   ByteString
			want bool
		}{
			{"G", g, true},
			{"(x0, y0)", real, true},
			{"alias (x0+p, y0)", alias, false},
			{"O", cv.pt(big.NewInt(0), big.NewInt(0)), false},
			{"x = p", cv.pt(p, cv.c.Params().Gy), false},
			{"y = p", cv.pt(cv.c.Params().Gx, p), false},
			{"off-curve", cv.pt(cv.c.Params().Gx, new(big.Int).Add(cv.c.Params().Gy, big.NewInt(1))), false},
		}
		for _, tc := range cases {
			var got bool
			f0138NoPanic(t, cv.name+"OnCurve("+tc.name+")", func() { got = cv.onCurve(tc.pt) })
			if got != tc.want {
				t.Errorf("%sOnCurve(%s) = %v, want %v", cv.name, tc.name, got, tc.want)
			}
		}
	}
}

func TestF0138_NistNegateCoordinateCanonicity(t *testing.T) {
	for _, cv := range f0138Curves() {
		pp := cv.c.Params()
		alias, real := f0138Alias(t, cv)
		// R-117: the script OP_VERIFYs x < p AND y < p before negating.
		f0138MustPanic(t, cv.name+"Negate(alias (x0+p, y0))", func() { cv.negate(alias) })
		f0138MustPanic(t, cv.name+"Negate(x = p)", func() { cv.negate(cv.pt(pp.P, pp.Gy)) })
		f0138MustPanic(t, cv.name+"Negate(y = p)", func() { cv.negate(cv.pt(pp.Gx, pp.P)) })
		f0138MustPanic(t, cv.name+"Negate(short)", func() { cv.negate(real[:len(real)-1]) })

		// Honest inputs keep their exact results.
		x0, y0 := f0138SmallX(t, cv)
		if got, want := cv.negate(real), cv.pt(x0, new(big.Int).Sub(pp.P, y0)); got != want {
			t.Errorf("%sNegate((x0, y0)) = %x, want %x", cv.name, []byte(got), []byte(want))
		}
		o := cv.pt(big.NewInt(0), big.NewInt(0))
		if got := cv.negate(o); got != o {
			t.Errorf("%sNegate(O) = %x, want O", cv.name, []byte(got))
		}
		// The script gates canonicity only, not on-curve: an off-curve
		// canonical point is still negated.
		offY := new(big.Int).Add(pp.Gy, big.NewInt(1))
		off := cv.pt(pp.Gx, offY)
		var got ByteString
		f0138NoPanic(t, cv.name+"Negate(off-curve canonical)", func() { got = cv.negate(off) })
		if want := cv.pt(pp.Gx, new(big.Int).Sub(pp.P, offY)); got != want {
			t.Errorf("%sNegate(off-curve) = %x, want %x", cv.name, []byte(got), []byte(want))
		}
	}
}

func TestF0138_NistMulAddEncodeRefuseInvalidPoints(t *testing.T) {
	for _, cv := range f0138Curves() {
		pp := cv.c.Params()
		alias, _ := f0138Alias(t, cv)
		g := cv.pt(pp.Gx, pp.Gy)
		off := cv.pt(pp.Gx, new(big.Int).Add(pp.Gy, big.NewInt(1)))
		o := cv.pt(big.NewInt(0), big.NewInt(0))

		// R-157: Mul refuses a point that is neither on the curve nor the
		// all-zero O, through its OWN gate (cEmitPointGate: blob == 0^2w OR
		// onCurve, then OP_VERIFY). The gate runs before the scalar, so k = 0
		// does not exempt an off-curve point, and (p, p) / (0, p) / (p, 0)
		// are not O: they are not the all-zero blob and fail canonicity.
		gate := cv.name + "Mul"
		zeroP := cv.pt(big.NewInt(0), pp.P)
		pZero := cv.pt(pp.P, big.NewInt(0))
		pP := cv.pt(pp.P, pp.P)
		for _, row := range []struct {
			name string
			pt   ByteString
			k    int64
		}{
			{"off-curve, 2", off, 2},
			{"off-curve, 0", off, 0},
			{"alias, 2", alias, 2},
			{"x = p, 2", cv.pt(pp.P, pp.Gy), 2},
			{"(p, p), 1", pP, 1},
			{"(0, p), 1", zeroP, 1},
			{"(p, 0), 1", pZero, 1},
		} {
			row := row
			f0138MustPanicWith(t, cv.name+"Mul("+row.name+")", gate, func() { cv.mul(row.pt, big.NewInt(row.k)) })
		}
		// R-117 / N-252: Add refuses a non-canonical operand.
		f0138MustPanic(t, cv.name+"Add(alias, G)", func() { cv.add(alias, g) })
		f0138MustPanic(t, cv.name+"Add(G, alias)", func() { cv.add(g, alias) })
		// F-0044: EncodeCompressed refuses x >= p and y >= p through its own
		// gate; there is no on-curve gate, and O is canonical.
		x0, y0 := f0138SmallX(t, cv)
		one := big.NewInt(1)
		for _, row := range []struct {
			name string
			pt   ByteString
		}{
			{"alias (x0+p, y0)", alias},
			{"x = p", cv.pt(pp.P, pp.Gy)},
			{"y = p", cv.pt(pp.Gx, pp.P)},
			{"y = 1 + p", cv.pt(pp.Gx, new(big.Int).Add(pp.P, one))},
		} {
			row := row
			f0138MustPanicWith(t, cv.name+"EncodeCompressed("+row.name+")", cv.name+"EncodeCompressed: point coordinate", func() { cv.encode(row.pt) })
		}
		pMinus1 := new(big.Int).Sub(pp.P, one)
		for _, row := range []struct {
			name string
			x, y *big.Int
		}{
			{"G", pp.Gx, pp.Gy},
			{"(x0, y0)", x0, y0},
			{"O", big.NewInt(0), big.NewInt(0)},
			{"off-curve", pp.Gx, new(big.Int).Add(pp.Gy, one)},
			{"(p-1, p-1)", pMinus1, pMinus1},
		} {
			want := append([]byte{byte(2 + row.y.Bit(0))}, row.x.FillBytes(make([]byte, cv.w))...)
			if got := cv.encode(cv.pt(row.x, row.y)); got != ByteString(want) {
				t.Errorf("%sEncodeCompressed(%s) = %x, want %x", cv.name, row.name, []byte(got), want)
			}
		}
		// Width: the script's emitPointLenVerify aborts too.
		f0138MustPanic(t, cv.name+"EncodeCompressed(short)", func() { cv.encode(g[:len(g)-1]) })

		// O and the scalar edge cases still behave like the script.
		if got := cv.mul(o, big.NewInt(5)); got != o {
			t.Errorf("%sMul(O, 5) = %x, want O", cv.name, []byte(got))
		}
		for _, k := range []*big.Int{big.NewInt(0), new(big.Int).Set(pp.N)} {
			if got := cv.mul(g, k); got != o {
				t.Errorf("%sMul(G, %s) = %x, want O", cv.name, k, []byte(got))
			}
		}
		if got := cv.mul(g, new(big.Int).Add(pp.N, big.NewInt(1))); got != g {
			t.Errorf("%sMul(G, n+1) != G", cv.name)
		}
		// Known-answer vector: 2G, via Mul and via Add (doubling).
		want2G := cv.pt(f0138Hex(t, cv.twoGX), f0138Hex(t, cv.twoGY))
		if got := cv.mul(g, big.NewInt(2)); got != want2G {
			t.Errorf("%sMul(G, 2) = %x, want %x", cv.name, []byte(got), []byte(want2G))
		}
		if got := cv.add(g, g); got != want2G {
			t.Errorf("%sAdd(G, G) = %x, want %x", cv.name, []byte(got), []byte(want2G))
		}
		if got := cv.add(g, cv.negate(g)); got != o {
			t.Errorf("%sAdd(G, -G) = %x, want O", cv.name, []byte(got))
		}
	}
}

func TestF0138_NistVerifyRejectsBadPubkeysTotally(t *testing.T) {
	for _, cv := range f0138Curves() {
		pp := cv.c.Params()
		x0, _ := f0138SmallX(t, cv)
		sig := ByteString(make([]byte, 2*cv.w))
		aliasPK := make([]byte, cv.w+1)
		aliasPK[0] = 0x02
		new(big.Int).Add(x0, pp.P).FillBytes(aliasPK[1:])
		realPK := make([]byte, cv.w+1)
		realPK[0] = 0x02
		x0.FillBytes(realPK[1:])
		uncompressed := elliptic.Marshal(cv.c, pp.Gx, pp.Gy) //nolint:staticcheck // test vector only
		bad := map[string][]byte{
			"02||(x0+p)":        aliasPK,
			"short (w bytes)":   realPK[:cv.w],
			"long (w+2 bytes)":  append(append([]byte{}, realPK...), 0x00),
			"04 uncompressed G": uncompressed,
			"empty":             {},
		}
		for name, pk := range bad {
			var got bool
			f0138NoPanic(t, cv.name+" verify("+name+")", func() { got = cv.verify("msg", sig, ByteString(pk)) })
			if got {
				t.Errorf("%s verify(%s) = true, want false", cv.name, name)
			}
		}
	}
	// Honest round trip still verifies.
	kp256 := P256Keygen()
	if !VerifyECDSAP256("m", ByteString(P256Sign([]byte("m"), kp256.SK)), ByteString(kp256.PKCompressed)) {
		t.Error("P256 honest sign/verify failed")
	}
	kp384 := P384Keygen()
	if !VerifyECDSAP384("m", ByteString(P384Sign([]byte("m"), kp384.SK)), ByteString(kp384.PKCompressed)) {
		t.Error("P384 honest sign/verify failed")
	}
}

func itoa(n int) string { return big.NewInt(int64(n)).String() }
