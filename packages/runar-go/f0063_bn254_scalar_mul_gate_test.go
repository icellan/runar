package runar

import (
	"math/big"
	"testing"
)

// F-0063: the off-chain Bn254G1ScalarMul must refuse the base points where the
// compiled bn254G1ScalarMul script aborts: a point that is not on the curve
// and is not the all-zero O, a coordinate >= p, or a wrong length. The refusal
// does not depend on the scalar, as in the script.
//
// What it does not prove: anything about the operands of Bn254G1Add, whose
// script has no on-curve check.
func TestF0063_Bn254G1ScalarMulBasePointGate(t *testing.T) {
	b := big.NewInt
	pt := bn254EncodePoint
	g := pt(b(1), b(2))
	zero := make([]byte, 64)

	refused := []struct {
		name string
		p    []byte
	}{
		{"(5,7) off curve", pt(b(5), b(7))},
		{"(5,0) off curve", pt(b(5), b(0))},
		{"(0,1) off curve", pt(b(0), b(1))},
		{"(1+p,2) alias of G", pt(new(big.Int).Add(bn254P, b(1)), b(2))},
		{"(p,p) alias of O", pt(bn254P, bn254P)},
		{"65 bytes", append(append([]byte(nil), g...), 0xff)},
		{"empty", nil},
	}
	for _, tc := range refused {
		for _, k := range []int64{0, 1, 5, -1} {
			if !n082Panics(func() { Bn254G1ScalarMul(tc.p, b(k)) }) {
				t.Errorf("Bn254G1ScalarMul(%s, %d) returned a value where the script aborts", tc.name, k)
			}
			if !n082Panics(func() { Bn254G1ScalarMulP(Point(tc.p), k) }) {
				t.Errorf("Bn254G1ScalarMulP(%s, %d) returned a value where the script aborts", tc.name, k)
			}
			if !n082Panics(func() { Bn254G1ScalarMulBigP(Point(tc.p), b(k)) }) {
				t.Errorf("Bn254G1ScalarMulBigP(%s, %d) returned a value where the script aborts", tc.name, k)
			}
		}
	}

	for _, tc := range []struct {
		name string
		p    []byte
		k    int64
		want []byte
	}{
		{"1*G", g, 1, g},
		{"-1*G", g, -1, Bn254G1Negate(g)},
		{"0*G", g, 0, zero},
		{"0*O", zero, 0, zero},
		{"5*O", zero, 5, zero},
		{"-5*O", zero, -5, zero},
	} {
		if got := Bn254G1ScalarMul(tc.p, b(tc.k)); string(got) != string(tc.want) {
			t.Errorf("%s: got %x want %x", tc.name, got, tc.want)
		}
	}
}
