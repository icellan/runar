package runar

import (
	"math/big"
	"strings"
	"testing"
)

// F-0395 -- the BN254 G1 and field mocks accepted operands that the emitted
// script refuses: a coordinate or field operand >= p, a negative field operand,
// and a point of the wrong length. Each row executes the script (see f0389Row).
func TestF0395_Bn254MocksRefuseWhatTheScriptRefuses(t *testing.T) {
	g := bn254EncodePoint(big.NewInt(1), big.NewInt(2))
	g2 := bn254G1Double(big.NewInt(1), big.NewInt(2))
	plusP := func(v int64) *big.Int { return new(big.Int).Add(big.NewInt(v), bn254P) }
	aliasX := bn254EncodePoint(plusP(1), big.NewInt(2))
	aliasY := bn254EncodePoint(big.NewInt(1), plusP(2))
	short, long := g[:63], append(append([]byte(nil), g...), 0)
	const pointMsg, fieldMsg = "not 64 bytes with both coordinates below p", "is not a field element (0 <= x < p)"

	var rows []f0389Row
	for name, bad := range map[string][]byte{"x + p": aliasX, "y + p": aliasY, "63 bytes": short, "65 bytes": long} {
		rows = append(rows,
			f0389Row{name: "bn254G1Add left " + name, builtin: "bn254G1Add", retTy: "Point", argTys: []string{"Point", "Point"},
				good: [][]byte{g, g}, bad: [][]byte{bad, g}, expected: g2,
				mock: func() { Bn254G1Add(bad, g) }, refusal: pointMsg},
			f0389Row{name: "bn254G1Add right " + name, builtin: "bn254G1Add", retTy: "Point", argTys: []string{"Point", "Point"},
				good: [][]byte{g, g}, bad: [][]byte{g, bad}, expected: g2,
				mock: func() { Bn254G1Add(g, bad) }, refusal: pointMsg},
			f0389Row{name: "bn254G1Negate " + name, builtin: "bn254G1Negate", retTy: "Point", argTys: []string{"Point"},
				good: [][]byte{g}, bad: [][]byte{bad}, expected: Bn254G1Negate(g),
				mock: func() { Bn254G1Negate(bad) }, refusal: pointMsg},
		)
	}
	field := func(name, builtin string, good, bad []*big.Int, expected *big.Int, mock func()) {
		r := f0389Row{name: name, builtin: builtin, retTy: "bigint", expected: numB(expected), mock: mock, refusal: fieldMsg}
		for i := range good {
			r.argTys = append(r.argTys, "bigint")
			r.good = append(r.good, numB(good[i]))
			r.bad = append(r.bad, numB(bad[i]))
		}
		rows = append(rows, r)
	}
	n := big.NewInt
	list := func(vs ...*big.Int) []*big.Int { return vs }
	field("bn254FieldAdd(p+5, 7)", "bn254FieldAdd", list(n(5), n(7)), list(plusP(5), n(7)), n(12),
		func() { Bn254FieldAdd(plusP(5), n(7)) })
	field("bn254FieldAdd(9, -1)", "bn254FieldAdd", list(n(9), plusP(-1)), list(n(9), n(-1)), n(8),
		func() { Bn254FieldAdd(n(9), n(-1)) })
	field("bn254FieldSub(p+9, 1)", "bn254FieldSub", list(n(9), n(1)), list(plusP(9), n(1)), n(8),
		func() { Bn254FieldSub(plusP(9), n(1)) })
	field("bn254FieldMul(2, p+3)", "bn254FieldMul", list(n(2), n(3)), list(n(2), plusP(3)), n(6),
		func() { Bn254FieldMul(n(2), plusP(3)) })
	field("bn254FieldInv(p+1)", "bn254FieldInv", list(n(1)), list(plusP(1)), n(1),
		func() { Bn254FieldInv(plusP(1)) })
	field("bn254FieldNeg(-1)", "bn254FieldNeg", list(plusP(-1)), list(n(-1)), n(1),
		func() { Bn254FieldNeg(n(-1)) })
	field("bn254FieldNeg(p)", "bn254FieldNeg", list(n(0)), list(plusP(0)), n(0),
		func() { Bn254FieldNeg(plusP(0)) })

	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			c := agreementCase{builtin: r.builtin, argTys: r.argTys, retTy: r.retTy}
			lock := compileAgreement(t, c)
			c.args = r.good
			if err := runAgreement(t, lock, c, r.expected); err != nil {
				t.Fatalf("control: the script refused canonical operands: %v", err)
			}
			c.args = r.bad
			if err := runAgreement(t, lock, c, r.expected); err == nil {
				t.Fatal("the script ACCEPTED the out-of-domain operands; this row no longer describes a gate")
			}
			if got := f0389Panic(r.mock); !strings.Contains(got, r.refusal) {
				t.Errorf("mock must refuse with %q, got %q (empty = it returned a value)", r.refusal, got)
			}
		})
	}

	// The predicate is total: the script returns false for these, it does not
	// abort. The parameter is a ByteString, because a Point parameter has its own
	// length check at the method entry.
	for name, blob := range map[string][]byte{"g": g, "x + p": aliasX, "y + p": aliasY, "63 bytes": short, "65 bytes": long, "O": make([]byte, 64)} {
		t.Run("bn254G1OnCurve "+name, func(t *testing.T) {
			got := Bn254G1OnCurve(blob)
			if got != (name == "g") {
				t.Errorf("mock says %v", got)
			}
			checkAgreement(t, agreementCase{builtin: "bn254G1OnCurve", mock: "Bn254G1OnCurve", argTys: []string{"ByteString"},
				args: [][]byte{blob}, retTy: "boolean", want: boolean(got), tamper: boolean(!got)})
		})
	}
}
