package bn254witness_test

import (
	"encoding/hex"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/icellan/runar/packages/runar-go/bn254witness"
)

// F-0562: ParseSP1RawProof documents "uncompressed only" but used to strip
// gnark's two compression-flag bits from the G2 x.A1 limb (so a compressed- or
// infinity-flagged G2 was misparsed as a coordinate), did no check at all on
// G1, and accepted coordinates >= p. LoadSP1PublicInputs did not range-check
// scalars. All of these are now refused.

func f0562Fixture(t *testing.T) []byte {
	t.Helper()
	rawHex, err := os.ReadFile(filepath.Join("..", "..", "..", "tests", "vectors", "sp1", "v6.0.0", "groth16_raw_proof.hex"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	buf, err := hex.DecodeString(strings.TrimSpace(string(rawHex)))
	if err != nil || len(buf) != 324 {
		t.Fatalf("bad fixture: len=%d err=%v", len(buf), err)
	}
	return buf
}

func TestF0562_ParseSP1RawProof_FixtureStillParses(t *testing.T) {
	if _, err := bn254witness.ParseSP1RawProof(hex.EncodeToString(f0562Fixture(t))); err != nil {
		t.Fatalf("valid fixture refused: %v", err)
	}
}

func TestF0562_ParseSP1RawProof_RefusesFlagBitsAndOutOfRange(t *testing.T) {
	p := fp.Modulus()
	putBE := func(b []byte, v *big.Int) {
		for i := range b {
			b[i] = 0
		}
		v.FillBytes(b)
	}
	cases := []struct {
		name   string
		mutate func(b []byte)
	}{
		{"G2 x.A1 compressed flag (byte 64 |= 0x80)", func(b []byte) { b[64] |= 0x80 }},
		{"G2 x.A1 infinity flag (byte 64 |= 0x40)", func(b []byte) { b[64] |= 0x40 }},
		{"G2 x.A1 both flag bits", func(b []byte) { b[64] |= 0xc0 }},
		{"G1 Ar x flag (byte 0 |= 0x80)", func(b []byte) { b[0] |= 0x80 }},
		{"G1 Ar x flag (byte 0 |= 0x40)", func(b []byte) { b[0] |= 0x40 }},
		{"G1 Krs x flag (byte 192 |= 0x80)", func(b []byte) { b[192] |= 0x80 }},
		{"G1 Ar y == p", func(b []byte) { putBE(b[32:64], p) }},
		{"G1 Krs x == p", func(b []byte) { putBE(b[192:224], p) }},
		{"G2 y.A0 == p", func(b []byte) { putBE(b[64+96:64+128], p) }},
		{"G2 x.A0 all ones", func(b []byte) {
			for i := 64 + 32; i < 64+64; i++ {
				b[i] = 0xff
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			buf := f0562Fixture(t)
			tc.mutate(buf)
			if _, err := bn254witness.ParseSP1RawProof(hex.EncodeToString(buf)); err == nil {
				t.Fatalf("expected error, parse succeeded")
			}
		})
	}
}

func TestF0562_LoadSP1PublicInputs_RangeChecksScalars(t *testing.T) {
	r := fr.Modulus()
	rMinus1 := new(big.Int).Sub(r, big.NewInt(1))
	write := func(t *testing.T, body string) string {
		path := filepath.Join(t.TempDir(), "pub.txt")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	if got, err := bn254witness.LoadSP1PublicInputs(write(t, "0\n"+rMinus1.String()+"\n")); err != nil || len(got) != 2 {
		t.Fatalf("in-range scalars refused: %v", err)
	}
	for name, body := range map[string]string{
		"== r":     r.String() + "\n",
		"> r":      new(big.Int).Add(r, big.NewInt(5)).String() + "\n",
		"negative": "-1\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := bn254witness.LoadSP1PublicInputs(write(t, "1\n"+body)); err == nil {
				t.Fatalf("expected error for %s", name)
			}
		})
	}
}
