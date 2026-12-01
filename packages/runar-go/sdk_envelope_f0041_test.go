package runar

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

// F-0041 — CanonicalJSON number edges in the Go tier.
//
// Two defects, both in the number arms of canonicalAppend:
//
//  1. A json.Number leaf was appended verbatim. json.Number is what
//     encoding/json hands back under UseNumber (VerifyEnvelope decodes the
//     payload that way, so a caller re-signing VerifyEnvelopeResult.Data gets
//     them), and it keeps the SOURCE spelling: "1.50", "1e3", "-0", "1.0".
//     The TS reference (JSON.parse + JSON.stringify) and every other tier
//     emit the ECMA-262 Number::toString form ("1.5", "1000", "0", "1"), so
//     the same value signed to different bytes. json.Number is also just a
//     string type: json.Number(`1,"admin":true`) was spliced into the signed
//     payload unchecked.
//  2. appendFloat used `f > 1e308 || f < -1e308` as its Infinity test, so the
//     finite doubles in (1e308, MaxFloat64] were refused while every other
//     tier (isInf / finite? / isFinite) emits them.
//
// The expected strings below are the TS reference's output, measured with
// node: JSON.stringify(JSON.parse(token)) with -0 mapped to "0" and a
// non-finite result refused — exactly serialiseNumber in
// packages/runar-ir-schema/src/canonical-json.ts.
//
// What this does NOT prove / deliberately leaves alone:
//   - An integer-spelled json.Number ("9007199254740993", 2^64+1) stays EXACT,
//     the same as Go's int64/uint64 arms and the Python/Java/Ruby tiers. TS
//     rounds such a token to a double. Which integer domain the wire carries
//     is a separate cross-tier policy item (split off from F-0041), not
//     decided here; the pin below only records today's Go behaviour.
//   - It does not run the seven-tier differential harness; the other tiers
//     were probed by hand for the float edges (see the F-0041 report).
//
// Over-refusal, measured: the new json.Number grammar check refuses only
// strings that are not RFC 8259 number tokens, which encoding/json never
// produces; for decoder-produced tokens the only new refusal is an exponent
// that overflows to +-Inf ("1e400"), which the TS reference refuses too.

func TestF0041_FloatAbove1e308IsFinite(t *testing.T) {
	cases := []struct {
		in   float64
		want string
	}{
		{1.5e308, "1.5e+308"},
		{-1.5e308, "-1.5e+308"},
		{math.MaxFloat64, "1.7976931348623157e+308"},
		{-math.MaxFloat64, "-1.7976931348623157e+308"},
		{1e308, "1e+308"},
	}
	for _, c := range cases {
		got, err := CanonicalJSON(map[string]any{"v": c.in})
		if err != nil {
			t.Errorf("CanonicalJSON(%v): unexpected error %v", c.in, err)
			continue
		}
		if want := `{"v":` + c.want + `}`; got != want {
			t.Errorf("CanonicalJSON(%v) = %s, want %s", c.in, got, want)
		}
	}
	for _, f := range []float64{math.Inf(1), math.Inf(-1), math.NaN()} {
		if got, err := CanonicalJSON(f); err == nil {
			t.Errorf("CanonicalJSON(%v) = %q, want refusal", f, got)
		}
	}
}

func TestF0041_JSONNumberIsCanonicalised(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"1.50", "1.5"},
		{"1e3", "1000"},
		{"-0", "0"},
		{"-0.0", "0"},
		{"1.0", "1"},
		{"1e21", "1e+21"},
		{"1E-7", "1e-7"},
		{"0.000001", "0.000001"},
		{"2.5E+2", "250"},
		{"-1.25e-10", "-1.25e-10"},
		{"1e20", "100000000000000000000"},
		{"1.5e308", "1.5e+308"},
		{"1.7976931348623157e308", "1.7976931348623157e+308"},
		{"1e-400", "0"},
		{"-1e-400", "0"},
		{"5e-324", "5e-324"},
		{"9007199254740993.0", "9007199254740992"},
		// Integer tokens: exact digits, unchanged (see header).
		{"42", "42"},
		{"-7", "-7"},
		{"0", "0"},
		{"9007199254740993", "9007199254740993"},
		{"18446744073709551617", "18446744073709551617"},
	}
	for _, c := range cases {
		got, err := CanonicalJSON(json.Number(c.in))
		if err != nil {
			t.Errorf("CanonicalJSON(json.Number(%q)): unexpected error %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("CanonicalJSON(json.Number(%q)) = %s, want %s", c.in, got, c.want)
		}
	}
}

func TestF0041_JSONNumberRefusals(t *testing.T) {
	bad := []string{
		"1e400", "-1e400", // overflow to +-Inf: TS refuses Infinity
		`1,"admin":true`, // injection: was spliced into the signed bytes
		"", "abc", "NaN", "Inf", "+1", ".5", "5.", "01", "-", "1e", "1e+",
		"0x10", " 1", "1 ", "1_000",
	}
	for _, s := range bad {
		if got, err := CanonicalJSON(map[string]any{"v": json.Number(s)}); err == nil {
			t.Errorf("CanonicalJSON(json.Number(%q)) = %s, want refusal", s, got)
		}
	}
}

// The realistic path: a payload decoded with UseNumber, exactly as
// VerifyEnvelope decodes it, re-canonicalised. Must equal the TS reference's
// canonicalise(text).
func TestF0041_UseNumberDecodedPayloadRecanonicalises(t *testing.T) {
	text := `{"b":1.50,"a":[1e3,-0,1.0,1E-7],"n":1700000000000}`
	want := `{"a":[1000,0,1,1e-7],"b":1.5,"n":1700000000000}`
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	var v map[string]any
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	got, err := CanonicalJSON(v)
	if err != nil {
		t.Fatalf("unexpected error %v", err)
	}
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}
