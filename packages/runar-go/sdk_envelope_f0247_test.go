package runar

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// F-0247 (AG-BUG-073): CanonicalJSON must refuse ill-formed UTF-8.
//
// decodeRune checked only the lead byte and that continuation bytes were
// 10xxxxxx, so it decoded overlong forms (E0 80..9F xx, F0 80..8F xx xx) and
// sequences above U+10FFFF (F4 90+, F5..F7 leads). appendJSONString then
// RE-ENCODED the decoded rune, so E0 80 AF signed as "/" and E0 80 80 as
// "\u0000": the bytes the caller handed in were not the bytes that got signed.
// A malformed sequence starting with 0xEF (EF 41, EF BF) was also let through
// as U+FFFD, because the malformed-input check exempted a 0xEF lead byte.
//
// What this proves: every "reject" vector in
// conformance/sdk-envelope/canonical-json-utf8-vectors.json is refused, as a
// string value and as an object key, and every "accept" vector is emitted
// verbatim in both positions.
//
// What it does not prove: the other tiers (Ruby and Zig carry their own test
// over the same vectors; TS, Java, Python and Rust strings cannot hold
// ill-formed UTF-8), or VerifyEnvelope's payload decoding.

type f0247Vector struct {
	Name string `json:"name"`
	Hex  string `json:"hex"`
}

func f0247Vectors(t *testing.T) (reject, accept []f0247Vector) {
	t.Helper()
	path := filepath.Join("..", "..", "conformance", "sdk-envelope", "canonical-json-utf8-vectors.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var v struct {
		Reject []f0247Vector `json:"reject"`
		Accept []f0247Vector `json:"accept"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if len(v.Reject) == 0 || len(v.Accept) == 0 {
		t.Fatalf("%s: empty vector list", path)
	}
	return v.Reject, v.Accept
}

func f0247Bytes(t *testing.T, vec f0247Vector) string {
	t.Helper()
	b, err := hex.DecodeString(vec.Hex)
	if err != nil {
		t.Fatalf("%s: bad hex: %v", vec.Name, err)
	}
	return string(b)
}

func TestF0247_CanonicalJSONRefusesIllFormedUTF8(t *testing.T) {
	reject, _ := f0247Vectors(t)
	for _, vec := range reject {
		s := f0247Bytes(t, vec)
		if out, err := CanonicalJSON(s); err == nil {
			t.Errorf("%s: string value accepted, canonical %x", vec.Name, out)
		}
		if out, err := CanonicalJSON(map[string]any{s: 1}); err == nil {
			t.Errorf("%s: object key accepted, canonical %x", vec.Name, out)
		}
	}
}

func TestF0247_CanonicalJSONKeepsWellFormedUTF8Verbatim(t *testing.T) {
	_, accept := f0247Vectors(t)
	for _, vec := range accept {
		s := f0247Bytes(t, vec)
		out, err := CanonicalJSON(s)
		if err != nil {
			t.Errorf("%s: string value refused: %v", vec.Name, err)
		} else if want := `"` + s + `"`; out != want {
			t.Errorf("%s: string value canonical %x, want %x", vec.Name, out, want)
		}
		out, err = CanonicalJSON(map[string]any{s: 1})
		if err != nil {
			t.Errorf("%s: object key refused: %v", vec.Name, err)
		} else if want := `{"` + s + `":1}`; out != want {
			t.Errorf("%s: object key canonical %x, want %x", vec.Name, out, want)
		}
	}
	// Sanity: the vectors are not all ASCII.
	if !strings.ContainsRune(f0247Bytes(t, accept[0]), 0x80) {
		t.Fatalf("first accept vector is not U+0080")
	}
}
