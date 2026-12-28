package runar

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// F-0056: an integer outside -(2^53-1)..2^53-1 is refused on the envelope wire,
// by CanonicalJSON when it writes and by VerifyEnvelope when it reads.
//
// Test proves: this SDK gives the answer in the shared vectors, with json.Number
// leaves and with int64 / float64 leaves, and every Go integer type that can
// pass the limit is refused. Every envelope in the file is validly signed, so a
// missing check shows as ok.
// Test does not prove: the other six SDKs (each replays the same file).

type f0056File struct {
	VerifyNowMs   int64 `json:"verify_now_ms"`
	CanonicalJSON []struct {
		VectorID      string `json:"_vector_id"`
		InputText     string `json:"input_text"`
		Expected      string `json:"expected"`
		ExpectRefused bool   `json:"expect_refused"`
	} `json:"canonical_json"`
	Verify []struct {
		VectorID string         `json:"_vector_id"`
		ExpectOK bool           `json:"expect_ok"`
		Reason   string         `json:"reason"`
		Envelope SignedEnvelope `json:"envelope"`
	} `json:"verify"`
}

func f0056Vectors(t *testing.T) f0056File {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "conformance", "sdk-envelope", "integer-domain-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f f0056File
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.CanonicalJSON) == 0 || len(f.Verify) == 0 {
		t.Fatal("empty vector list")
	}
	return f
}

func TestF0056_CanonicalJSONVectors(t *testing.T) {
	for _, v := range f0056Vectors(t).CanonicalJSON {
		dec := json.NewDecoder(strings.NewReader(v.InputText))
		dec.UseNumber()
		var withNumber, plain any
		if err := dec.Decode(&withNumber); err != nil {
			t.Fatalf("%s: %v", v.VectorID, err)
		}
		plain = normalizeJSON(withNumber)
		for name, value := range map[string]any{"json.Number": withNumber, "int64/float64": plain} {
			got, err := CanonicalJSON(value)
			switch {
			case v.ExpectRefused && err == nil:
				t.Errorf("%s (%s): accepted as %s", v.VectorID, name, got)
			case !v.ExpectRefused && err != nil:
				t.Errorf("%s (%s): %v", v.VectorID, name, err)
			case !v.ExpectRefused && got != v.Expected:
				t.Errorf("%s (%s): got %s, want %s", v.VectorID, name, got, v.Expected)
			}
		}
	}
}

func TestF0056_CanonicalJSONIntegerTypes(t *testing.T) {
	for _, v := range []any{
		int(1 << 53), int64(1 << 53), int64(-1 << 53), int64(math.MinInt64),
		uint(1 << 53), uint64(1 << 53), uint64(math.MaxUint64), float32(1 << 53), float64(1 << 53),
		json.Number("1000000000000000000000"),
	} {
		if got, err := CanonicalJSON(v); err == nil {
			t.Errorf("%T %v: accepted as %s", v, v, got)
		}
	}
	for _, v := range []any{int64(1<<53 - 1), int64(-(1<<53 - 1)), uint64(1<<53 - 1)} {
		if _, err := CanonicalJSON(v); err != nil {
			t.Errorf("%T %v: %v", v, v, err)
		}
	}
}

func TestF0056_VerifyEnvelopeVectors(t *testing.T) {
	f := f0056Vectors(t)
	for _, v := range f.Verify {
		r := VerifyEnvelope(VerifyEnvelopeOpts{Envelope: v.Envelope, NowMs: Int64Ptr(f.VerifyNowMs)})
		if r.OK != v.ExpectOK || string(r.Reason) != v.Reason {
			t.Errorf("%s: ok=%v reason=%q, want ok=%v reason=%q", v.VectorID, r.OK, r.Reason, v.ExpectOK, v.Reason)
		}
	}
}
