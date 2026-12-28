package runar

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// F-0061: an outer envelope field with a wrong type is refused.
//
// Test proves: json.Unmarshal into SignedEnvelope followed by VerifyEnvelope
// gives the answer in the shared vectors. A decode error counts as the refusal.
// Every signature is valid for the value a converting SDK would read, so a
// conversion shows as ok.
// Test does not prove: the other SDKs (each replays the same file, except Zig).
func TestF0061_OuterTypeVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "conformance", "sdk-envelope", "outer-type-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		VerifyNowMs int64 `json:"verify_now_ms"`
		Vectors     []struct {
			VectorID              string `json:"_vector_id"`
			WireText              string `json:"wire_text"`
			ExpectOK              bool   `json:"expect_ok"`
			Reason                string `json:"reason"`
			TypedDecoderMayRefuse bool   `json:"typed_decoder_may_refuse"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Vectors) == 0 {
		t.Fatal("empty vector list")
	}
	for _, v := range f.Vectors {
		var env SignedEnvelope
		if err := json.Unmarshal([]byte(v.WireText), &env); err != nil {
			if v.ExpectOK && !v.TypedDecoderMayRefuse {
				t.Errorf("%s: decode error %v", v.VectorID, err)
			}
			continue
		}
		r := VerifyEnvelope(VerifyEnvelopeOpts{Envelope: env, NowMs: Int64Ptr(f.VerifyNowMs)})
		if r.OK != v.ExpectOK || string(r.Reason) != v.Reason {
			t.Errorf("%s: ok=%v reason=%q, want ok=%v reason=%q", v.VectorID, r.OK, r.Reason, v.ExpectOK, v.Reason)
		}
	}
}
