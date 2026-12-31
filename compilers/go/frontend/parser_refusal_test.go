package frontend

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestParserRefusals: shapes a parser must refuse instead of dropping, Go
// tier. The rows are the cross-tier ones in
// conformance/negatives/parser-refusal-cases.json.
//
// Proves: this tier's parser refuses every `refuse` row with the shared text
// and parses every `accept` row without an error. Does not prove: the other
// tiers, or the emitted bytes (parser-refusal-parity.test.ts).
func TestParserRefusals(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "conformance", "negatives", "parser-refusal-cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Refuse, Accept []struct{ Item, Name, File, Src, Want string }
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus.Refuse) == 0 || len(corpus.Accept) == 0 {
		t.Fatal("empty corpus")
	}
	for _, c := range corpus.Refuse {
		t.Run(c.Item+" refuses "+c.Name, func(t *testing.T) {
			got := strings.Join(ParseSource([]byte(c.Src), c.File).ErrorStrings(), "; ")
			if got == "" || !strings.Contains(got, c.Want) {
				t.Errorf("want an error containing %q, got [%s]", c.Want, got)
			}
		})
	}
	for _, c := range corpus.Accept {
		t.Run(c.Item+" accepts "+c.Name, func(t *testing.T) {
			res := ParseSource([]byte(c.Src), c.File)
			if len(res.Errors) != 0 || res.Contract == nil {
				t.Errorf("want no error, got %v", res.ErrorStrings())
			}
		})
	}
}
