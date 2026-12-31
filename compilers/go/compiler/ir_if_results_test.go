package compiler

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Rule S5 of ir/ref_scope.go: CompileFromIRBytes refuses an if whose results do
// not list a property one of its arms writes. Every tier dropped that write and
// compiled a script that accepted the old value.
//
// Proves: each case of conformance/negatives/ir-if-results-cases.json is refused
// with the shared diagnostic and the unedited programs compile. Does not prove
// cross-tier agreement (conformance/negatives/ir-if-results.test.ts does).
func TestIRIfResultsListEveryPropertyWrite(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "conformance", "negatives", "ir-if-results-cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	type program struct {
		Name  string          `json:"name"`
		IR    json.RawMessage `json:"ir"`
		Error string          `json:"error"`
	}
	var corpus struct{ Accept, Cases []program }
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus.Cases) < 10 || len(corpus.Accept) < 10 {
		t.Fatalf("corpus has %d cases, %d accepts", len(corpus.Cases), len(corpus.Accept))
	}
	for _, a := range corpus.Accept {
		if _, err := CompileFromIRBytes(a.IR); err != nil {
			t.Errorf("%s must compile: %v", a.Name, err)
		}
	}
	for _, c := range corpus.Cases {
		if _, err := CompileFromIRBytes(c.IR); err == nil || !strings.Contains(err.Error(), c.Error) {
			t.Errorf("%s: got %v; want %q", c.Name, err, c.Error)
		}
	}
}
