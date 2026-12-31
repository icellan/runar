package compiler

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/icellan/runar/compilers/go/ir"
)

// An if whose arms write properties through a private method they call. The
// frontend left those properties out of the node's results, so stack lowering
// dropped the write and the script accepted a continuation with the old value.
//
// Proves: every case of conformance/negatives/helper-write-in-if-cases.json
// compiles from source, and its if nodes have the hand-written results lists.
// Does not prove what the scripts accept (packages/runar-testing/src/__tests__/
// helper-write-in-if.test.ts spends them) or cross-tier agreement
// (conformance/negatives/helper-write-in-if.test.ts does).
func TestHelperWriteInIfIsAResult(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "conformance", "negatives", "helper-write-in-if-cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Cases []struct {
			Name    string     `json:"name"`
			Source  string     `json:"source"`
			Results [][]string `json:"results"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus.Cases) < 33 {
		t.Fatalf("corpus has %d cases", len(corpus.Cases))
	}
	for _, c := range corpus.Cases {
		t.Run(c.Name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "Two.runar.ts")
			if err := os.WriteFile(path, []byte(c.Source), 0o644); err != nil {
				t.Fatal(err)
			}
			program, err := CompileSourceToIR(path)
			if err != nil {
				t.Fatal(err)
			}
			got := [][]string{}
			var walk func([]ir.ANFBinding)
			walk = func(bindings []ir.ANFBinding) {
				for i := range bindings {
					v := &bindings[i].Value
					if len(v.Results) > 0 {
						got = append(got, v.Results)
					}
					walk(v.Then)
					walk(v.Else)
					walk(v.Body)
				}
			}
			for i := range program.Methods {
				walk(program.Methods[i].Body)
			}
			if !reflect.DeepEqual(got, c.Results) {
				t.Errorf("results %v, want %v", got, c.Results)
			}
			if _, err := CompileFromSource(path); err != nil {
				t.Errorf("must compile: %v", err)
			}
		})
	}
}
