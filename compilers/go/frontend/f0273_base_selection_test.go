package frontend

import (
	"strings"
	"testing"
)

// F-0273 (CX-BUG-043): only an embedded base selects the parent class.
//
// Pre-fix this tier matched any field of a base type, named ones too, and the
// last match won: a named `Base runar.SmartContract` after an embedded
// runar.StatefulSmartContract made the contract stateless, and later passes ran
// on that. It skipped a pointer embedding, so *runar.StatefulSmartContract
// beside runar.SmartContract compiled as a stateless contract.
//
// Proves: a named field leaves the embedded base in place, on either side of it,
// and a pointer embedding is one error at its `*`. Does NOT prove the other
// tiers or the end-to-end refusals (the F-0273 rows of
// conformance/negatives/parser-refusal-cases.json).
func TestF0273NamedFieldDoesNotSelectTheBase(t *testing.T) {
	for _, fields := range []string{
		"\trunar.StatefulSmartContract\n\tBase runar.SmartContract\n",
		"\tBase runar.SmartContract\n\trunar.StatefulSmartContract\n",
	} {
		src := strings.Replace(f0742Src("StatefulSmartContract"), "\trunar.StatefulSmartContract\n", fields, 1)
		res := ParseSource([]byte(src), "A.runar.go")
		if res.Contract == nil || res.Contract.ParentClass != "StatefulSmartContract" {
			t.Errorf("%q: want parent StatefulSmartContract, got %+v %v", fields, res.Contract, res.ErrorStrings())
		}
	}
}

func TestF0273PointerEmbeddingIsRefusedAtTheField(t *testing.T) {
	for fields, want := range map[string]string{
		"\t*runar.StatefulSmartContract\n\trunar.SmartContract\n": "A.runar.go:6:1: " + goPointerBaseMessage("StatefulSmartContract"),
		"\trunar.SmartContract\n\t*runar.StatefulSmartContract\n": "A.runar.go:7:1: " + goPointerBaseMessage("StatefulSmartContract"),
		"\t*runar.SmartContract\n":                                "A.runar.go:6:1: " + goPointerBaseMessage("SmartContract"),
	} {
		src := strings.Replace(f0742Src("SmartContract"), "\trunar.SmartContract\n", fields, 1)
		got := ParseSource([]byte(src), "A.runar.go").ErrorStrings()
		if len(got) != 1 || got[0] != want {
			t.Errorf("%q: want [%q], got %q", fields, want, got)
		}
	}
}
