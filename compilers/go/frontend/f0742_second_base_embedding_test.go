package frontend

import (
	"strings"
	"testing"
)

// F-0742 (CX-BUG-041): a .runar.go struct that embeds a second Rúnar base is
// refused at that embedding, in every tier with one sentence.
//
// Pre-fix this tier took the last recognized base, while TS and Ruby kept
// StatefulSmartContract once seen, so `runar.StatefulSmartContract` then
// `runar.SmartContract` compiled stateless here and stateful there.
//
// Proves: each two-base order (the same base twice included) is a parse
// error at the second embedding; a single base parses clean. Does NOT
// prove the other tiers
// (conformance/negatives/f0742-go-second-base-embedding-parity.test.ts), or
// anything about pointer embeddings or named base fields (F-0273).
func f0742Src(bases ...string) string {
	var b strings.Builder
	b.WriteString("package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\ntype A struct {\n")
	for _, base := range bases {
		b.WriteString("\trunar." + base + "\n")
	}
	b.WriteString("\tK runar.Bigint `runar:\"readonly\"`\n}\n\nfunc (c *A) Unlock(x runar.Bigint) {\n\trunar.Assert(x == c.K)\n}\n")
	return b.String()
}

func TestF0742SecondBaseEmbeddingIsRefused(t *testing.T) {
	pairs := [][2]string{
		{"SmartContract", "StatefulSmartContract"},
		{"StatefulSmartContract", "SmartContract"},
		{"SmartContract", "UnsafeSmartContract"},
		{"SmartContract", "SmartContract"},
	}
	for _, p := range pairs {
		res := ParseSource([]byte(f0742Src(p[0], p[1])), "A.runar.go")
		want := "A.runar.go:7:1: " + goSecondBaseMessage(p[0], p[1])
		if !strings.Contains(strings.Join(res.ErrorStrings(), "\n"), want) {
			t.Errorf("%v: want an error containing %q, got %v", p, want, res.ErrorStrings())
		}
	}
	ok := ParseSource([]byte(f0742Src("StatefulSmartContract")), "A.runar.go")
	if len(ok.ErrorStrings()) != 0 {
		t.Fatalf("control refused: %v", ok.ErrorStrings())
	}
}
