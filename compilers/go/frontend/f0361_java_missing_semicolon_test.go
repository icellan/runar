package frontend

import (
	"strings"
	"testing"
)

// F-0361 (CX-BUG-144): statement terminators are required in .runar.java.
//
// Before the fix assignments, compound assignments, expression statements,
// initialized locals and returns ended with a non-reporting
// `p.match(javaTokSemi)`, so a method whose last call statement lacked its
// `;` before `}` (or a statement followed directly by the next one) parsed
// as if the terminator were there. javac refuses all of these.
//
// What this proves: the Go tier reports "expected ';' after <kind>" for each
// statement kind, and the same method with every terminator present parses
// cleanly (including a `for` loop, whose init `;` is consumed by the local
// declaration it reuses).
// What it does NOT prove: the other tiers (gated by conformance/negatives/
// f0361-java-missing-semicolon-parity.test.ts), or anything on chain.

const f0361Src = `import runar.lang.StatefulSmartContract;
import runar.lang.annotations.Public;
import java.math.BigInteger;
import static runar.lang.Builtins.assertThat;

class Semi extends StatefulSmartContract {
    BigInteger count;

    @Public
    void inc(BigInteger a) {
        BigInteger b = this.h(a)DECL
        for (BigInteger i = 0; i < 3; i++) {
            b = b + iASSIGN
        }
        this.count += bCOMPOUND
        this.count++POSTFIX
        assertThat(a > 0)CALL
    }

    private BigInteger h(BigInteger x) {
        return x + 1RETURN
    }
}
`

func f0361(drop string) string {
	r := []string{}
	for _, k := range []string{"DECL", "ASSIGN", "COMPOUND", "POSTFIX", "CALL", "RETURN"} {
		v := ";"
		if k == drop {
			v = ""
		}
		r = append(r, k, v)
	}
	return strings.NewReplacer(r...).Replace(f0361Src)
}

func TestF0361_JavaMissingSemicolonRefused(t *testing.T) {
	cases := map[string]string{
		"DECL":     "expected ';' after variable declaration",
		"ASSIGN":   "expected ';' after assignment",
		"COMPOUND": "expected ';' after compound assignment",
		"POSTFIX":  "expected ';' after expression statement",
		"CALL":     "expected ';' after expression statement",
		"RETURN":   "expected ';' after return",
	}
	for drop, want := range cases {
		res := ParseSource([]byte(f0361(drop)), "Semi.runar.java")
		found := false
		for _, e := range res.Errors {
			if strings.Contains(e.Message, want) {
				found = true
			}
		}
		if !found {
			t.Errorf("missing ';' at %s: want %q, got %v", drop, want, res.Errors)
		}
	}
}

func TestF0361_JavaAllSemicolonsPresentParses(t *testing.T) {
	res := ParseSource([]byte(f0361("")), "Semi.runar.java")
	if len(res.Errors) != 0 {
		t.Fatalf("control refused: %v", res.Errors)
	}
}
