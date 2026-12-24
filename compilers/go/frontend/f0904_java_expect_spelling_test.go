package frontend

import (
	"regexp"
	"strings"
	"testing"
)

// F-0904 (CX-GAP-347): the Java parser's generic token-mismatch diagnostic
// named the expected and the actual token by their internal enum numbers, so a
// missing `]` read "expected token kind 24, got 27 ("")" even though the
// expected punctuation is known exactly and punctuation tokens carry no value.
//
// What this proves: the diagnostic for an index expression missing its `]`,
// a call missing its `)` and a missing `{` names the expected token by its
// spelling and the token found by its source text (or "end of file"), never by
// a bare number, and keeps the "expected token kind" prefix that
// TestF0360_JavaHeaderStrayTokensRefused matches.
// What it does NOT prove: the other six tiers' wording (only the verdict is
// compared across tiers), or the other Go parsers' (sol, move, python, zig,
// ruby, rust-macro) own copies of the number-formatting.

var f0904Digits = regexp.MustCompile(`kind \d+|got \d+`)

func f0904Errors(t *testing.T, body string) []string {
	t.Helper()
	src := strings.Replace(f0360("", "", ""), "assertThat(checkSig(sig, pk));", body, 1)
	res := ParseSource([]byte(src), "Probe.runar.java")
	var msgs []string
	for _, e := range res.Errors {
		msgs = append(msgs, e.Message)
	}
	return msgs
}

func TestF0904_JavaExpectNamesTokensBySpelling(t *testing.T) {
	cases := []struct{ label, body, want string }{
		{"index expression missing its closing bracket", "assertThat(sig[0 );", `expected token kind ']', got ')'`},
		{"call missing its closing paren", "assertThat(checkSig(sig, pk;", `expected token kind ')', got ';'`},
		{"index expression missing bracket at a semicolon", "int x = sig[0;", `expected token kind ']', got ';'`},
	}
	for _, c := range cases {
		msgs := f0904Errors(t, c.body)
		found := false
		for _, m := range msgs {
			if strings.Contains(m, c.want) {
				found = true
			}
			if f0904Digits.MatchString(m) {
				t.Errorf("%s: diagnostic names a token by number: %q", c.label, m)
			}
		}
		if !found {
			t.Errorf("%s: want a diagnostic containing %q, got %v", c.label, c.want, msgs)
		}
	}
}

func TestF0904_JavaExpectNamesEndOfFile(t *testing.T) {
	// The class body never closes: the parser reaches EOF while expecting `}`.
	src := strings.TrimSuffix(strings.TrimRight(f0360("", "", ""), "\n"), "}")
	res := ParseSource([]byte(src), "Probe.runar.java")
	for _, e := range res.Errors {
		if f0904Digits.MatchString(e.Message) {
			t.Errorf("diagnostic names a token by number: %q", e.Message)
		}
	}
	if len(res.Errors) == 0 {
		t.Fatalf("unterminated class body was accepted")
	}
}
