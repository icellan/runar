package frontend

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// X-0008: VT, FF, NEL (U+0085), U+2028 and U+2029 are refused anywhere in a
// source of every format (.runar.py and .runar.go included), by ParseSource
// and by every exported per-format parser, before any tokenizer runs, with
// the diagnostic every tier shares:
//
//	line separator U+XXXX at line N, column M is not allowed in a source file
//
// Line = 1 + the LFs before it; column = 1 + the UTF-8 bytes since the last LF.
// Before the fix, P2PKH with `<hash160 assert>  // c<SEP><checkSig assert>`
// parsed with the checkSig inside the comment in this tier for every format.
//
// What this proves: for the nine P2PKH examples x five separators x {after a
// comment, after a statement, at EOF, as first char}, ParseSource refuses with
// the shared diagnostic at the right position; each direct entry refuses the
// comment shape and returns no contract; the first offending character wins
// (a lone CR first keeps its X-0007 message; .go/.py still allow a lone CR);
// the LF copies still parse. What it does NOT prove: end-to-end compiles or
// the other tiers (conformance/negatives/x0008-line-separator-parity.test.ts).

func x0008Msg(cp rune, line, col int) string {
	return fmt.Sprintf("line separator U+%04X at line %d, column %d is not allowed in a source file", cp, line, col)
}

var x0008Seps = []rune{0x2028, 0x2029, 0x85, 0x0b, 0x0c}

type x0008Entry struct {
	rel, cm string
	parse   func([]byte, string) *ParseResult
}

var x0008Entries = []x0008Entry{
	{"ts/p2pkh/P2PKH.runar.ts", "//", Parse},
	{"sol/p2pkh/P2PKH.runar.sol", "//", ParseSolidity},
	{"move/p2pkh/P2PKH.runar.move", "//", ParseMove},
	{"rust/p2pkh/P2PKH.runar.rs", "//", ParseRustMacro},
	{"zig/p2pkh/P2PKH.runar.zig", "//", ParseZig},
	{"ruby/p2pkh/P2PKH.runar.rb", "#", ParseRuby},
	{"java/src/main/java/runar/examples/p2pkh/P2PKH.runar.java", "//", ParseJava},
	{"go/p2pkh/P2PKH.runar.go", "//", ParseGoContract},
	{"python/p2pkh/P2PKH.runar.py", "#", ParsePython},
}

type x0008Shape struct {
	name, src string
	line, col int
}

func x0008Shapes(t *testing.T, raw, cm, sep string) []x0008Shape {
	lines := strings.Split(raw, "\n")
	hi, ci := -1, -1
	for i, l := range lines {
		low := strings.ToLower(l)
		if hi < 0 && strings.Contains(low, "hash160(") && (strings.Contains(low, "assert") || strings.Contains(low, "require")) {
			hi = i
		} else if hi >= 0 && ci < 0 && (strings.Contains(low, "checksig(") || strings.Contains(low, "check_sig(")) {
			ci = i
		}
	}
	if hi < 0 || ci < 0 || !strings.HasSuffix(raw, "\n") {
		t.Fatalf("example layout changed")
	}
	head := strings.Join(lines[:hi+1], "\n")
	tail := strings.Join(lines[ci:], "\n")
	return []x0008Shape{
		{"after a comment", head + "  " + cm + " c" + sep + tail, hi + 1, len(lines[hi]) + len("  "+cm+" c") + 1},
		{"after a statement", head + sep + tail, hi + 1, len(lines[hi]) + 1},
		{"at EOF", raw + sep, len(lines), 1},
		{"as first char", sep + raw, 1, 1},
	}
}

func x0008Read(t *testing.T, rel string) string {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "examples", rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestX0008SeparatorRefusedByParseSource(t *testing.T) {
	for _, e := range x0008Entries {
		raw := x0008Read(t, e.rel)
		file := filepath.Base(e.rel)
		for _, cp := range x0008Seps {
			for _, s := range x0008Shapes(t, raw, e.cm, string(cp)) {
				r := ParseSource([]byte(s.src), file)
				want := x0008Msg(cp, s.line, s.col)
				if r.Contract != nil || len(r.Errors) != 1 || r.Errors[0].Message != want {
					t.Errorf("%s U+%04X %s: contract=%v errors=%q, want [%q]", file, cp, s.name, r.Contract != nil, r.ErrorStrings(), want)
				}
			}
		}
		if ok := ParseSource([]byte(raw), file); ok.Contract == nil || len(ok.Errors) != 0 {
			t.Errorf("%s: LF copy no longer parses: %q", file, ok.ErrorStrings())
		}
	}
}

func TestX0008Position(t *testing.T) {
	cases := []struct{ file, src, want string }{
		{"X.runar.sol", "// é\u2028", x0008Msg(0x2028, 1, 6)},
		{"X.runar.py", "a\nb\U0001F600\u000c", x0008Msg(0x0c, 2, 6)},
		{"X.runar.move", "a\rb\u0085", x0007Msg(1, 2)},
		{"X.runar.move", "a\u0085b\r", x0008Msg(0x85, 1, 2)},
		{"X.runar.go", "a\rb\u2029", x0008Msg(0x2029, 1, 4)},
		{"X.runar.py", "a\rb\u000b", x0008Msg(0x0b, 1, 4)},
		{"", "// c\u2028class X {}", x0008Msg(0x2028, 1, 5)},
		{"X.RUNAR.GO", "\u000b", x0008Msg(0x0b, 1, 1)},
	}
	for _, c := range cases {
		got := ParseSource([]byte(c.src), c.file).ErrorStrings()
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("%q %q: got %q, want [%q]", c.file, c.src, got, c.want)
		}
	}
}

func TestX0008DirectEntriesRefuse(t *testing.T) {
	for _, e := range x0008Entries {
		raw := x0008Read(t, e.rel)
		file := filepath.Base(e.rel)
		for _, cp := range x0008Seps {
			s := x0008Shapes(t, raw, e.cm, string(cp))[0]
			r := e.parse([]byte(s.src), file)
			want := x0008Msg(cp, s.line, s.col)
			if r.Contract != nil || len(r.Errors) != 1 || r.Errors[0].Message != want {
				t.Errorf("%s U+%04X: contract=%v errors=%q, want no contract and [%q]", file, cp, r.Contract != nil, r.ErrorStrings(), want)
			}
		}
		if ok := e.parse([]byte(raw), file); ok.Contract == nil || len(ok.Errors) != 0 {
			t.Errorf("%s: LF copy no longer parses: %q", file, ok.ErrorStrings())
		}
	}
}
